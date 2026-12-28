//! What's in the new file: loading objects through the changes, dropping what refers to something gone, and the walk.

use std::collections::BTreeSet;

use super::removal::PageRemoval;
use super::resources::Pruner;
use super::*;

/// Decoded object streams kept between members. One is kept whatever its size, since the one in use has to be somewhere.
pub(super) const RETAINED_CONTAINER_BYTES: usize = 1_024 * 1_024;
/// Bytes one rewrite may parse and inflate at the least, however small the file is. Above that it's a multiple of the file. On the
/// 141-file corpus the most any rewrite needed was 11 times its file, 205 MB to remove a page from an 18 MB file.
const WORK_ALLOWANCE: u64 = 256 * 1_024 * 1_024;
const WORK_PER_FILE_BYTE: u64 = 32;
/// Objects in one new file. Every section is read back with the reader's limit of a million entries.
pub(super) const MAX_REWRITE_OBJECTS: u64 = 900_000;
/// Objects planning can add of its own.
const PLANNED_OBJECTS: u32 = 16;
/// The names a destination's second element can have.
const DESTINATION_FITS: [&[u8]; 8] = [b"XYZ", b"Fit", b"FitH", b"FitV", b"FitR", b"FitB", b"FitBH", b"FitBV"];
/// How long a chain of references a load follows.
const DEREFERENCE_LIMIT: usize = 32;

/// Arrays that are lists: one thing going leaves the others where they are, with no gap. In any other array a position
/// means something, so a reference that goes becomes `null`.
const LIST_KEYS: [&[u8]; 14] = [
    b"Kids",
    b"Annots",
    b"K",
    b"Fields",
    b"CO",
    b"OCGs",
    b"ON",
    b"OFF",
    b"Locked",
    b"Order",
    b"RBGroups",
    b"Threads",
    b"B",
    b"Ref",
];

/// One bit per object number.
pub(super) struct Bits {
    words: Vec<u64>,
    capacity: u32,
    count: u64,
}

impl Bits {
    pub(super) fn new(capacity: u32) -> Self {
        Self {
            words: vec![0; (capacity as usize).div_ceil(64)],
            capacity,
            count: 0,
        }
    }

    pub(super) fn get(&self, number: u32) -> bool {
        number < self.capacity && self.words[(number / 64) as usize] & (1 << (number % 64)) != 0
    }

    /// Whether it wasn't set before. A number past the capacity is never set.
    pub(super) fn set(&mut self, number: u32) -> bool {
        if number >= self.capacity || self.get(number) {
            return false;
        }
        self.words[(number / 64) as usize] |= 1 << (number % 64);
        self.count += 1;
        true
    }

    pub(super) fn count(&self) -> u64 {
        self.count
    }

    pub(super) fn capacity(&self) -> u32 {
        self.capacity
    }

    pub(super) fn unset(&mut self, number: u32) {
        if self.get(number) {
            self.words[(number / 64) as usize] &= !(1 << (number % 64));
            self.count -= 1;
        }
    }

    pub(super) fn clear(&mut self) {
        self.words.fill(0);
        self.count = 0;
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = u32> + '_ {
        self.words.iter().enumerate().flat_map(|(position, word)| {
            let mut word = *word;
            std::iter::from_fn(move || {
                if word == 0 {
                    return None;
                }
                let bit = word.trailing_zeros();
                word &= word - 1;
                Some(position as u32 * 64 + bit)
            })
        })
    }
}

/// Where a stream's bytes are.
#[derive(Clone, Copy)]
pub(super) enum StreamBody {
    /// In the original file. Never read here.
    Source { start: u64, length: u64 },
    /// Held by the caller's change.
    Given,
}

/// An object with its stream's bytes left where they are.
#[derive(Clone)]
pub(super) enum Loaded {
    Plain(Object),
    Stream(Dictionary, StreamBody),
}

impl Loaded {
    pub(super) fn dictionary(&self) -> Option<&Dictionary> {
        match self {
            Self::Plain(Object::Dictionary(dict)) | Self::Stream(dict, _) => Some(dict),
            _ => None,
        }
    }
}

struct RetainedContainer {
    number: u32,
    members: crate::object_stream::SelectedObjectStream,
}

/// Decoded object streams in use, oldest first.
#[derive(Default)]
struct Containers {
    retained: VecDeque<RetainedContainer>,
    bytes: usize,
}

pub(super) struct Plan<'c> {
    pub(super) view: IndexedReader,
    pub(super) objects: BTreeMap<u32, Change<'c>>,
    pub(super) policy: RewritePolicy,
    pub(super) root: u32,
    pub(super) info: Option<Object>,
    pub(super) next_number: u32,
    /// Whatever refers to one of these loses the reference.
    pub(super) dead: Bits,
    /// What goes in the new file.
    pub(super) live: Bits,
    seen: Bits,
    /// Objects the plan changed, taking the place of what the file or the caller says.
    pub(super) edits: HashMap<u32, Loaded>,
    /// Indirect arrays that hold a list, found at the key that names them.
    list_arrays: HashSet<u32>,
    /// Objects whose own header states another generation than the cross-reference data does. The header is what a reference to one resolves to.
    header_generations: HashMap<u32, u16>,
    /// Destination names that went, which links and bookmarks may still use.
    pub(super) dead_names: HashSet<Vec<u8>>,
    /// Objects found near where their entry said, not at it.
    pub(super) relocated: BTreeSet<u32>,
    /// Objects whose entry points at something else and that aren't nearby either: read as null.
    pub(super) missing: BTreeSet<u32>,
    /// Where each page of the original is in the new file, when pages are removed: for a destination given as a page's position.
    pub(super) page_positions: Option<Vec<Option<i64>>>,
    pub(super) report: RemovalReport,
    pub(super) signatures: Vec<IndexedSignature>,
    pub(super) signature_removal: SignatureRemoval,
    /// The copy is to have no signature, which verification checks.
    pub(super) unsigned: bool,
    pub(super) expected_pages: Option<usize>,
    containers: Containers,
    pub(super) work: u64,
    work_limit: u64,
}

impl IndexedReader {
    /// The generation the index gives a number: a normal entry's own, otherwise 0.
    pub(super) fn generation_of(&self, number: u32) -> u16 {
        match self.index.locations.get(&number) {
            Some(ObjectLocation64::Normal { generation, .. }) => *generation,
            _ => 0,
        }
    }

    /// Frame a normal object by its number. The cross-reference data's generation can disagree with the object's own header, and a reference
    /// matching the header still resolves, as it does in viewers. So the header is what's believed, and what's returned. Any other failure comes back as it was.
    pub(super) fn frame_at_header_generation(
        &self, id: crate::ObjectId,
    ) -> (crate::ObjectId, IndexedReaderResult<(u64, u64, ParsedObject)>) {
        match self.resolve_normal_framed(id) {
            Err(IndexedReaderError::MissingNormalObjectAtXref {
                reason: MissingNormalObjectReason::GenerationMismatch { actual, .. },
                ..
            }) if actual.0 == id.0 => (actual, self.resolve_normal_framed(actual)),
            other => (id, other),
        }
    }
}

impl Plan<'_> {
    /// Pages a caller removed as objects: a page itself, or one under a page-tree node that was removed.
    fn pages_under_removed_objects(&mut self) -> RewriteResult<Vec<usize>> {
        let map = self.view.page_map_with_container_budget(RETAINED_CONTAINER_BYTES)?;
        let mut indices = Vec::new();
        for (index, entry) in map.pages.iter().enumerate() {
            if self.dead.get(entry.id.0) {
                indices.push(index);
                continue;
            }
            let mut parent = self
                .peek_dict(entry.id.0)?
                .and_then(|page| page.get(b"Parent").ok().cloned());
            let mut seen = HashSet::new();
            while let Some(Object::Reference((number, _))) = parent {
                if !seen.insert(number) || seen.len() > self.view.options.page_tree_depth {
                    break;
                }
                if self.dead.get(number) {
                    indices.push(index);
                    break;
                }
                parent = self
                    .peek_dict(number)?
                    .and_then(|node| node.get(b"Parent").ok().cloned());
            }
        }
        // They go through the page removal, which marks them dead again itself.
        for index in &indices {
            self.dead.unset(map.pages[*index].id.0);
        }
        Ok(indices)
    }

    /// Pages the new file will have, counted through the page tree as it'll be written, with what's gone already gone. Verification counts the
    /// written file the same way, so the two are compared like with like. `None` where the tree loops or runs too deep to count.
    pub(super) fn planned_page_count(&mut self) -> RewriteResult<Option<usize>> {
        let root = self.root;
        let limit = self.view.options.page_tree_depth;
        count_pages(root, limit, |number| {
            Ok(self.load_for_output(number)?.map(|loaded| match loaded {
                Loaded::Plain(object) => object,
                Loaded::Stream(dict, _) => Object::Dictionary(dict),
            }))
        })
    }
}

/// Count the leaves of a page tree, every place they're listed, from the catalog `root`, with `load` giving an object, a stream as its dictionary.
/// The one count both the plan and the check use. `None` if the tree loops or is deeper than `limit`.
pub(super) fn count_pages<E>(
    root: u32, limit: usize, mut load: impl FnMut(u32) -> Result<Option<Object>, E>,
) -> Result<Option<usize>, E> {
    let Some(Object::Dictionary(catalog)) = load(root)? else {
        return Ok(None);
    };
    let Ok(Object::Reference((pages, _))) = catalog.get(b"Pages") else {
        return Ok(Some(0));
    };
    let mut count = 0_usize;
    let mut on_path: Vec<u32> = Vec::new();
    let mut stack: Vec<Vec<Object>> = Vec::new();
    let mut next = Some(*pages);
    loop {
        if let Some(number) = next.take() {
            if on_path.contains(&number) || on_path.len() > limit {
                return Ok(None);
            }
            match load(number)? {
                Some(Object::Dictionary(node)) if node.has_type(b"Pages") => {
                    let mut kids = match node.get(b"Kids") {
                        Ok(Object::Array(kids)) => kids.clone(),
                        Ok(Object::Reference((kids, _))) => match load(*kids)? {
                            Some(Object::Array(kids)) => kids,
                            _ => Vec::new(),
                        },
                        _ => Vec::new(),
                    };
                    kids.reverse();
                    on_path.push(number);
                    stack.push(kids);
                }
                Some(Object::Dictionary(node)) if node.has_type(b"Page") => count += 1,
                _ => {}
            }
        }
        let Some(kids) = stack.last_mut() else {
            return Ok(Some(count));
        };
        match kids.pop() {
            Some(Object::Reference((kid, _))) => next = Some(kid),
            Some(_) => {}
            None => {
                stack.pop();
                on_path.pop();
            }
        }
    }
}

/// Whether what a rewrite would break is allowed to break. The bytes of a signed file never change, whatever is asked for.
fn check_signatures(
    signatures: &[IndexedSignature], policy: RewritePolicy, replaces_original: bool,
) -> RewriteResult<()> {
    if signatures.is_empty() {
        return Ok(());
    }
    // Usage rights alone aren't a person's signature, and go with their own consent, in place or not. Anything else among them holds the bytes.
    let rights_only = signatures
        .iter()
        .all(|signature| signature.kind == IndexedSignatureKind::UsageRights);
    if rights_only && policy.remove_usage_rights {
        return Ok(());
    }
    if replaces_original {
        return Err(RewriteError::SignedFileCannotBeReplaced {
            signatures: signatures.to_vec(),
        });
    }
    if !policy.remove_signatures {
        return Err(RewriteError::SignedNeedsConsent {
            signatures: signatures.to_vec(),
        });
    }
    Ok(())
}

impl<'c> Plan<'c> {
    /// Everything up to the first byte written: what goes, what stays and whether that's allowed.
    pub(super) fn prepare(
        changes: RewriteChanges<'_, 'c>, policy: RewritePolicy, replaces_original: bool,
    ) -> RewriteResult<Self> {
        let RewriteChanges {
            reader,
            objects,
            removed_pages,
            removed_objects,
            next_number,
            new_root,
            new_info,
        } = changes;
        if let Some((number, _)) = objects.iter().find(|(_, change)| matches!(change, Change::Reserved)) {
            return Err(RewriteError::ReservedNotWritten { id: (*number, 0) });
        }
        let signatures = reader.signatures()?;
        check_signatures(&signatures, policy, replaces_original)?;
        let (root, root_generation) = match new_root {
            Some(root) => root,
            None => reader
                .index
                .trailer
                .get(b"Root")
                .and_then(Object::as_reference)
                .map_err(|_| RewriteError::InvalidRoot)?,
        };
        let info = new_info.or_else(|| reader.index.trailer.get(b"Info").ok().cloned());
        // Room for the few objects planning itself adds, such as a direct /Outlines made an object of its own.
        let capacity = next_number
            .saturating_add(PLANNED_OBJECTS)
            .min(MAX_OBJECT_NUMBER)
            .saturating_add(1);
        let identity = objects.is_empty() && removed_pages.is_empty() && removed_objects.is_empty();
        let mut plan = Self {
            view: reader.uncached_view(),
            objects,
            policy,
            root,
            info,
            next_number,
            dead: Bits::new(capacity),
            live: Bits::new(capacity),
            seen: Bits::new(capacity),
            edits: HashMap::new(),
            list_arrays: HashSet::new(),
            header_generations: HashMap::new(),
            dead_names: HashSet::new(),
            relocated: BTreeSet::new(),
            missing: BTreeSet::new(),
            page_positions: None,
            report: RemovalReport::default(),
            unsigned: !signatures.is_empty(),
            signatures,
            signature_removal: SignatureRemoval::default(),
            expected_pages: None,
            containers: Containers::default(),
            work: 0,
            work_limit: reader
                .index
                .source_len
                .saturating_mul(WORK_PER_FILE_BYTE)
                .max(WORK_ALLOWANCE),
        };
        if plan.load(root)?.is_none_or(|object| object.dictionary().is_none()) {
            return Err(RewriteError::InvalidRoot);
        }
        for number in &removed_objects {
            if reader
                .index
                .encrypt_object_id
                .is_some_and(|(enc_num, _)| enc_num == *number)
            {
                return Err(RewriteError::InvalidObject {
                    id: reader.index.encrypt_object_id.unwrap(),
                    reason: "the /Encrypt dictionary can't be removed in a rewrite",
                });
            }
            plan.dead.set(*number);
        }
        if plan.dead.get(root) {
            return Err(RewriteError::TrailerTargetMissing {
                id: (root, root_generation),
            });
        }
        // A page or a page-tree node removed as an object is a page removal, with all that goes with one: otherwise /Count and every
        // other reference to it would be left as they were.
        let mut removed_pages = removed_pages;
        if !removed_objects.is_empty() {
            removed_pages.extend(plan.pages_under_removed_objects()?);
        }
        let mut removal = None;
        if !removed_pages.is_empty() {
            removal = Some(plan.plan_page_removal(&removed_pages)?);
        }
        if !plan.signatures.is_empty() {
            plan.plan_signature_removal()?;
        }
        plan.walk(removal)?;
        plan.expected_pages = plan.planned_page_count()?;
        let _ = identity;
        if plan.live.count() > MAX_REWRITE_OBJECTS {
            return Err(RewriteError::TooManyObjects {
                objects: plan.live.count(),
                limit: MAX_REWRITE_OBJECTS,
            });
        }
        if !plan.live.get(root) {
            return Err(RewriteError::TrailerTargetMissing {
                id: (root, root_generation),
            });
        }
        check_signatures(&plan.signatures, policy, replaces_original)?;
        Ok(plan)
    }

    /// Add an object of planning's own, under a new number.
    pub(super) fn add_planned_object(&mut self, object: Object) -> RewriteResult<u32> {
        let number = self.next_number;
        if number >= self.dead.capacity() {
            return Err(RewriteError::ObjectNumberTooLarge {
                number: u64::from(number),
                limit: MAX_OBJECT_NUMBER,
            });
        }
        self.next_number += 1;
        self.objects.insert(number, Change::Object { generation: 0, object });
        Ok(number)
    }

    pub(super) fn charge(&mut self, bytes: u64) -> RewriteResult<()> {
        self.work = self.work.saturating_add(bytes);
        if self.work > self.work_limit {
            return Err(RewriteError::WorkLimitExceeded {
                what: "bytes parsed and inflated",
                limit: self.work_limit,
            });
        }
        Ok(())
    }

    pub(super) fn generation(&self, number: u32) -> u16 {
        match self.objects.get(&number) {
            Some(Change::Object { generation, .. } | Change::Stream { generation, .. }) => *generation,
            Some(Change::Reserved) => 0,
            None => match (
                self.header_generations.get(&number),
                self.view.index.locations.get(&number),
            ) {
                (Some(generation), _) => *generation,
                (None, Some(ObjectLocation64::Normal { generation, .. })) => *generation,
                _ => 0,
            },
        }
    }

    /// Whether anything is there to refer to. A stale entry that points at nothing is found out when it's loaded.
    /// Includes `self.live` because `emit` removes newly added streams from `self.objects` as it writes them in
    /// object-number order, before higher-numbered dictionaries referencing those streams are scrubbed.
    fn exists(&self, number: u32) -> bool {
        self.live.get(number)
            || self.objects.contains_key(&number)
            || matches!(
                self.view.index.locations.get(&number),
                Some(ObjectLocation64::Normal { .. } | ObjectLocation64::Compressed { .. })
            )
    }

    /// Whether a reference to this has to go.
    pub(super) fn gone(&self, number: u32) -> bool {
        self.dead.get(number) || !self.exists(number)
    }

    /// An object as the plan so far has it. `None` if nothing is there, which reads as `null`.
    ///
    /// # Errors
    ///
    /// [`UnreadableObject`](RewriteError::UnreadableObject) if it's there and can't be read.
    pub(super) fn load(&mut self, number: u32) -> RewriteResult<Option<Loaded>> {
        if let Some(edit) = self.edits.get(&number) {
            return Ok(Some(edit.clone()));
        }
        match self.objects.get(&number) {
            Some(Change::Object {
                object: Object::Stream(stream),
                ..
            }) => {
                return Ok(Some(Loaded::Stream(stream.dict.clone(), StreamBody::Given)));
            }
            Some(Change::Object { object, .. }) => return Ok(Some(Loaded::Plain(object.clone()))),
            Some(Change::Stream { dict, .. }) => return Ok(Some(Loaded::Stream(dict.clone(), StreamBody::Given))),
            Some(Change::Reserved) => return Ok(None),
            None => {}
        }
        self.read_source(number)
    }

    /// As [`load`](Self::load), for looking at a structure rather than copying it: what can't be read isn't there.
    /// The walk will still refuse it, if it stays reachable.
    pub(super) fn peek(&mut self, number: u32) -> RewriteResult<Option<Loaded>> {
        match self.load(number) {
            Err(RewriteError::UnreadableObject { .. }) => Ok(None),
            other => other,
        }
    }

    pub(super) fn peek_dict(&mut self, number: u32) -> RewriteResult<Option<Dictionary>> {
        Ok(match self.peek(number)? {
            Some(Loaded::Plain(Object::Dictionary(dict)) | Loaded::Stream(dict, _)) => Some(dict),
            _ => None,
        })
    }

    /// A value with references followed, for looking at it.
    pub(super) fn deref(&mut self, value: &Object) -> RewriteResult<Option<Object>> {
        let Object::Reference((number, _)) = value else {
            return Ok(Some(value.clone()));
        };
        let mut number = *number;
        for _ in 0..DEREFERENCE_LIMIT {
            match self.peek(number)? {
                Some(Loaded::Plain(Object::Reference((next, _)))) => number = next,
                Some(Loaded::Plain(object)) => return Ok(Some(object)),
                Some(Loaded::Stream(dict, _)) => return Ok(Some(Object::Dictionary(dict))),
                None => return Ok(None),
            }
        }
        Ok(None)
    }

    pub(super) fn deref_dict(&mut self, value: Option<&Object>) -> RewriteResult<Option<Dictionary>> {
        let Some(value) = value else {
            return Ok(None);
        };
        Ok(match self.deref(value)? {
            Some(Object::Dictionary(dict)) => Some(dict),
            _ => None,
        })
    }

    /// A page's annotations, unless they're an array object already looked at for another page: a hostile file can give every page the same huge
    /// one, and what's learnt from it the first time is all there is to learn.
    pub(super) fn page_annotations(
        &mut self, page: &Dictionary, seen: &mut HashSet<u32>,
    ) -> RewriteResult<Vec<Object>> {
        match page.get(b"Annots") {
            Ok(Object::Reference((number, _))) if !seen.insert(*number) => Ok(Vec::new()),
            other => self.deref_array(other.ok()),
        }
    }

    pub(super) fn deref_array(&mut self, value: Option<&Object>) -> RewriteResult<Vec<Object>> {
        let Some(value) = value else {
            return Ok(Vec::new());
        };
        Ok(match self.deref(value)? {
            Some(Object::Array(items)) => items,
            _ => Vec::new(),
        })
    }

    /// Parse an object from the file. Nothing parsed is kept: on the corpus that costs a sixth more time, and keeping even 1 MiB of source's worth
    /// of parsed objects cost tens of MiB of footprint on real files.
    fn read_source(&mut self, number: u32) -> RewriteResult<Option<Loaded>> {
        match self.view.index.locations.get(&number).cloned() {
            Some(ObjectLocation64::Normal { generation, .. }) => self.read_normal((number, generation)),
            Some(ObjectLocation64::Compressed { container, index }) => {
                self.read_member((number, 0), container, index).map(Some)
            }
            Some(ObjectLocation64::Free { .. }) | None => Ok(None),
        }
    }

    fn read_normal(&mut self, id: crate::ObjectId) -> RewriteResult<Option<Loaded>> {
        let unreadable = |error: IndexedReaderError| match error {
            IndexedReaderError::Source(error) => RewriteError::Source(error),
            other => RewriteError::UnreadableObject {
                id,
                source: Box::new(other),
            },
        };
        let (id, framed) = self.view.frame_at_header_generation(id);
        if id.1 != self.generation(id.0) {
            self.header_generations.insert(id.0, id.1);
        }
        let (body_offset, source_len, parsed) = match framed {
            Ok(framed) => framed,
            // The entry's offset doesn't hold the object. A viewer that rebuilds finds it nearby, if it's there, and shows it; so does
            // this. One that isn't near is read as null, as PDFium and MuPDF read it, and counted, so it isn't dropped without a word.
            Err(IndexedReaderError::MissingNormalObjectAtXref { .. }) => match self.frame_nearby(id)? {
                Some(framed) => {
                    self.relocated.insert(id.0);
                    framed
                }
                None => {
                    self.missing.insert(id.0);
                    return Ok(None);
                }
            },
            Err(IndexedReaderError::MissingNormalObject { .. }) => return Ok(None),
            Err(error) => return Err(unreadable(error)),
        };
        self.charge(u64::try_from(parsed.consumed).unwrap_or(u64::MAX))?;
        let Some(prefix) = parsed.stream_prefix else {
            let mut object = parsed.object;
            if let Some(state) = self.view.index.encryption_state.as_ref()
                && self.view.index.encrypt_object_id != Some(id)
            {
                crate::encryption::decrypt_object(state, id, &mut object)
                    .map_err(|error| unreadable(IndexedReaderError::Encryption(error.into())))?;
            }
            return Ok(Some(Loaded::Plain(object)));
        };
        let stream_start = body_offset
            .checked_add(u64::try_from(parsed.consumed).unwrap_or(u64::MAX))
            .and_then(|offset| offset.checked_add(prefix))
            .ok_or_else(|| {
                unreadable(IndexedReaderError::InvalidIndirectObject {
                    id,
                    offset: body_offset,
                })
            })?;
        let fallback = parsed.object.as_dict().cloned().ok();
        let mut state = ResolutionState::default();
        let metadata = self.view.finish_stream_metadata(
            id,
            body_offset,
            source_len,
            parsed,
            &mut state,
            StreamSpanPolicy::Encoded(self.view.limits.max_encoded_stream_bytes),
        );
        let mut loaded = match metadata {
            Ok(FramedStreamMetadata::Span {
                dictionary,
                encoded_start,
                encoded_len,
            }) => Loaded::Stream(
                dictionary,
                StreamBody::Source {
                    start: encoded_start,
                    length: encoded_len,
                },
            ),
            Err(StreamMetadataError::EncodedLimit { id, length, limit }) => {
                return Err(unreadable(IndexedReaderError::StreamLimitExceeded {
                    id,
                    length,
                    limit,
                }));
            }
            Err(error) => {
                let error = error.into_reader_error();
                match (&error, fallback) {
                    (
                        IndexedReaderError::MissingEndstream { .. } | IndexedReaderError::NegativeStreamLength { .. },
                        Some(dictionary),
                    ) => self.stream_by_scanning(id, dictionary, stream_start, source_len)?,
                    _ => return Err(unreadable(error)),
                }
            }
            // A wrong /Length. PDFium looks for `endstream`, so what it draws comes from there, and the new file has to hold the same bytes.
            Ok(
                FramedStreamMetadata::MissingLength { dictionary, .. }
                | FramedStreamMetadata::Scalar(Object::Dictionary(dictionary)),
            ) => self.stream_by_scanning(id, dictionary, stream_start, source_len)?,
            Ok(FramedStreamMetadata::Scalar(object)) => Loaded::Plain(object),
        };
        if let Some(enc_state) = self.view.index.encryption_state.as_ref()
            && self.view.index.encrypt_object_id != Some(id)
        {
            match &mut loaded {
                Loaded::Plain(object) => {
                    crate::encryption::decrypt_object(enc_state, id, object)
                        .map_err(|error| unreadable(IndexedReaderError::Encryption(error.into())))?;
                }
                Loaded::Stream(dict, _) => {
                    crypto::decrypt_dictionary(enc_state, id, dict)
                        .map_err(|error| unreadable(IndexedReaderError::Encryption(error.into())))?;
                }
            }
        }
        Ok(Some(loaded))
    }

    /// Look for an object's header within a few KiB of where its entry says it is, the way a viewer that rebuilds would find it, and frame it there.
    fn frame_nearby(&mut self, id: crate::ObjectId) -> RewriteResult<Option<(u64, u64, ParsedObject)>> {
        const WINDOW: u64 = 4 * 1_024;
        let Some(ObjectLocation64::Normal { offset, .. }) = self.view.index.locations.get(&id.0).cloned() else {
            return Ok(None);
        };
        let source_len = self.view.index.source_len;
        let center = self.view.index.source_origin.saturating_add(offset).min(source_len);
        let start = center.saturating_sub(WINDOW);
        let window = self
            .view
            .source
            .read_range(start, (source_len - start).min(2 * WINDOW), 2 * WINDOW)?;
        self.charge(window.len() as u64)?;
        let header = format!("{} {} obj", id.0, id.1);
        let mut nearest: Option<usize> = None;
        let mut at = 0;
        while let Some(found) = window[at..]
            .windows(header.len())
            .position(|candidate| candidate == header.as_bytes())
        {
            let position = at + found;
            let starts_token =
                position == 0 || is_pdf_whitespace(window[position - 1]) || is_pdf_delimiter(window[position - 1]);
            let distance = |position: usize| (start + position as u64).abs_diff(center);
            if starts_token && nearest.is_none_or(|best| distance(position) < distance(best)) {
                nearest = Some(position);
            }
            at = position + 1;
        }
        let Some(position) = nearest else {
            return Ok(None);
        };
        let Some((actual, header_bytes)) = parse_indirect_header(&window[position..]) else {
            return Ok(None);
        };
        if actual != id {
            return Ok(None);
        }
        let body_offset = start + (position + header_bytes) as u64;
        match self.view.resolve_body_frame(id, body_offset, source_len) {
            Ok(parsed) => Ok(Some((body_offset, source_len, parsed))),
            Err(IndexedReaderError::Source(error)) => Err(error.into()),
            Err(_) => Ok(None),
        }
    }

    /// Find a stream's end the way a viewer does when `/Length` is wrong, reading in pieces. Each piece is charged, so a
    /// file full of such streams can't make this quadratic.
    fn stream_by_scanning(
        &mut self, id: crate::ObjectId, dictionary: Dictionary, start: u64, source_len: u64,
    ) -> RewriteResult<Loaded> {
        const MARKER: &[u8] = b"endstream";
        let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
        let mut position = start;
        let mut found = None;
        while position < source_len && found.is_none() {
            let step =
                usize::try_from(source_len - position).map_or(COPY_CHUNK_BYTES, |left| left.min(COPY_CHUNK_BYTES));
            self.view.source.read_exact_at(position, &mut buffer[..step])?;
            self.charge(step as u64)?;
            found = buffer[..step]
                .windows(MARKER.len())
                .position(|window| window == MARKER)
                .map(|at| position + at as u64);
            if step < COPY_CHUNK_BYTES {
                break;
            }
            position += (COPY_CHUNK_BYTES - MARKER.len()) as u64;
        }
        let Some(end) = found else {
            return Err(RewriteError::UnreadableObject {
                id,
                source: Box::new(IndexedReaderError::MissingEndstream { id }),
            });
        };
        // The line ending before `endstream` isn't data.
        let mut length = end - start;
        if length > 0 {
            let mut tail = [0_u8; 2];
            let probe = length.min(2) as usize;
            self.view.source.read_exact_at(end - probe as u64, &mut tail[..probe])?;
            if tail[..probe].ends_with(b"\r\n") {
                length -= 2;
            } else if tail[..probe].ends_with(b"\n") || tail[..probe].ends_with(b"\r") {
                length -= 1;
            }
        }
        Ok(Loaded::Stream(dictionary, StreamBody::Source { start, length }))
    }

    fn read_member(&mut self, id: crate::ObjectId, container: u32, index: u32) -> RewriteResult<Loaded> {
        let unreadable = |source: IndexedReaderError| match source {
            IndexedReaderError::Source(error) => RewriteError::Source(error),
            source => RewriteError::UnreadableObject {
                id,
                source: Box::new(source),
            },
        };
        let container_id = (container, 0);
        if !self.containers.retained.iter().any(|entry| entry.number == container) {
            let mut state = ResolutionState::default();
            let object = self.view.resolve_normal(container_id, &mut state).map_err(unreadable)?;
            let Object::Stream(stream) = object else {
                return Err(unreadable(IndexedReaderError::ObjectStreamContainerNotStream {
                    id,
                    container: container_id,
                }));
            };
            let member_error = |source| {
                unreadable(IndexedReaderError::ObjectStreamMember {
                    id,
                    container: container_id,
                    index,
                    source,
                })
            };
            let limit = usize::try_from(self.view.limits.max_stream_bytes).unwrap_or(usize::MAX);
            let decoded = ObjectStream::decode_selected_member_source(&stream, Some(limit))
                .map_err(member_error)?
                .into_owned();
            self.charge((stream.content.len() + decoded.len()) as u64)?;
            let first = stream
                .dict
                .get(b"First")
                .and_then(Object::as_i64)
                .ok()
                .and_then(|first| usize::try_from(first).ok());
            let count = stream.dict.get(b"N").and_then(Object::as_i64).ok();
            let (Some(first), Some(count)) = (first, count) else {
                return Err(member_error(crate::Error::InvalidObjectStream(
                    "invalid object stream /First or /N".to_string(),
                )));
            };
            // Indexed once, since a stream can hold a million members and reading through its header for each would be quadratic.
            let members = crate::object_stream::SelectedObjectStream::from_decoded_parts(first, count, decoded)
                .map_err(member_error)?;
            self.containers.bytes += members.retained_bytes();
            self.containers.retained.push_back(RetainedContainer {
                number: container,
                members,
            });
            while self.containers.bytes > RETAINED_CONTAINER_BYTES && self.containers.retained.len() > 1 {
                if let Some(evicted) = self.containers.retained.pop_front() {
                    self.containers.bytes -= evicted.members.retained_bytes();
                }
            }
        }
        let entry = self
            .containers
            .retained
            .iter()
            .find(|entry| entry.number == container)
            .expect("the container was just made sure of");
        let member_error = |source| {
            unreadable(IndexedReaderError::ObjectStreamMember {
                id,
                container: container_id,
                index,
                source,
            })
        };
        let member = entry.members.member_slice(id, index).map_err(member_error)?;
        // Charged for what the parse went through, which is where a hostile file's cost is: the same huge member reached a thousand
        // times. The slice runs to the end of the stream, so its length would charge for every member after this one too.
        let parsed = crate::parser::direct_object_with_consumed(member);
        let consumed = parsed.as_ref().map_or(member.len(), |(consumed, _)| *consumed) as u64;
        self.work = self.work.saturating_add(consumed);
        if self.work > self.work_limit {
            return Err(RewriteError::WorkLimitExceeded {
                what: "bytes parsed and inflated",
                limit: self.work_limit,
            });
        }
        let object = parsed.map(|(_, object)| object).ok_or_else(|| {
            member_error(crate::Error::InvalidObjectStream(
                "selected object stream member is truncated or invalid".to_string(),
            ))
        })?;
        Ok(Loaded::Plain(object))
    }

    /// An object as it'll be written: with no `/Length`, which is stated when it's written, and nothing that refers to
    /// something gone. `None` if it means nothing any more.
    pub(super) fn load_for_output(&mut self, number: u32) -> RewriteResult<Option<Loaded>> {
        let Some(mut loaded) = self.load(number)? else {
            return Ok(None);
        };
        if self.unsigned
            && let Some(dict) = loaded.dictionary()
        {
            // Whatever is left of a signature that the removal didn't reach by its field: a dictionary in an object stream, a widget
            // somewhere else.
            // A signature field with a value; a blank one, which nobody has signed, isn't a signature and stays.
            let is_signature_field = matches!(dict.get(b"FT"), Ok(Object::Name(name)) if name == b"Sig")
                && (dict.has(b"V") || dict.has(b"Lock") || dict.has(b"SV"));
            if super::signatures::is_signature_dictionary(dict).is_some() || is_signature_field {
                let dict = dict.clone();
                self.note_signature_dictionary(Some(number), &dict);
                return Ok(None);
            }
        }
        match &mut loaded {
            Loaded::Stream(dict, _) => {
                // An old object stream holds its neighbours as they were, and a cross-reference stream old offsets. Whatever refers to
                // one, copying it would bring all of that back.
                if dict.has_type(b"ObjStm") || dict.has_type(b"XRef") {
                    return Ok(None);
                }
                dict.remove(b"Length");
                self.scrub_dict(dict);
            }
            Loaded::Plain(Object::Dictionary(dict)) => {
                if !self.scrub_dict(dict) {
                    return Ok(None);
                }
            }
            Loaded::Plain(Object::Array(items)) => {
                if self.list_arrays.contains(&number) {
                    self.scrub_list(b"", items, false);
                } else if self.is_gone_destination(items) {
                    return Ok(None);
                } else {
                    self.scrub_array(items);
                }
            }
            Loaded::Plain(Object::Reference((target, _))) => {
                if self.gone(*target) {
                    return Ok(None);
                }
            }
            Loaded::Plain(_) => {}
        }
        Ok(Some(loaded))
    }

    fn is_gone_destination(&self, items: &[Object]) -> bool {
        matches!(items, [Object::Reference((target, _)), Object::Name(_), ..] if self.gone(*target))
    }

    /// Drop everything in a dictionary that refers to something gone. False if what's left means nothing.
    pub(super) fn scrub_dict(&self, dict: &mut Dictionary) -> bool {
        let is_gone_ref = |value: &Object| matches!(value, Object::Reference((target, _)) if self.gone(*target));
        let page_gone = dict.get(b"Pg").is_ok_and(is_gone_ref);
        let object_gone = dict.get(b"Obj").is_ok_and(is_gone_ref);
        let is_content_reference = dict.has_type(b"MCR") || dict.has_type(b"OBJR");
        if is_content_reference && (page_gone || object_gone) {
            return false;
        }
        let is_goto = matches!(dict.get(b"S"), Ok(Object::Name(name)) if name == b"GoTo");
        // A position in another file means nothing here.
        let remote = matches!(dict.get(b"S"), Ok(Object::Name(name)) if name == b"GoToR" || name == b"GoToE" || name == b"Launch");
        let held_target = is_goto && dict.has(b"D");
        let dead_names = &self.dead_names;
        let names_gone = |value: &Object| match value {
            Object::String(name, _) | Object::Name(name) => dead_names.contains(name),
            _ => false,
        };
        let name_target_gone = !dead_names.is_empty();
        dict.as_hashmap_mut().retain(|key, value| {
            if name_target_gone && (key == b"Dest" || (is_goto && key == b"D")) && names_gone(value) {
                return false;
            }
            if !remote
                && let Object::Array(items) = value
                && !self.renumber_destination(items)
            {
                return false;
            }
            self.scrub_entry(key, value, page_gone)
        });
        // A jump with nowhere to go. The rest of its chain, if any, has no way of being run without it.
        !(held_target && !dict.has(b"D"))
    }

    fn scrub_entry(&self, key: &[u8], value: &mut Object, page_gone: bool) -> bool {
        match value {
            Object::Reference((target, _)) => !self.gone(*target),
            Object::Integer(_) => !(page_gone && key == b"K"),
            Object::Array(items) => {
                if LIST_KEYS.contains(&key) {
                    self.scrub_list(key, items, page_gone);
                    true
                } else if self.is_gone_destination(items) {
                    false
                } else {
                    self.scrub_array(items);
                    true
                }
            }
            Object::Dictionary(inner) => {
                let is_structure_kid = key == b"K";
                if is_structure_kid && !self.structure_kid_stays(inner, page_gone) {
                    return false;
                }
                self.scrub_dict(inner)
            }
            _ => true,
        }
    }

    fn structure_kid_stays(&self, kid: &Dictionary, page_gone: bool) -> bool {
        !(page_gone && (kid.has_type(b"MCR") || kid.has_type(b"OBJR")) && !kid.has(b"Pg"))
    }

    /// A destination given as a page's position, `[3 /Fit]`, moved to where that page is now. False if its page is gone. Anything else is left alone.
    fn renumber_destination(&self, items: &mut [Object]) -> bool {
        let Some(positions) = &self.page_positions else {
            return true;
        };
        let [Object::Integer(position), Object::Name(fit), ..] = items else {
            return true;
        };
        if !DESTINATION_FITS.contains(&fit.as_slice()) {
            return true;
        }
        match usize::try_from(*position)
            .ok()
            .and_then(|position| positions.get(position))
        {
            Some(Some(now)) => {
                items[0] = Object::Integer(*now);
                true
            }
            Some(None) => false,
            None => true,
        }
    }

    fn scrub_array(&self, items: &mut [Object]) {
        for item in items {
            if let Object::Array(inner) = item
                && !self.renumber_destination(inner)
            {
                *item = Object::Null;
                continue;
            }
            match item {
                Object::Reference((target, _)) if self.gone(*target) => *item = Object::Null,
                Object::Array(inner) => {
                    if self.is_gone_destination(inner) {
                        *item = Object::Null;
                    } else {
                        self.scrub_array(inner);
                    }
                }
                Object::Dictionary(inner) => {
                    if !self.scrub_dict(inner) {
                        *item = Object::Null;
                    }
                }
                _ => {}
            }
        }
    }

    fn scrub_list(&self, key: &[u8], items: &mut Vec<Object>, page_gone: bool) {
        items.retain_mut(|item| match item {
            Object::Reference((target, _)) => !self.gone(*target),
            Object::Integer(_) => !(page_gone && key == b"K"),
            Object::Array(inner) => {
                self.scrub_list(key, inner, page_gone);
                true
            }
            Object::Dictionary(inner) => {
                if key == b"K" && !self.structure_kid_stays(inner, page_gone) {
                    return false;
                }
                let had_kids = key == b"K" && inner.has(b"K");
                let link_with_target = key == b"Annots"
                    && matches!(inner.get(b"Subtype"), Ok(Object::Name(name)) if name == b"Link")
                    && (inner.has(b"Dest") || inner.has(b"A"));
                if !self.scrub_dict(inner) {
                    return false;
                }
                // A link with nowhere to go. One that's an object of its own was dealt with before this.
                if link_with_target && !inner.has(b"Dest") && !inner.has(b"A") {
                    return false;
                }
                // A direct structure element with nothing left, which nothing else can remove since nothing can name it.
                let lost_kids = had_kids
                    && match inner.get(b"K") {
                        Ok(Object::Array(kids)) => kids.is_empty(),
                        Ok(_) => false,
                        Err(_) => true,
                    };
                !lost_kids
            }
            _ => true,
        });
    }

    fn note_list_arrays(&mut self, dict: &Dictionary) {
        for (key, value) in dict.iter() {
            if let Object::Reference((target, _)) = value
                && LIST_KEYS.contains(&key.as_slice())
            {
                self.list_arrays.insert(*target);
            }
        }
    }

    fn enqueue_references(&mut self, object: &Object, next: &mut Vec<u32>) -> RewriteResult<()> {
        match object {
            Object::Reference((number, _)) => self.enqueue(*number, next)?,
            Object::Array(items) => {
                for item in items {
                    self.enqueue_references(item, next)?;
                }
            }
            Object::Dictionary(dict) => {
                self.note_signature_dictionary(None, dict);
                self.note_list_arrays(dict);
                for (_, value) in dict.iter() {
                    self.enqueue_references(value, next)?;
                }
            }
            _ => {}
        }
        Ok(())
    }

    fn enqueue(&mut self, number: u32, next: &mut Vec<u32>) -> RewriteResult<()> {
        if number > MAX_OBJECT_NUMBER {
            return Err(RewriteError::ObjectNumberTooLarge {
                number: u64::from(number),
                limit: MAX_OBJECT_NUMBER,
            });
        }
        if self.seen.set(number) {
            next.push(number);
        }
        Ok(())
    }

    /// Follow references from what's queued. Each round goes in the order of the file's object streams, so a stream is decoded
    /// as few times as can be however far apart the references are.
    pub(super) fn reach(
        &mut self, mut frontier: Vec<u32>, mut pruner: Option<&mut Pruner>, hold_back: Option<&[u8]>,
    ) -> RewriteResult<()> {
        while !frontier.is_empty() {
            let locations = &self.view.index.locations;
            frontier.sort_by_cached_key(|number| match locations.get(number) {
                Some(ObjectLocation64::Compressed { container, .. }) => (*container, *number),
                _ => (u32::MAX, *number),
            });
            let mut next = Vec::new();
            for number in frontier {
                let Some(mut loaded) = self.load_for_output(number)? else {
                    // Whatever refers to this has to lose the reference, since it won't be there.
                    self.dead.set(number);
                    continue;
                };
                self.live.set(number);
                if number == self.root
                    && let (Some(key), Loaded::Plain(Object::Dictionary(dict))) = (hold_back, &mut loaded)
                {
                    dict.remove(key);
                }
                if let Some(pruner) = pruner.as_deref_mut()
                    && let Some(dict) = loaded.dictionary()
                {
                    pruner.note_reached(number, dict);
                }
                match loaded {
                    Loaded::Plain(object) => self.enqueue_top_level(number, object, &mut next)?,
                    Loaded::Stream(dict, _) => {
                        self.enqueue_top_level(number, Object::Dictionary(dict), &mut next)?;
                    }
                }
            }
            frontier = next;
        }
        Ok(())
    }

    fn enqueue_top_level(&mut self, number: u32, object: Object, next: &mut Vec<u32>) -> RewriteResult<()> {
        let Object::Dictionary(dict) = &object else {
            return self.enqueue_references(&object, next);
        };
        self.note_signature_dictionary(Some(number), dict);
        self.note_list_arrays(dict);
        for (_, value) in dict.iter() {
            self.enqueue_references(value, next)?;
        }
        Ok(())
    }

    pub(super) fn roots(&mut self) -> RewriteResult<Vec<u32>> {
        self.seen.clear();
        self.live.clear();
        let mut roots = Vec::new();
        self.enqueue(self.root, &mut roots)?;
        if let Some(mut info) = self.info.take() {
            match &mut info {
                Object::Reference((number, _)) => {
                    let number = *number;
                    if !self.gone(number) {
                        self.enqueue(number, &mut roots)?;
                    }
                }
                Object::Dictionary(dict) => {
                    self.scrub_dict(dict);
                    let value = Object::Dictionary(dict.clone());
                    self.enqueue_references(&value, &mut roots)?;
                }
                _ => {}
            }
            self.info = Some(info);
        }
        Ok(roots)
    }

    /// Settle what goes in the file. Without pages removed that's one walk. With them, what's reachable decides which layers go,
    /// and shared resources can go through more than one walk: each can only find more that's used, so it settles.
    fn walk(&mut self, removal: Option<PageRemoval>) -> RewriteResult<()> {
        let Some(removal) = removal else {
            let roots = self.roots()?;
            return self.reach(roots, None, None);
        };
        const LAYERS: &[u8] = b"OCProperties";
        let mut pruner = self.start_pruner(&removal);
        self.settle_pruning(&mut pruner, LAYERS)?;
        self.finish_pruner(pruner);

        // A layer nothing kept can reach goes. Only now is it known what's reachable without the list of layers itself.
        let catalog = self.peek_dict(self.root)?;
        let layers = catalog.as_ref().and_then(|catalog| catalog.get(LAYERS).ok()).cloned();
        if let Some(layers) = layers {
            let dict = self.deref_dict(Some(&layers))?;
            for group in self.deref_array(dict.as_ref().and_then(|dict| dict.get(b"OCGs").ok()))? {
                if let Object::Reference((number, _)) = group
                    && !self.live.get(number)
                    && self.dead.set(number)
                {
                    self.report.optional_content_groups += 1;
                }
            }
            let mut value = layers;
            match &mut value {
                Object::Dictionary(dict) => {
                    self.scrub_dict(dict);
                }
                Object::Reference((number, _)) if self.gone(*number) => value = Object::Null,
                _ => {}
            }
            let mut next = Vec::new();
            self.enqueue_references(&value, &mut next)?;
            self.reach(next, None, None)?;
        }
        Ok(())
    }
}
