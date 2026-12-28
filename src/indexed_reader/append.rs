//! The append writer: new and changed objects written as an incremental update.
//!
//! This is the only way this fork's indexed route changes a PDF. It adds bytes at the end and
//! never touches one before them, so a signature over the earlier bytes stays over the same
//! bytes. It works from an open [`IndexedReader`] and a streaming output:
//!
//! - **Memory** is proportional to what's written: about 40 bytes for each new object, a 64 KiB
//!   output buffer, and one 64 KiB buffer while copying. The original file is read in 64 KiB
//!   pieces.
//! - **Objects go out as they're given**, so a large stream can be written from any [`Read`] and is
//!   never in memory whole ([`AppendWriter::write_stream_from`]).
//! - **The cross-reference section matches the file's own form.** A table for a table or a hybrid
//!   file, a stream for a stream file. A hybrid's new table carries no `/XRefStm`, since its
//!   supplement belongs to the section it came with, which the `/Prev` still reaches.
//! - **Offsets come from the writer**, returned for each object, so nothing later has to search
//!   the tail for them, which attacker text could confuse.
//!
//! # What it refuses
//!
//! Each of these is a file where an append could damage the document or claim more than it knows,
//! so [`IndexedReader::check_appendable`] refuses it before a byte is written:
//!
//! - **A rebuilt index.** A file opened by rescanning has no `/Prev` to chain from. An update to it
//!   would leave the old sections unreachable.
//! - **Encryption.** New strings and streams would have to be encrypted with the file's key, and
//!   none of that is built here. Written in the clear, they'd read back as garbage.
//! - **A `%PDF-` header that isn't at byte 0.** Offsets in such a file count from the header, and
//!   not every reader agrees on that.
//! - **A `/Prev` loop.** The walk stops at the loop, so older sections were never read.
//! - **A full chain.** One more section than [`IndexedReaderOptions::max_xref_sections`] couldn't be
//!   opened afterwards.
//! - **An ambiguous hybrid.** A `/XRefStm` that redefines an object its own table has live, or one on
//!   a stream section. Readers differ on which wins, and this writer can't tell which one a later
//!   signature's checker would believe.
//! - **A `/Root` that doesn't resolve to a dictionary.** Such a file only looks like a document.
//!
//! Limits are refused too: a table's 10-digit offsets, and object numbers past what PDFium reads.

use std::io::{BufWriter, Read, Write};

use sha2::{Digest, Sha256};

use super::revisions::{ADDED_LINE_ENDING, COPY_CHUNK_BYTES, CopyError, copy_prefix};
use super::*;
use crate::writer::Writer;

/// PDFium ignores object numbers above this (`CPDF_Parser::kMaxObjectNumber`).
pub(super) const MAX_OBJECT_NUMBER: u32 = 4 * 1_024 * 1_024;
/// Objects in one update. At 20 bytes each their table stays well inside the 16 MiB the reader
/// allows one section, so an update can always be read back.
const MAX_UPDATE_OBJECTS: usize = 500_000;
/// A classic table's offset field is 10 digits.
pub(super) const MAX_TABLE_OFFSET: u64 = 9_999_999_999;
/// Arrays and dictionaries one object can nest and still be read back: one less than the parser's limit,
/// which it reaches at the 100th level.
const MAX_OBJECT_CONTAINERS: usize = crate::reader::MAX_BRACKET - 1;
/// What's dropped from the old trailer: entries this update states again, and entries that describe
/// the old section's own stream rather than the document.
const TRAILER_KEYS_NOT_CARRIED: [&[u8]; 13] = [
    b"Size",
    b"Prev",
    b"XRefStm",
    b"Type",
    b"W",
    b"Index",
    b"Length",
    b"Filter",
    b"DecodeParms",
    b"DL",
    b"F",
    b"FFilter",
    b"FDecodeParms",
];

/// Trailer entries an update may set to something new, so they aren't compared with the old trailer.
const TRAILER_KEYS_AN_UPDATE_SETS: [&[u8]; 3] = [b"Root", b"Info", b"ID"];

/// Result of an append operation.
pub type AppendResult<T> = std::result::Result<T, AppendError>;

/// Why an append was refused or failed. If this comes back, no finished update exists: at worst
/// `out` holds an unfinished tail, which [`append_atomically`] deletes for you.
#[derive(Debug, Error)]
#[non_exhaustive]
pub enum AppendError {
    #[error("can't append: this file's cross-reference data is damaged and was rebuilt by a scan")]
    RecoveredIndex,
    #[error("can't append: this file is encrypted, and writing encrypted updates isn't supported")]
    Encrypted,
    #[error("can't append: the PDF header starts at byte {offset}, not byte 0")]
    HeaderNotAtStart { offset: u64 },
    #[error("can't append: this file's /Prev chain has a loop")]
    PrevLoop,
    #[error("can't append: this file already has {sections} sections, and one more couldn't be opened")]
    ChainFull { sections: usize },
    #[error("can't append: this file's /XRefStm can be read two ways (object {object})")]
    AmbiguousHybrid { object: u32 },
    #[error("can't append: the trailer's /Root isn't a reference to a dictionary")]
    InvalidRoot,
    #[error("can't append: offset {offset} doesn't fit a cross-reference table's 10 digits")]
    OffsetTooLarge { offset: u64 },
    #[error("can't append: object number {number} is above the limit of {limit}")]
    ObjectNumberTooLarge { number: u64, limit: u32 },
    #[error("can't append: one update can hold at most {limit} objects")]
    TooManyObjects { limit: usize },
    #[error("the appended output exceeded the caller's limit of {limit} bytes")]
    OutputTooLarge { limit: u64 },
    #[error("object {id:?} isn't in this file and wasn't reserved with allocate()")]
    UnknownObject { id: crate::ObjectId },
    #[error("object {id:?} is free. Use a new number from allocate()")]
    ObjectIsFree { id: crate::ObjectId },
    #[error("object {id:?} has generation {expected} in this file")]
    GenerationMismatch { id: crate::ObjectId, expected: u16 },
    #[error("object {id:?} was already written in this update")]
    AlreadyWritten { id: crate::ObjectId },
    #[error("object {id:?} is an object stream with live members. Replacing it would lose them")]
    ObjectStreamContainer { id: crate::ObjectId },
    #[error("object {id:?} can't be written: {reason}")]
    InvalidObject { id: crate::ObjectId, reason: &'static str },
    #[error("stream {id:?} declared {declared} bytes, and its reader gave a different number")]
    StreamLengthMismatch { id: crate::ObjectId, declared: u64 },
    #[error("object {id:?} was reserved and never written")]
    ReservedNotWritten { id: crate::ObjectId },
    #[error("the trailer would name object {id:?}, which isn't in the file")]
    TrailerTargetMissing { id: crate::ObjectId },
    #[error("an update has to hold at least one object")]
    EmptyUpdate,
    #[error("an earlier write failed, so this update can't be finished")]
    Abandoned,
    #[error("the file at {path:?} isn't the one this document was opened from, or it has changed since")]
    TargetChanged { path: std::path::PathBuf },
    #[error("there is already a file at {path:?}")]
    TargetExists { path: std::path::PathBuf },
    #[error("this document wasn't opened from a whole file on disk, so it can't replace one")]
    TargetIdentityUnknown,
    #[error("{path:?} isn't a regular file, so it can't be replaced")]
    TargetNotAFile { path: std::path::PathBuf },
    #[error("{path:?} is read-only")]
    TargetReadOnly { path: std::path::PathBuf },
    #[error("{path:?} has {links} hard links, and replacing it would leave the others with the old bytes")]
    TargetHasHardLinks { path: std::path::PathBuf, links: u64 },
    #[error("the step that prepares the replacement file failed")]
    PrepareReplacement(#[source] std::io::Error),
    #[error("the written file failed its check: {reason}")]
    VerificationFailed { reason: &'static str },
    #[error(transparent)]
    Reader(#[from] IndexedReaderError),
    #[error("couldn't read the original file")]
    Source(#[from] SourceError),
    #[error("couldn't write the output")]
    Io(#[from] std::io::Error),
}

/// Where one object went.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct AppendedObject {
    pub id: crate::ObjectId,
    /// Offset of its `N G obj` from the start of the file.
    pub offset: u64,
    /// Bytes from `N G obj` through `endobj` and its line ending.
    pub length: u64,
}

/// What a finished update wrote.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub struct AppendSummary {
    /// Length of the file before the update. These bytes didn't change.
    pub previous_len: u64,
    /// Length with the update.
    pub new_len: u64,
    /// The update's cross-reference section, which `startxref` names.
    pub xref_offset: u64,
    /// The `/Prev` it states.
    pub prev: u64,
    /// The `/Size` it states.
    pub size: u64,
    /// The objects the caller wrote, in number order. A cross-reference stream's own object isn't
    /// among them.
    pub objects: Vec<AppendedObject>,
    /// SHA-256 of every byte the update added, which is everything from `previous_len` to `new_len`.
    pub added_bytes_sha256: [u8; 32],
}

impl IndexedReader {
    /// Whether this file can take an incremental update, and if not, why.
    ///
    /// The checks cost resolving the catalog and nothing more, so a caller can use this to turn Save
    /// off before anyone edits anything.
    ///
    /// # Errors
    ///
    /// One of the refusals listed in the [module docs](self).
    pub fn check_appendable(&self) -> AppendResult<()> {
        let index = &self.index;
        self.whole_file_source().validate_unchanged()?;
        if index.recovered {
            return Err(AppendError::RecoveredIndex);
        }
        if crypto::validate_writable_encryption(self).is_err() {
            return Err(AppendError::Encrypted);
        }
        if index.source_origin != 0 {
            return Err(AppendError::HeaderNotAtStart {
                offset: index.source_origin,
            });
        }
        if index.chain.has_loop {
            return Err(AppendError::PrevLoop);
        }
        if index.chain.sections >= self.options.max_xref_sections {
            return Err(AppendError::ChainFull {
                sections: index.chain.sections,
            });
        }
        if let Some(object) = index.chain.ambiguous_hybrid {
            return Err(AppendError::AmbiguousHybrid { object });
        }
        let root = index
            .trailer
            .get(b"Root")
            .and_then(Object::as_reference)
            .map_err(|_| AppendError::InvalidRoot)?;
        match self.resolve_object(root) {
            Ok(Object::Dictionary(_)) => {}
            Err(IndexedReaderError::Source(error)) => return Err(error.into()),
            _ => return Err(AppendError::InvalidRoot),
        }
        if index.xref_type == IndexXrefType::Table && index.source_len > MAX_TABLE_OFFSET {
            return Err(AppendError::OffsetTooLarge {
                offset: index.source_len,
            });
        }
        Ok(())
    }

    /// Check a finished update against what the writer says it wrote, and return a reader of the
    /// new file: a bad update is worse than none, so nothing should replace the original
    /// before this passes.
    ///
    /// Compares every original byte, in small pieces. Checks that the new file's chain starts at
    /// the update and reaches the old one, that its trailer carries what the old one had, that every
    /// object written is where the summary says and parses, and that every other object is exactly
    /// where it was. Then every added byte is compared with what was written, by hash and in small pieces. So nothing is left unread, on
    /// either side of the join, and none of it is held in memory.
    ///
    /// # Errors
    ///
    /// [`VerificationFailed`](AppendError::VerificationFailed) naming what didn't match, or a reader
    /// error if the new file doesn't open.
    pub fn verify_appended(
        &self, appended: Arc<dyn RandomAccessSource>, summary: &AppendSummary,
    ) -> AppendResult<IndexedReader> {
        let failed = |reason| Err(AppendError::VerificationFailed { reason });
        if appended.len()? != summary.new_len || summary.previous_len != self.index.source_len {
            return failed("its length isn't what was written");
        }
        let original = self.whole_file_source();
        let mut before = vec![0_u8; COPY_CHUNK_BYTES];
        let mut after = vec![0_u8; COPY_CHUNK_BYTES];
        let mut position = 0_u64;
        while position < summary.previous_len {
            let step = usize::try_from(summary.previous_len - position)
                .map_or(COPY_CHUNK_BYTES, |left| left.min(COPY_CHUNK_BYTES));
            original.read_exact_at(position, &mut before[..step])?;
            appended.read_exact_at(position, &mut after[..step])?;
            if before[..step] != after[..step] {
                return failed("the original bytes changed");
            }
            position += u64::try_from(step).unwrap_or(u64::MAX);
        }
        drop((before, after));

        let reader = crypto::open_verified_output(self, appended)
            .map_err(|reason| AppendError::VerificationFailed { reason })?;
        let index = &reader.index;
        if index.recovered {
            return failed("it needed a rescan to open");
        }
        if index.xref_start != summary.xref_offset {
            return failed("startxref doesn't name the new section");
        }
        if trailer_offset(&index.trailer, b"Prev", "Prev")? != Some(self.index.xref_start) {
            return failed("/Prev doesn't name the old section");
        }
        if index.declared_size < self.index.declared_size || index.declared_size != summary.size {
            return failed("/Size is wrong");
        }

        // A carried trailer entry has to come through unchanged. The trailer is what every reader starts
        // from, and one entry it can't read costs the whole file.
        for (key, value) in self.index.trailer.iter() {
            if !TRAILER_KEYS_NOT_CARRIED.contains(&key.as_slice())
                && !TRAILER_KEYS_AN_UPDATE_SETS.contains(&key.as_slice())
                && index.trailer.get(key).ok() != Some(value)
            {
                return failed("a trailer entry changed");
            }
        }
        if let Ok(Object::Array(before)) = self.index.trailer.get(b"ID")
            && matches!(before.as_slice(), [Object::String(..), Object::String(..)])
        {
            let now = index.trailer.get(b"ID").and_then(Object::as_array);
            if now.map(|now| now.first()).ok().flatten() != before.first() {
                return failed("the permanent /ID changed");
            }
        }

        let mut written = BTreeMap::new();
        for object in &summary.objects {
            let found = index.locations.get(&object.id.0);
            if found
                != Some(&ObjectLocation64::Normal {
                    offset: object.offset,
                    generation: object.id.1,
                })
            {
                return failed("an object isn't where it was written");
            }
            let header = format!("{} {} obj", object.id.0, object.id.1);
            let probe = reader.whole_file_source().read_range(
                object.offset,
                u64::try_from(header.len()).unwrap_or(u64::MAX),
                INDIRECT_HEADER_LIMIT,
            )?;
            if probe != header.as_bytes() {
                return failed("an object's header isn't at its offset");
            }
            if !reader.written_object_parses(object.id) {
                return failed("an object that was written can't be read back");
            }
            written.insert(object.id.0, ());
        }
        for (number, location) in &self.index.locations {
            if !written.contains_key(number) && index.locations.get(number) != Some(location) {
                return failed("an object that wasn't written moved");
            }
        }
        let root =
            index
                .trailer
                .get(b"Root")
                .and_then(Object::as_reference)
                .map_err(|_| AppendError::VerificationFailed {
                    reason: "/Root is gone",
                })?;
        if !matches!(reader.resolve_object(root), Ok(Object::Dictionary(_))) {
            return failed("/Root no longer resolves");
        }
        // Last, because it only says that something changed, and the checks above say what. In pieces, however large the update.
        let mut hash = Sha256::new();
        let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
        let mut position = summary.previous_len;
        while position < summary.new_len {
            let step =
                usize::try_from(summary.new_len - position).map_or(COPY_CHUNK_BYTES, |left| left.min(COPY_CHUNK_BYTES));
            reader
                .whole_file_source()
                .read_exact_at(position, &mut buffer[..step])?;
            hash.update(&buffer[..step]);
            position += u64::try_from(step).unwrap_or(u64::MAX);
        }
        if <[u8; 32]>::from(hash.finalize()) != summary.added_bytes_sha256 {
            return failed("the added bytes aren't what was written");
        }
        Ok(reader)
    }

    /// Whether a reader gets a whole object back. A stream's dictionary and framing are parsed and its
    /// data isn't held, so this costs at most one object's parsing window, however large the stream.
    pub(super) fn written_object_parses(&self, id: crate::ObjectId) -> bool {
        match self.resolve_stream_descriptor(id) {
            Ok(stream) => matches!(stream.encoded_length(), EncodedStreamLength::Known(_)),
            Err(IndexedStreamReadError::NotStream { .. }) => self.resolve_object(id).is_ok(),
            Err(_) => false,
        }
    }
}

/// One object's place in the new cross-reference section. No offset means reserved, not yet
/// written.
#[derive(Clone, Copy)]
struct Pending {
    generation: u16,
    placed: Option<(u64, u64)>,
}

/// An output that counts its bytes and hashes them, for the changing half of `/ID`.
pub(super) struct Sink<W: Write> {
    pub(super) out: BufWriter<W>,
    pub(super) position: u64,
    pub(super) hash: Sha256,
}

impl<W: Write> Write for Sink<W> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let written = self.out.write(bytes)?;
        self.hash.update(&bytes[..written]);
        self.position += u64::try_from(written).unwrap_or(u64::MAX);
        Ok(written)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.out.flush()
    }
}

pub(super) mod sealed {
    pub trait Sealed {}
}

/// What an [`AppendWriter`] can write to: memory, nothing, or the temporary file [`append_atomically`] made. This is sealed, and a
/// [`File`](std::fs::File) isn't one, so that no caller can point the writer at a file: an update can't overwrite the file it came from, or
/// land anywhere that isn't checked first. That's what makes this the only way the indexed route changes a file.
pub trait AppendOutput: Write + sealed::Sealed {}

impl sealed::Sealed for Vec<u8> {}
impl AppendOutput for Vec<u8> {}
impl sealed::Sealed for &mut Vec<u8> {}
impl AppendOutput for &mut Vec<u8> {}
impl sealed::Sealed for std::io::Sink {}
impl AppendOutput for std::io::Sink {}

/// The temporary file [`append_atomically`] is writing. Only it can make one.
#[cfg(any(unix, windows))]
pub struct TemporaryOutput<'f> {
    pub(super) file: &'f mut std::fs::File,
    pub(super) written: u64,
    pub(super) limit: Option<u64>,
    pub(super) exceeded: Option<&'f std::cell::Cell<bool>>,
}

#[cfg(any(unix, windows))]
impl Write for TemporaryOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if let Some(limit) = self.limit {
            let next = self.written.saturating_add(bytes.len() as u64);
            if next > limit {
                if let Some(flag) = self.exceeded {
                    flag.set(true);
                }
                return Err(std::io::Error::other("output exceeded caller byte limit"));
            }
        }
        let n = self.file.write(bytes)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(any(unix, windows))]
impl sealed::Sealed for TemporaryOutput<'_> {}
#[cfg(any(unix, windows))]
impl AppendOutput for TemporaryOutput<'_> {}

/// Temporary output with an inline byte cap so bounded rewrites abort before writing oversized payloads to disk.
#[cfg(any(unix, windows))]
pub(super) struct LimitedTemporaryOutput<'f> {
    pub(super) file: &'f mut std::fs::File,
    pub(super) written: u64,
    pub(super) limit: u64,
    pub(super) exceeded: &'f mut bool,
}

#[cfg(any(unix, windows))]
impl Write for LimitedTemporaryOutput<'_> {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        let next = self.written.saturating_add(bytes.len() as u64);
        if next > self.limit {
            *self.exceeded = true;
            return Err(std::io::Error::other("output exceeded caller byte limit"));
        }
        let n = self.file.write(bytes)?;
        self.written = self.written.saturating_add(n as u64);
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.file.flush()
    }
}

#[cfg(any(unix, windows))]
impl sealed::Sealed for LimitedTemporaryOutput<'_> {}
#[cfg(any(unix, windows))]
impl AppendOutput for LimitedTemporaryOutput<'_> {}

/// An incremental update being written. For a file on disk, use [`append_atomically`], which handles all of this and hands you a
/// writer. Otherwise, build one with [`new`](Self::new) over memory, write objects, and call [`finish`](Self::finish).
///
/// Dropping it unfinished leaves the output holding a partial update with no `startxref`.
///
/// Both of these have to keep failing to compile. `compile_fail` with an error code only checks that code on nightly: on stable, any
/// compile error passes, which is good enough to keep them gone only as long as CI's nightly run stays.
///
/// ```compile_fail,E0277
/// // A file. `File::create` would have truncated the original before this line even ran.
/// # use lopdf::{AppendWriter, IndexedReader};
/// # fn demo(reader: &IndexedReader, file: std::fs::File) {
/// let _ = AppendWriter::new(reader, file);
/// # }
/// ```
///
/// ```compile_fail,E0599
/// // The in-place route this type used to offer. A file opened without append mode had its header overwritten, and `finish` returned Ok.
/// # use lopdf::{AppendWriter, IndexedReader};
/// # fn demo(reader: &IndexedReader) {
/// let _ = AppendWriter::tail_only(reader, Vec::new());
/// # }
/// ```
pub struct AppendWriter<'r, W: AppendOutput> {
    reader: &'r IndexedReader,
    sink: Sink<W>,
    previous_len: u64,
    entries: BTreeMap<u32, Pending>,
    next_number: u32,
    /// Object-stream containers with live members, built the first time an object is replaced.
    containers: Option<HashSet<u32>>,
    new_root: Option<crate::ObjectId>,
    new_info: Option<Object>,
    abandoned: bool,
}

impl<'r, W: AppendOutput> AppendWriter<'r, W> {
    /// Start an update on a new output: the whole of the original file is copied to `out` first, in
    /// small pieces.
    ///
    /// # Errors
    ///
    /// Any refusal from [`IndexedReader::check_appendable`], and any read or write failure.
    pub fn new(reader: &'r IndexedReader, out: W) -> AppendResult<Self> {
        let mut writer = Self::start(reader, out)?;
        copy_prefix(
            reader.whole_file_source().as_ref(),
            reader.index.source_len,
            &mut writer.sink.out,
        )
        .map_err(|error| match error {
            CopyError::Source(error) => AppendError::Source(error),
            CopyError::Sink(error) => AppendError::Io(error),
        })?;
        writer.begin_tail()?;
        Ok(writer)
    }

    /// Start an update on an output that already holds the whole original, as a clone of it does: only the update is written.
    pub(super) fn over_copy(reader: &'r IndexedReader, out: W) -> AppendResult<Self> {
        let mut writer = Self::start(reader, out)?;
        writer.begin_tail()?;
        Ok(writer)
    }

    fn start(reader: &'r IndexedReader, out: W) -> AppendResult<Self> {
        reader.check_appendable()?;
        let source = reader.whole_file_source();
        let previous_len = reader.index.source_len;
        if source.len()? != previous_len {
            return Err(SourceError::SourceChanged.into());
        }
        let highest_known = reader
            .index
            .locations
            .keys()
            .next_back()
            .map_or(1, |highest| u64::from(*highest) + 1);
        let next_number = reader.index.declared_size.max(highest_known).max(1);
        // A number past u32 can't be allocated. Anything allocate() would refuse anyway stays at the top.
        let next_number = u32::try_from(next_number).unwrap_or(u32::MAX);
        Ok(Self {
            reader,
            sink: Sink {
                out: BufWriter::with_capacity(COPY_CHUNK_BYTES, out),
                position: previous_len,
                hash: Sha256::new(),
            },
            previous_len,
            entries: BTreeMap::new(),
            next_number,
            containers: None,
            new_root: None,
            new_info: None,
            abandoned: false,
        })
    }

    /// Whatever the file ends with, an object header has to start a line.
    fn begin_tail(&mut self) -> AppendResult<()> {
        let last = self
            .reader
            .whole_file_source()
            .read_range(self.previous_len.saturating_sub(1), 1, 1)?;
        if !matches!(last.first(), Some(b'\n' | b'\r')) {
            self.emit(ADDED_LINE_ENDING)?;
        }
        Ok(())
    }

    /// Reserve a new object number, so that objects can refer to each other before they're written.
    /// Every number reserved has to be written before [`finish`](Self::finish).
    ///
    /// # Errors
    ///
    /// [`ObjectNumberTooLarge`](AppendError::ObjectNumberTooLarge) past what PDFium would read, and
    /// [`TooManyObjects`](AppendError::TooManyObjects) if the update is full.
    pub fn allocate(&mut self) -> AppendResult<crate::ObjectId> {
        let number = self.take_number()?;
        self.check_room()?;
        self.entries.insert(
            number,
            Pending {
                generation: 0,
                placed: None,
            },
        );
        Ok((number, 0))
    }

    fn take_number(&mut self) -> AppendResult<u32> {
        let number = self.next_number;
        if number > MAX_OBJECT_NUMBER {
            return Err(AppendError::ObjectNumberTooLarge {
                number: u64::from(number),
                limit: MAX_OBJECT_NUMBER,
            });
        }
        self.next_number = number + 1;
        Ok(number)
    }

    fn check_room(&self) -> AppendResult<()> {
        if self.entries.len() >= MAX_UPDATE_OBJECTS {
            return Err(AppendError::TooManyObjects {
                limit: MAX_UPDATE_OBJECTS,
            });
        }
        Ok(())
    }

    /// Write a new object under a new number.
    ///
    /// # Errors
    ///
    /// As [`allocate`](Self::allocate) and [`write_object`](Self::write_object).
    pub fn add_object(&mut self, object: &Object) -> AppendResult<AppendedObject> {
        let id = self.allocate()?;
        self.write_object(id, object)
    }

    /// Write an object: one reserved with [`allocate`](Self::allocate), or a new version of a live
    /// object at its own generation. A stream's `/Length` is set to its content's length.
    ///
    /// # Errors
    ///
    /// [`UnknownObject`](AppendError::UnknownObject), [`ObjectIsFree`](AppendError::ObjectIsFree),
    /// [`GenerationMismatch`](AppendError::GenerationMismatch), [`AlreadyWritten`](AppendError::AlreadyWritten)
    /// or [`ObjectStreamContainer`](AppendError::ObjectStreamContainer) if the number can't take it;
    /// [`InvalidObject`](AppendError::InvalidObject) if the object has no valid PDF form.
    pub fn write_object(&mut self, id: crate::ObjectId, object: &Object) -> AppendResult<AppendedObject> {
        self.check_writable(id)?;
        check_object(id, object, 0, true)?;
        let encrypted;
        let to_write = if let Some(state) = self.reader.index.encryption_state.as_ref() {
            let mut copy = object.clone();
            crypto::encrypt_object(state, self.reader.index.encrypt_object_id, id, &mut copy)
                .map_err(|_| AppendError::Encrypted)?;
            encrypted = copy;
            &encrypted
        } else {
            object
        };
        let start = self.begin_object(id)?;
        match to_write {
            Object::Stream(stream) => {
                self.emit_stream_head(id, &stream.dict, stream.content.len() as u64)?;
                self.emit(&stream.content)?;
                self.emit(b"\nendstream")?;
            }
            other => self.emit_object(other)?,
        }
        self.end_object(id, start)
    }

    /// Write a stream object whose content comes from `content`, exactly `length` bytes of it, without
    /// holding it in memory. `dict`'s `/Length` is set to `length`.
    ///
    /// # Errors
    ///
    /// As [`write_object`](Self::write_object), and
    /// [`StreamLengthMismatch`](AppendError::StreamLengthMismatch) if `content` holds fewer or more bytes
    /// than `length`, which abandons the update.
    pub fn write_stream_from<R: Read>(
        &mut self, id: crate::ObjectId, dict: &Dictionary, length: u64, content: &mut R,
    ) -> AppendResult<AppendedObject> {
        self.check_writable(id)?;
        check_dictionary(id, dict, 1)?;
        if let Some(state) = self.reader.index.encryption_state.as_ref() {
            let encrypted_len =
                crypto::encrypted_stream_length(state, dict, length).map_err(|_| AppendError::Encrypted)?;
            let mut encrypted_dict = dict.clone();
            crypto::encrypt_dictionary(state, id, &mut encrypted_dict).map_err(|_| AppendError::Encrypted)?;
            let start = self.begin_object(id)?;
            self.emit_stream_head(id, &encrypted_dict, encrypted_len)?;
            let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
            let copy_result =
                crypto::copy_encrypted_from_reader(state, id, dict, length, content, &mut buffer, |bytes| {
                    self.emit(bytes)
                });
            match copy_result {
                Ok(_) => {}
                Err(crypto::StreamCopyError::LengthMismatch) => {
                    self.abandoned = true;
                    return Err(AppendError::StreamLengthMismatch { id, declared: length });
                }
                Err(crypto::StreamCopyError::Crypto) => {
                    self.abandoned = true;
                    return Err(AppendError::Encrypted);
                }
                Err(crypto::StreamCopyError::Io(error)) => {
                    self.abandoned = true;
                    return Err(error.into());
                }
                Err(crypto::StreamCopyError::Emit(error)) => {
                    self.abandoned = true;
                    return Err(error);
                }
            }
            self.emit(b"\nendstream")?;
            return self.end_object(id, start);
        }
        let start = self.begin_object(id)?;
        self.emit_stream_head(id, dict, length)?;
        let mut buffer = vec![0_u8; COPY_CHUNK_BYTES];
        let mut left = length;
        loop {
            let step = usize::try_from(left).map_or(COPY_CHUNK_BYTES, |left| left.min(COPY_CHUNK_BYTES));
            // With nothing left to copy this reads one more byte, to prove the reader is empty too.
            let probe = if step == 0 { 1 } else { step };
            let read = match content.read(&mut buffer[..probe]) {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => {
                    self.abandoned = true;
                    return Err(error.into());
                }
            };
            if read == 0 && left > 0 || read > 0 && left == 0 {
                self.abandoned = true;
                return Err(AppendError::StreamLengthMismatch { id, declared: length });
            }
            if read == 0 {
                break;
            }
            self.emit(&buffer[..read])?;
            left -= u64::try_from(read).unwrap_or(u64::MAX);
        }
        self.emit(b"\nendstream")?;
        self.end_object(id, start)
    }

    /// Point the new trailer's `/Info` at `info`, a reference or a direct dictionary.
    ///
    /// # Errors
    ///
    /// [`InvalidObject`](AppendError::InvalidObject) if it's neither, or has no valid PDF form.
    pub fn set_info(&mut self, info: Object) -> AppendResult<()> {
        if !matches!(info, Object::Reference(_) | Object::Dictionary(_)) {
            return Err(AppendError::InvalidObject {
                id: (0, 0),
                reason: "/Info has to be a reference or a dictionary",
            });
        }
        // A direct `/Info` sits one level inside the trailer.
        check_object((0, 0), &info, 1, false)?;
        self.new_info = Some(info);
        Ok(())
    }

    /// Point the new trailer's `/Root` at another object. Replacing the catalog at its own number needs
    /// no call to this.
    pub fn set_root(&mut self, root: crate::ObjectId) {
        self.new_root = Some(root);
    }

    /// Bytes the file holds so far, which is where the next object will go.
    pub fn position(&self) -> u64 {
        self.sink.position
    }

    fn check_writable(&mut self, id: crate::ObjectId) -> AppendResult<()> {
        if self.abandoned {
            return Err(AppendError::Abandoned);
        }
        if let Some(pending) = self.entries.get(&id.0) {
            if pending.placed.is_some() {
                return Err(AppendError::AlreadyWritten { id });
            }
            if pending.generation != id.1 {
                return Err(AppendError::GenerationMismatch {
                    id,
                    expected: pending.generation,
                });
            }
            return Ok(());
        }
        if id.0 == 0 {
            return Err(AppendError::UnknownObject { id });
        }
        if self.reader.index.encrypt_object_id.is_some_and(|enc| enc.0 == id.0) {
            return Err(AppendError::InvalidObject {
                id,
                reason: "the /Encrypt dictionary can't be replaced in an incremental update",
            });
        }
        self.check_room()?;
        let generation = match self.reader.index.locations.get(&id.0) {
            Some(ObjectLocation64::Normal { generation, .. }) => *generation,
            Some(ObjectLocation64::Compressed { .. }) => 0,
            Some(ObjectLocation64::Free { .. }) => return Err(AppendError::ObjectIsFree { id }),
            None => return Err(AppendError::UnknownObject { id }),
        };
        if generation != id.1 {
            return Err(AppendError::GenerationMismatch {
                id,
                expected: generation,
            });
        }
        let locations = &self.reader.index.locations;
        let containers = self.containers.get_or_insert_with(|| {
            locations
                .values()
                .filter_map(|location| match location {
                    ObjectLocation64::Compressed { container, .. } => Some(*container),
                    _ => None,
                })
                .collect()
        });
        if containers.contains(&id.0) {
            return Err(AppendError::ObjectStreamContainer { id });
        }
        Ok(())
    }

    fn begin_object(&mut self, id: crate::ObjectId) -> AppendResult<u64> {
        let start = self.sink.position;
        self.check_offset(start)?;
        self.emit(format!("{} {} obj\n", id.0, id.1).as_bytes())?;
        Ok(start)
    }

    fn end_object(&mut self, id: crate::ObjectId, start: u64) -> AppendResult<AppendedObject> {
        self.emit(b"\nendobj\n")?;
        let length = self.sink.position - start;
        self.entries.insert(
            id.0,
            Pending {
                generation: id.1,
                placed: Some((start, length)),
            },
        );
        Ok(AppendedObject {
            id,
            offset: start,
            length,
        })
    }

    fn check_offset(&self, offset: u64) -> AppendResult<()> {
        if self.reader.index.xref_type == IndexXrefType::Table && offset > MAX_TABLE_OFFSET {
            return Err(AppendError::OffsetTooLarge { offset });
        }
        Ok(())
    }

    fn emit(&mut self, bytes: &[u8]) -> AppendResult<()> {
        self.sink.write_all(bytes).map_err(|error| {
            self.abandoned = true;
            AppendError::Io(error)
        })
    }

    fn emit_object(&mut self, object: &Object) -> AppendResult<()> {
        Writer::write_object(&mut self.sink, object).map_err(|error| {
            self.abandoned = true;
            AppendError::Io(error)
        })
    }

    fn emit_stream_head(&mut self, id: crate::ObjectId, dict: &Dictionary, length: u64) -> AppendResult<()> {
        let length = i64::try_from(length).map_err(|_| AppendError::InvalidObject {
            id,
            reason: "its length doesn't fit a PDF integer",
        })?;
        let mut head = dict.clone();
        head.set("Length", length);
        self.emit_object(&Object::Dictionary(head))?;
        self.emit(b"\nstream\n")
    }

    /// Write the cross-reference section and the trailer, and flush.
    ///
    /// # Errors
    ///
    /// [`EmptyUpdate`](AppendError::EmptyUpdate) with no objects,
    /// [`ReservedNotWritten`](AppendError::ReservedNotWritten) if a reserved number has no object,
    /// [`TrailerTargetMissing`](AppendError::TrailerTargetMissing) if a new `/Root` or `/Info` names
    /// nothing, [`Abandoned`](AppendError::Abandoned) after an earlier failure, and any write failure.
    pub fn finish(mut self) -> AppendResult<AppendSummary> {
        if self.abandoned {
            return Err(AppendError::Abandoned);
        }
        if self.entries.is_empty() {
            return Err(AppendError::EmptyUpdate);
        }
        if let Some((number, pending)) = self.entries.iter().find(|(_, pending)| pending.placed.is_none()) {
            return Err(AppendError::ReservedNotWritten {
                id: (*number, pending.generation),
            });
        }
        let mut trailer = self.new_trailer()?;
        let xref_offset = self.sink.position;
        self.check_offset(xref_offset)?;
        match self.reader.index.xref_type {
            IndexXrefType::Table => self.emit_table(&mut trailer, xref_offset)?,
            IndexXrefType::Stream => self.emit_xref_stream(&mut trailer, xref_offset)?,
        }
        self.emit(format!("startxref\n{xref_offset}\n%%EOF\n").as_bytes())?;
        self.sink.flush().map_err(AppendError::Io)?;
        let added_bytes_sha256 = self.sink.hash.clone().finalize().into();
        let size = trailer
            .get(b"Size")
            .and_then(Object::as_i64)
            .map_or(0, |size| u64::try_from(size).unwrap_or(0));
        let objects = self
            .entries
            .iter()
            .filter(|(number, _)| {
                // A cross-reference stream's own object is the writer's business, not the caller's.
                self.reader.index.xref_type != IndexXrefType::Stream || **number != self.next_number - 1
            })
            .filter_map(|(number, pending)| {
                let (offset, length) = pending.placed?;
                Some(AppendedObject {
                    id: (*number, pending.generation),
                    offset,
                    length,
                })
            })
            .collect();
        Ok(AppendSummary {
            previous_len: self.previous_len,
            new_len: self.sink.position,
            xref_offset,
            prev: self.reader.index.xref_start,
            size,
            objects,
            added_bytes_sha256,
        })
    }

    fn new_trailer(&mut self) -> AppendResult<Dictionary> {
        let mut trailer = Dictionary::new();
        for (key, value) in self.reader.index.trailer.iter() {
            if !TRAILER_KEYS_NOT_CARRIED.contains(&key.as_slice()) {
                trailer.set(key.clone(), value.clone());
            }
        }
        if let Some(root) = self.new_root {
            self.check_trailer_target(root)?;
            trailer.set("Root", Object::Reference(root));
        }
        if let Some(info) = self.new_info.take() {
            if let Object::Reference(id) = info {
                self.check_trailer_target(id)?;
            }
            trailer.set("Info", info);
        }
        trailer.set("Prev", i64::try_from(self.reader.index.xref_start).unwrap_or(i64::MAX));
        self.set_file_id(&mut trailer);
        Ok(trailer)
    }

    fn check_trailer_target(&self, id: crate::ObjectId) -> AppendResult<()> {
        let live = match self.entries.get(&id.0) {
            Some(pending) => pending.generation == id.1,
            None => self.reader.object_location(id).is_some(),
        };
        if live {
            Ok(())
        } else {
            Err(AppendError::TrailerTargetMissing { id })
        }
    }

    /// The first string of `/ID` is the file's permanent identifier and never changes. The second
    /// changes with each update (ISO 32000-2, 14.4), so it's taken from what this update wrote. A
    /// file without an `/ID` gets one. An `/ID` that isn't two direct strings stays as it was, rather
    /// than this writer guessing what it meant.
    fn set_file_id(&mut self, trailer: &mut Dictionary) {
        let existing = trailer.get(b"ID").ok();
        let permanent = match existing {
            None => None,
            Some(Object::Array(parts))
                if parts.len() == 2 && parts.iter().all(|part| matches!(part, Object::String(..))) =>
            {
                Some(parts[0].clone())
            }
            Some(_) => return,
        };
        let previous = existing
            .and_then(|id| id.as_array().ok())
            .and_then(|parts| parts.get(1));
        let mut hash = self.sink.hash.clone();
        hash.update(self.previous_len.to_be_bytes());
        if let Some(Object::String(bytes, _)) = previous {
            hash.update(bytes);
        }
        let digest = hash.finalize();
        let changing = Object::String(digest[..16].to_vec(), crate::StringFormat::Hexadecimal);
        let permanent = permanent.unwrap_or_else(|| changing.clone());
        trailer.set("ID", Object::Array(vec![permanent, changing]));
    }

    fn size_for(&self) -> i64 {
        let size = self.reader.index.declared_size.max(u64::from(self.next_number));
        i64::try_from(size).unwrap_or(i64::MAX)
    }

    fn emit_table(&mut self, trailer: &mut Dictionary, _xref_offset: u64) -> AppendResult<()> {
        let mut table = Vec::with_capacity(self.entries.len().saturating_mul(20).saturating_add(64));
        table.extend_from_slice(b"xref\n");
        for run in runs(&self.entries) {
            table.extend_from_slice(format!("{} {}\n", run.first, run.entries.len()).as_bytes());
            for pending in run.entries {
                let offset = pending.placed.map_or(0, |(offset, _)| offset);
                self.check_offset(offset)?;
                table.extend_from_slice(format!("{offset:010} {:05} n \n", pending.generation).as_bytes());
            }
        }
        table.extend_from_slice(b"trailer\n");
        self.emit(&table)?;
        trailer.set("Size", self.size_for());
        self.emit_object(&Object::Dictionary(trailer.clone()))?;
        self.emit(b"\n")
    }

    fn emit_xref_stream(&mut self, trailer: &mut Dictionary, xref_offset: u64) -> AppendResult<()> {
        let number = self.take_number()?;
        // The section's own entry: a reader can then find this object like any other.
        self.entries.insert(
            number,
            Pending {
                generation: 0,
                placed: Some((xref_offset, 0)),
            },
        );
        let offset_width = usize::try_from((u64::BITS - xref_offset.leading_zeros()).div_ceil(8))
            .unwrap_or(8)
            .max(1);
        let mut index = Vec::new();
        let mut content = Vec::with_capacity(self.entries.len().saturating_mul(offset_width + 3));
        for run in runs(&self.entries) {
            index.push(Object::Integer(i64::from(run.first)));
            index.push(Object::Integer(run.entries.len() as i64));
            for pending in run.entries {
                let offset = pending.placed.map_or(0, |(offset, _)| offset);
                content.push(1);
                content.extend_from_slice(&offset.to_be_bytes()[8 - offset_width..]);
                content.extend_from_slice(&pending.generation.to_be_bytes());
            }
        }
        trailer.set("Type", Object::Name(b"XRef".to_vec()));
        trailer.set("Size", self.size_for());
        trailer.set(
            "W",
            Object::Array(vec![
                Object::Integer(1),
                Object::Integer(offset_width as i64),
                Object::Integer(2),
            ]),
        );
        trailer.set("Index", Object::Array(index));
        let id = (number, 0);
        let start = self.begin_object(id)?;
        self.emit_stream_head(id, trailer, content.len() as u64)?;
        self.emit(&content)?;
        self.emit(b"\nendstream")?;
        let placed = self.end_object(id, start)?;
        debug_assert_eq!(placed.offset, xref_offset);
        Ok(())
    }
}

struct Run {
    first: u32,
    entries: Vec<Pending>,
}

/// The entries grouped into runs of consecutive numbers, which is how both forms of cross-reference
/// section list them.
fn runs(entries: &BTreeMap<u32, Pending>) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    for (number, pending) in entries {
        match runs.last_mut() {
            Some(run) if u64::from(run.first) + run.entries.len() as u64 == u64::from(*number) => {
                run.entries.push(*pending);
            }
            _ => runs.push(Run {
                first: *number,
                entries: vec![*pending],
            }),
        }
    }
    runs
}

/// Refuse what the serializer would write as something a reader takes differently, or can't read.
pub(super) fn check_object(id: crate::ObjectId, object: &Object, depth: usize, top_level: bool) -> AppendResult<()> {
    let invalid = |reason| Err(AppendError::InvalidObject { id, reason });
    let is_container = matches!(object, Object::Array(_) | Object::Dictionary(_) | Object::Stream(_));
    if is_container && depth >= MAX_OBJECT_CONTAINERS {
        return invalid("it nests too deeply");
    }
    match object {
        Object::Real(value) if !value.is_finite() => invalid("a number isn't finite"),
        Object::Name(name) if name.contains(&0) => invalid("a name holds a zero byte"),
        Object::Array(items) => items
            .iter()
            .try_for_each(|item| check_object(id, item, depth + 1, false)),
        Object::Dictionary(dict) => check_dictionary(id, dict, depth + 1),
        Object::Stream(stream) => {
            if !top_level {
                return invalid("a stream has to be an object of its own");
            }
            check_dictionary(id, &stream.dict, depth + 1)
        }
        _ => Ok(()),
    }
}

pub(super) fn check_dictionary(id: crate::ObjectId, dict: &Dictionary, depth: usize) -> AppendResult<()> {
    for (key, value) in dict.iter() {
        if key.contains(&0) {
            return Err(AppendError::InvalidObject {
                id,
                reason: "a name holds a zero byte",
            });
        }
        check_object(id, value, depth, false)?;
    }
    Ok(())
}

/// Where [`append_atomically`] puts a finished update. Replacing a file is the part that can lose someone's
/// work, so which file is being replaced is stated, and checked.
#[cfg(any(unix, windows))]
#[derive(Clone, Copy, Debug)]
#[non_exhaustive]
pub enum AppendDestination<'p> {
    /// Save: replace the file the reader has open. This path must still be that very file, with the device,
    /// inode, length and modification time the reader saw, or the save fails with
    /// [`TargetChanged`](AppendError::TargetChanged) rather than lose a newer version.
    SameFile(&'p std::path::Path),
    /// Save As to a path with nothing there. Fails with [`TargetExists`](AppendError::TargetExists) if there is.
    NewFile(&'p std::path::Path),
    /// Save As over another file, one the caller named deliberately, usually because the person agreed to
    /// replace it. Fails with [`TargetChanged`](AppendError::TargetChanged) if it changes during the write.
    OverwriteOther(&'p std::path::Path),
}

#[cfg(any(unix, windows))]
impl AppendDestination<'_> {
    fn path(&self) -> &std::path::Path {
        match self {
            Self::SameFile(path) | Self::NewFile(path) | Self::OverwriteOther(path) => path,
        }
    }

    /// The path to move the finished file to. A rename over a symbolic link replaces the link and leaves the
    /// real file as it was, so an existing target is followed to the file it names. A link that names nothing
    /// fails here, rather than be replaced by a file. A new file's path has nothing to follow.
    pub(super) fn real_path(&self) -> std::io::Result<std::path::PathBuf> {
        let path = self.path();
        match self {
            Self::NewFile(_) => Ok(path.to_path_buf()),
            _ if if_present(std::fs::symlink_metadata(path))?.is_some() => std::fs::canonicalize(path),
            _ => Ok(path.to_path_buf()),
        }
    }

    /// Whether the destination is as it has to be. Returns what's at an overwrite's path now, to compare later.
    pub(super) fn check(&self, reader: &IndexedReader) -> AppendResult<Option<std::fs::Metadata>> {
        let changed = || AppendError::TargetChanged {
            path: self.path().to_path_buf(),
        };
        match self {
            Self::SameFile(path) => {
                let now = if_present(std::fs::metadata(path))?.ok_or_else(changed)?;
                match reader.whole_file_source().is_same_file(&now) {
                    Some(true) => Ok(Some(now)),
                    Some(false) => Err(changed()),
                    None => Err(AppendError::TargetIdentityUnknown),
                }
            }
            Self::NewFile(path) => match if_present(std::fs::symlink_metadata(path))? {
                Some(_) => Err(AppendError::TargetExists {
                    path: path.to_path_buf(),
                }),
                None => Ok(None),
            },
            Self::OverwriteOther(path) => Ok(if_present(std::fs::metadata(path))?),
        }
    }

    /// The same test just before the rename, since a long write leaves plenty of time for another app to save.
    /// A very small gap remains between this and the rename, which the standard library can't close.
    pub(super) fn check_again(&self, reader: &IndexedReader, seen: Option<&std::fs::Metadata>) -> AppendResult<()> {
        let now = self.check(reader)?;
        if let Self::OverwriteOther(path) = self {
            let same = match (seen, now.as_ref()) {
                (Some(seen), Some(now)) => crate::source::same_file_state(seen, now),
                (None, None) => true,
                _ => false,
            };
            if !same {
                return Err(AppendError::TargetChanged {
                    path: path.to_path_buf(),
                });
            }
        }
        Ok(())
    }
}

/// How [`append_atomically`] treats the file it replaces.
///
/// **A Save starts from a clone of the file**, so only the update is written, and on macOS it keeps the original's mode,
/// extended attributes and ACL, as a clone or a copy there does. **A new file, or another file replaced, is a new file:** it
/// gets the old one's name and mode bits, and nothing else unless the caller carries it over: extended attributes, including
/// Finder tags and `com.apple.quarantine`, ACLs, owner and birth time are all lost. Losing the quarantine flag on a downloaded
/// PDF is a security loss. This crate forbids unsafe code and can't copy them, so an app that writes people's files should do so in
/// [`prepare_replacement`](Self::prepare_replacement), on a Save too, as other platforms' copies may not keep them.
#[cfg(any(unix, windows))]
#[derive(Default)]
#[must_use]
pub struct AppendOptions<'h> {
    prepare: Option<PrepareReplacement<'h>>,
    allow_breaking_hard_links: bool,
    max_output_bytes: Option<u64>,
}

#[cfg(any(unix, windows))]
type PrepareReplacement<'h> = Box<dyn FnOnce(&std::path::Path, &std::path::Path) -> std::io::Result<()> + 'h>;

#[cfg(any(unix, windows))]
impl<'h> AppendOptions<'h> {
    /// The defaults: no extra step, and a target with other hard links is refused.
    pub fn new() -> Self {
        Self::default()
    }

    /// A step that runs on the finished temporary file before it's checked and moved into place, to copy what this
    /// crate can't. It gets the temporary file's path, then the target's, where nothing may exist yet for a new file.
    /// If it fails, the temporary file is removed, the target isn't touched, and the save fails with
    /// [`PrepareReplacement`](AppendError::PrepareReplacement). The check after it reads every byte of the file again,
    /// so a step that damages the file in any way fails the save too. The file is writable by its owner during the step, and takes its final
    /// mode after it, so a step can't change the mode.
    pub fn prepare_replacement(
        mut self, step: impl FnOnce(&std::path::Path, &std::path::Path) -> std::io::Result<()> + 'h,
    ) -> Self {
        self.prepare = Some(Box::new(step));
        self
    }

    /// Replace a file that has other hard links. Those names keep the old bytes from then on, and this one gets the
    /// update, which is why it's refused unless asked for.
    pub fn allow_breaking_hard_links(mut self) -> Self {
        self.allow_breaking_hard_links = true;
        self
    }

    /// Cap total bytes written to the temporary file; writing past `limit` aborts with
    /// [`AppendError::OutputTooLarge`] before writing oversized data or finishing the update.
    pub fn max_output_bytes(mut self, limit: u64) -> Self {
        self.max_output_bytes = Some(limit);
        self
    }
}

#[cfg(any(unix, windows))]
impl std::fmt::Debug for AppendOptions<'_> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppendOptions")
            .field("prepare_replacement", &self.prepare.is_some())
            .field("allow_breaking_hard_links", &self.allow_breaking_hard_links)
            .finish()
    }
}

/// Whether the file at `target`, if any, can be replaced without surprising anyone. A rename only needs write
/// access to the folder, so without this a read-only file would be replaced as readily as any other.
#[cfg(any(unix, windows))]
pub(super) fn check_replaceable(target: &std::path::Path, allow_breaking_hard_links: bool) -> AppendResult<()> {
    let Some(metadata) = if_present(std::fs::metadata(target))? else {
        return Ok(());
    };
    let path = || target.to_path_buf();
    if !metadata.is_file() {
        return Err(AppendError::TargetNotAFile { path: path() });
    }
    // The open covers what the mode bits don't say: another owner's file, and an immutable one. It writes nothing.
    let refused = metadata.permissions().readonly()
        || matches!(
            std::fs::OpenOptions::new().write(true).open(target),
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied
        );
    if refused {
        return Err(AppendError::TargetReadOnly { path: path() });
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.nlink() > 1 {
            clear_leftover_links(target, &metadata);
            let links = std::fs::metadata(target)?.nlink();
            if links > 1 && !allow_breaking_hard_links {
                return Err(AppendError::TargetHasHardLinks { path: path(), links });
            }
        }
    }
    #[cfg(not(unix))]
    let _ = allow_breaking_hard_links;
    Ok(())
}

#[cfg(any(unix, windows))]
pub(super) fn if_present(read: std::io::Result<std::fs::Metadata>) -> std::io::Result<Option<std::fs::Metadata>> {
    match read {
        Ok(metadata) => Ok(Some(metadata)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// A save that happened. The new file is in place even if `durability_warning` is set.
#[cfg(any(unix, windows))]
#[non_exhaustive]
pub struct AppendedFile {
    /// What the update wrote.
    pub summary: AppendSummary,
    /// A reader of the new file, which is the one to use for the next save.
    pub reader: IndexedReader,
    /// The file was replaced, but syncing its folder failed, so a power cut in the next moments could bring the old
    /// name back. The save still succeeded, and saying it failed would be wrong: the file on disk is the new one.
    pub durability_warning: Option<std::io::Error>,
}

#[cfg(any(unix, windows))]
impl std::fmt::Debug for AppendedFile {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("AppendedFile")
            .field("summary", &self.summary)
            .field("durability_warning", &self.durability_warning)
            .finish_non_exhaustive()
    }
}

/// Write an update and put the result at a destination in one step: into a temporary file beside it, synced,
/// checked with [`IndexedReader::verify_appended`], then moved into place, so at no moment does the path hold
/// anything partial. `reader` keeps reading the old bytes.
///
/// Only the file's name and mode bits carry over to a replaced file: see [`AppendOptions`].
///
/// # Errors
///
/// Anything `build` returns, any refusal, write failure or failed check. From the destination:
/// [`TargetChanged`](AppendError::TargetChanged), [`TargetExists`](AppendError::TargetExists),
/// [`TargetIdentityUnknown`](AppendError::TargetIdentityUnknown), [`TargetNotAFile`](AppendError::TargetNotAFile),
/// [`TargetReadOnly`](AppendError::TargetReadOnly) or [`TargetHasHardLinks`](AppendError::TargetHasHardLinks).
/// [`PrepareReplacement`](AppendError::PrepareReplacement) if that step fails. The temporary file is removed and
/// the destination isn't touched. Once the file is in place, the result is never an error: see
/// [`AppendedFile::durability_warning`].
#[cfg(any(unix, windows))]
pub fn append_atomically<F>(
    reader: &IndexedReader, destination: AppendDestination<'_>, options: AppendOptions<'_>, build: F,
) -> AppendResult<AppendedFile>
where
    F: FnOnce(&mut AppendWriter<'_, TemporaryOutput<'_>>) -> AppendResult<()>,
{
    reader.check_appendable()?;
    if let Some(limit) = options.max_output_bytes
        && reader.index.source_len > limit
    {
        return Err(AppendError::OutputTooLarge { limit });
    }
    let seen = destination.check(reader)?;
    let target = destination.real_path()?;
    let target = target.as_path();
    check_replaceable(target, options.allow_breaking_hard_links)?;
    let permissions = final_permissions(reader, target);
    // Save starts from a copy-on-write clone of the file, so only the update reaches the disk: the whole file isn't written again for a turned page. Where the volume
    // can't clone, the same call copies it. Anything else starts empty and has the original copied in, as a Save As has to.
    let (mut file, temporary, cloned) = match destination {
        AppendDestination::SameFile(_) => {
            let (file, temporary) = TemporaryFile::clone_beside(target, permissions.as_ref())?;
            if file.metadata()?.len() != reader.index.source_len {
                return Err(SourceError::SourceChanged.into());
            }
            (file, temporary, true)
        }
        _ => {
            let (file, temporary) = TemporaryFile::create_beside(target, permissions.as_ref())?;
            (file, temporary, false)
        }
    };
    let exceeded = std::cell::Cell::new(false);
    let summary = {
        let out = TemporaryOutput {
            file: &mut file,
            written: if cloned { reader.index.source_len } else { 0 },
            limit: options.max_output_bytes,
            exceeded: Some(&exceeded),
        };
        let result = (|| -> AppendResult<AppendSummary> {
            let mut writer = if cloned {
                AppendWriter::over_copy(reader, out)?
            } else {
                AppendWriter::new(reader, out)?
            };
            build(&mut writer)?;
            writer.finish()
        })();
        match result {
            Ok(summary) => summary,
            Err(_) if exceeded.get() => {
                return Err(AppendError::OutputTooLarge {
                    limit: options.max_output_bytes.unwrap_or(0),
                });
            }
            Err(error) => return Err(error),
        }
    };
    file.sync_all()?;
    drop(file);
    if let Some(step) = options.prepare {
        step(&temporary.path, target).map_err(AppendError::PrepareReplacement)?;
        // With write access, since Windows' flush needs it. The file's still writable here, whatever its final mode.
        std::fs::OpenOptions::new()
            .write(true)
            .open(&temporary.path)?
            .sync_all()?;
    }
    if let Some(permissions) = permissions {
        std::fs::set_permissions(&temporary.path, permissions)?;
        #[cfg(unix)]
        std::fs::File::open(&temporary.path)?.sync_all()?;
    }

    let written = crate::source::FileSource::open(&temporary.path)?;
    let verified = reader.verify_appended(Arc::new(written), &summary)?;
    destination.check_again(reader, seen.as_ref())?;
    check_replaceable(target, options.allow_breaking_hard_links)?;
    let durability_warning = match destination {
        AppendDestination::NewFile(_) => temporary.commit_new(target)?,
        _ => temporary.commit(target)?,
    };
    Ok(AppendedFile {
        summary,
        reader: verified,
        durability_warning,
    })
}

/// The permissions the finished file ends with: those of the file it replaces, or for a new file those of the file
/// it's a copy of, so a private document's copy stays private. `None` if neither exists, as with a reader of bytes in
/// memory, and then the file stays as private as it was created.
#[cfg(any(unix, windows))]
pub(super) fn final_permissions(reader: &IndexedReader, target: &std::path::Path) -> Option<std::fs::Permissions> {
    match std::fs::metadata(target) {
        Ok(existing) => Some(existing.permissions()),
        Err(_) => reader.whole_file_source().file_permissions(),
    }
}

/// How long a dead process's temporary file stays before a later save removes it. A process with that number being gone
/// proves little on a folder another machine can also write to, and an hour's copy of one file is far beyond any here.
#[cfg(unix)]
pub(super) const STALE_TEMPORARY_AGE: std::time::Duration = std::time::Duration::from_secs(60 * 60);
/// Folder entries one sweep looks at, so a huge folder can't make a save slow.
#[cfg(unix)]
const MAX_SWEEP_ENTRIES: usize = 65_536;
/// Processes one sweep asks about, each a spawned `ps`, so that a folder of planted names can't make a save spawn thousands.
#[cfg(unix)]
const MAX_SWEEP_PROBES: usize = 16;

#[cfg(any(unix, windows))]
fn folder_of(target: &std::path::Path) -> &std::path::Path {
    match target.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => std::path::Path::new("."),
    }
}

/// The start of every temporary name for this target: `.append-<16 hex digits>-`. A hash of the name rather than the name
/// itself, because a name near the file system's 255 bytes has no room for anything more.
#[cfg(any(unix, windows))]
pub(super) fn temporary_prefix(target: &std::path::Path) -> String {
    let name = target
        .file_name()
        .map_or(&b"document"[..], std::ffi::OsStr::as_encoded_bytes);
    let digest = Sha256::digest(name);
    let mut prefix = String::from(".append-");
    for byte in &digest[..8] {
        prefix.push_str(&format!("{byte:02x}"));
    }
    prefix.push('-');
    prefix
}

/// The process number in a temporary name for this target. Anything but exactly `<prefix><pid>-<attempt>.tmp`, with a number that
/// could be a process, is `None`.
#[cfg(unix)]
fn temporary_owner(name: &str, prefix: &str) -> Option<u32> {
    let rest = name.strip_prefix(prefix)?;
    let (process, attempt) = rest
        .strip_suffix(".tmp")
        .or_else(|| rest.strip_suffix(".d"))?
        .split_once('-')?;
    let digits = |text: &str| !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    if !digits(process) || !digits(attempt) {
        return None;
    }
    let process: u32 = process.parse().ok()?;
    (process > 0 && i32::try_from(process).is_ok()).then_some(process)
}

/// Whether a process exists, by asking `/bin/ps`, since the crate forbids the unsafe call. `None` if the tool can't be run.
#[cfg(unix)]
fn process_exists(process: u32) -> Option<bool> {
    let status = std::process::Command::new("/bin/ps")
        .args(["-p", &process.to_string()])
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status()
        .ok()?;
    Some(status.success())
}

/// Remove our own temporary names that are links to the target itself. A crash just after a Save As moved a file into place can
/// leave one, and it isn't a hard link anybody made. No save could get past it otherwise, and the sweep wouldn't help for an hour.
/// One of these is safe to remove whatever its age and whoever made it, since the name's only purpose has been served: the file it
/// was making is in place. Only a regular file on the same device and inode, with a name that fits the pattern exactly, is touched.
#[cfg(unix)]
fn clear_leftover_links(target: &std::path::Path, target_metadata: &std::fs::Metadata) {
    use std::os::unix::fs::MetadataExt;
    let prefix = temporary_prefix(target);
    let Ok(entries) = std::fs::read_dir(folder_of(target)) else {
        return;
    };
    for entry in entries.take(MAX_SWEEP_ENTRIES).flatten() {
        let name = entry.file_name();
        if name.to_str().and_then(|name| temporary_owner(name, &prefix)).is_none() {
            continue;
        }
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        if metadata.is_file() && metadata.dev() == target_metadata.dev() && metadata.ino() == target_metadata.ino() {
            let _ = std::fs::remove_file(entry.path());
        }
    }
}

/// Remove what a crash left: temporary files for this same target, by this same user, from a process that's gone, and over an hour
/// old. Only a regular file whose name fits the pattern exactly is ever touched, and any doubt leaves it alone, since a leftover costs
/// some disk and a wrong removal costs a save in progress. `ps` only says "gone" for a number it can look at, whoever owns the process,
/// and it's first asked about this process, so a tool that can't answer is never taken for an answer. Returns how many processes it asked
/// about, which only happens once a candidate has been found, and that's rare.
#[cfg(unix)]
fn sweep_stale_temporaries(folder: &std::path::Path, prefix: &str, own_user: u32) -> usize {
    use std::os::unix::fs::MetadataExt;
    let Ok(entries) = std::fs::read_dir(folder) else {
        return 0;
    };
    let mut probes = 0;
    for entry in entries.take(MAX_SWEEP_ENTRIES).flatten() {
        let name = entry.file_name();
        let Some(process) = name.to_str().and_then(|name| temporary_owner(name, prefix)) else {
            continue;
        };
        if process == std::process::id() {
            continue;
        }
        let Ok(metadata) = std::fs::symlink_metadata(entry.path()) else {
            continue;
        };
        let old_enough = metadata
            .modified()
            .ok()
            .and_then(|modified| modified.elapsed().ok())
            .is_some_and(|age| age >= STALE_TEMPORARY_AGE);
        // A clone's folder is ours only if it's a real folder, not a link to one.
        let is_folder = metadata.is_dir() && name.to_str().is_some_and(|name| name.ends_with(".d"));
        if !(metadata.is_file() || is_folder) || metadata.uid() != own_user || !old_enough {
            continue;
        }
        if probes == 0 && process_exists(std::process::id()) != Some(true) {
            return 0;
        }
        if probes == MAX_SWEEP_PROBES {
            return probes;
        }
        probes += 1;
        if process_exists(process) == Some(false) {
            if is_folder {
                // Only the one name a clone has, then the folder if that left it empty.
                let clone = entry.path().join("clone");
                if std::fs::symlink_metadata(&clone).is_ok_and(|inside| inside.is_file()) {
                    let _ = std::fs::remove_file(clone);
                }
                let _ = std::fs::remove_dir(entry.path());
            } else {
                let _ = std::fs::remove_file(entry.path());
            }
        }
    }
    probes
}

#[cfg(any(unix, windows))]
pub(super) struct TemporaryFile {
    pub(super) path: std::path::PathBuf,
    /// A private folder beside the target that holds it, for a clone, which goes with it.
    folder: Option<std::path::PathBuf>,
    committed: bool,
}

#[cfg(any(unix, windows))]
impl TemporaryFile {
    /// Create the temporary file, exclusively, and never more readable than the file it becomes: a private document's full
    /// copy sits here for the whole write, and if the process dies, after it too.
    pub(super) fn create_beside(
        target: &std::path::Path, permissions: Option<&std::fs::Permissions>,
    ) -> std::io::Result<(std::fs::File, Self)> {
        let folder = folder_of(target);
        let prefix = temporary_prefix(target);
        let process = std::process::id();
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            // Writable by its owner for now, whatever it ends up as: a prepare step can't set attributes on a read-only file on macOS.
            options.mode(permissions.map_or(0o600, |permissions| (permissions.mode() & 0o777) | 0o200));
        }
        #[cfg(not(unix))]
        let _ = permissions;
        let mut attempt = 0_u32;
        loop {
            let path = folder.join(format!("{prefix}{process}-{attempt}.tmp"));
            match options.open(&path) {
                Ok(file) => {
                    #[cfg(unix)]
                    {
                        use std::os::unix::fs::MetadataExt;
                        sweep_stale_temporaries(folder, &prefix, file.metadata()?.uid());
                    }
                    return Ok((
                        file,
                        Self {
                            path,
                            folder: None,
                            committed: false,
                        },
                    ));
                }
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 1_024 => {
                    attempt += 1;
                }
                Err(error) => return Err(error),
            }
        }
    }

    /// **A copy-on-write clone of `original` beside it, opened to append to.** `std::fs::copy` clones where the volume can (`fclonefileat` on APFS), so
    /// the original's bytes aren't written again, and copies them where it can't. The clone goes in a folder of its own, made exclusively and private to
    /// this user, since a copy that doesn't clone opens its destination without refusing what's there, and a name in a shared folder could be planted. The
    /// clone keeps the original's mode, extended attributes and ACL. Its length is the caller's to check against what the reader opened, and every original
    /// byte is compared before it's moved into place.
    pub(super) fn clone_beside(
        original: &std::path::Path, permissions: Option<&std::fs::Permissions>,
    ) -> std::io::Result<(std::fs::File, Self)> {
        let parent = folder_of(original);
        let prefix = temporary_prefix(original);
        let process = std::process::id();
        let mut attempt = 0_u32;
        let folder = loop {
            let folder = parent.join(format!("{prefix}{process}-{attempt}.d"));
            let mut builder = std::fs::DirBuilder::new();
            #[cfg(unix)]
            {
                use std::os::unix::fs::DirBuilderExt;
                builder.mode(0o700);
            }
            match builder.create(&folder) {
                Ok(()) => break folder,
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists && attempt < 1_024 => attempt += 1,
                Err(error) => return Err(error),
            }
        };
        let path = folder.join("clone");
        let temporary = Self {
            path,
            folder: Some(folder),
            committed: false,
        };
        copy_for_append(original, &temporary.path)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::{MetadataExt, PermissionsExt};
            let mode = permissions.map_or(0o600, |permissions| permissions.mode() & 0o777) | 0o200;
            std::fs::set_permissions(&temporary.path, std::fs::Permissions::from_mode(mode))?;
            let own_user = std::fs::metadata(&temporary.path)?.uid();
            sweep_stale_temporaries(parent, &prefix, own_user);
        }
        #[cfg(not(unix))]
        let _ = permissions;
        let file = std::fs::OpenOptions::new()
            .read(true)
            .append(true)
            .open(&temporary.path)?;
        Ok((file, temporary))
    }

    /// Move into place at a path that has to stay empty. A hard link fails if the path has appeared, where a
    /// rename would replace what's there. Where a file system has no hard links, this falls back to a last
    /// look and a rename.
    pub(super) fn commit_new(self, target: &std::path::Path) -> AppendResult<Option<std::io::Error>> {
        self.commit_new_then(target, sync_parent)
    }

    /// The temporary name goes before the folder is synced, so that the sync records its removal too. Otherwise a power cut can
    /// bring it back as a second link to the document, and the next save would see a hard link nobody made.
    fn commit_new_then(
        mut self, target: &std::path::Path, sync: impl FnOnce(&std::path::Path) -> std::io::Result<()>,
    ) -> AppendResult<Option<std::io::Error>> {
        match std::fs::hard_link(&self.path, target) {
            Ok(()) => {
                // If this fails, dropping `self` tries once more, and a later save clears what's left.
                self.committed = std::fs::remove_file(&self.path).is_ok();
                Ok(sync(target).err())
            }
            Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => Err(AppendError::TargetExists {
                path: target.to_path_buf(),
            }),
            Err(_) => {
                if if_present(std::fs::symlink_metadata(target))?.is_some() {
                    return Err(AppendError::TargetExists {
                        path: target.to_path_buf(),
                    });
                }
                self.commit(target).map_err(AppendError::Io)
            }
        }
    }

    /// Move into place. A failure from here on is only about durability, since the file is already there.
    pub(super) fn commit(mut self, target: &std::path::Path) -> std::io::Result<Option<std::io::Error>> {
        std::fs::rename(&self.path, target)?;
        self.committed = true;
        // Its folder goes before the parent is synced, so the sync records that too.
        if let Some(folder) = &self.folder {
            let _ = std::fs::remove_dir(folder);
        }
        Ok(sync_parent(target).err())
    }
}

#[cfg(any(unix, windows))]
fn sync_parent(target: &std::path::Path) -> std::io::Result<()> {
    #[cfg(unix)]
    std::fs::File::open(folder_of(target))?.sync_all()?;
    #[cfg(not(unix))]
    let _ = target;
    Ok(())
}

#[cfg(any(unix, windows))]
impl Drop for TemporaryFile {
    fn drop(&mut self) {
        if !self.committed {
            let _ = std::fs::remove_file(&self.path);
        }
        if let Some(folder) = &self.folder {
            let _ = std::fs::remove_dir(folder);
        }
    }
}

/// Copies a file for an update to be appended to: a clone where the volume allows. A test can ask for the copy a volume that can't clone gets.
#[cfg(any(unix, windows))]
fn copy_for_append(original: &std::path::Path, to: &std::path::Path) -> std::io::Result<()> {
    #[cfg(test)]
    if COPY_WITHOUT_CLONING.with(std::cell::Cell::get) {
        let mut from = std::fs::File::open(original)?;
        let mut into = std::fs::OpenOptions::new().write(true).create_new(true).open(to)?;
        std::io::copy(&mut from, &mut into)?;
        return Ok(());
    }
    std::fs::copy(original, to).map(|_| ())
}

#[cfg(all(test, any(unix, windows)))]
thread_local! {
    /// A volume that can't clone, for a test of that path.
    static COPY_WITHOUT_CLONING: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(all(test, any(unix, windows)))]
mod tests {
    use super::*;

    /// A write failure being swallowed, which would leave a file with a gap under offsets that assume none. A failing output can only be
    /// built in here, since the outputs are sealed.
    #[test]
    fn a_failed_write_abandons_the_update() {
        struct FailsAfter(usize);
        impl Write for FailsAfter {
            fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
                if self.0 < bytes.len() {
                    return Err(std::io::Error::other("disk full"));
                }
                self.0 -= bytes.len();
                Ok(bytes.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        impl sealed::Sealed for FailsAfter {}
        impl AppendOutput for FailsAfter {}

        let mut bytes = b"%PDF-1.7\n".to_vec();
        let catalog = bytes.len();
        bytes.extend_from_slice(b"1 0 obj\n<< /Type /Catalog >>\nendobj\n");
        let xref = bytes.len();
        bytes.extend_from_slice(
            format!(
                "xref\n1 1\n{catalog:010} 00000 n \ntrailer\n<< /Size 2 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n"
            )
            .as_bytes(),
        );
        let length = bytes.len();
        let reader = IndexedReader::open(crate::source::BytesSource::from(bytes)).unwrap();
        let mut writer = AppendWriter::new(&reader, FailsAfter(length)).unwrap();
        let big = Object::Stream(Stream::new(Dictionary::new(), vec![0; 256 * 1_024]));
        assert!(matches!(writer.add_object(&big), Err(AppendError::Io(_))));
        assert!(matches!(
            writer.add_object(&Object::Integer(1)),
            Err(AppendError::Abandoned)
        ));
        assert!(matches!(writer.finish(), Err(AppendError::Abandoned)));
    }

    /// A folder of planted names making one save spawn a process for each: 65,536 of them used to mean 65,536 spawns.
    #[cfg(unix)]
    #[test]
    fn a_sweep_asks_about_a_limited_number_of_processes() {
        let dir = tempfile::tempdir().unwrap();
        let mut alive = std::process::Command::new("/bin/sleep").arg("120").spawn().unwrap();
        let prefix = temporary_prefix(std::path::Path::new("doc.pdf"));
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60);
        for attempt in 0..40 {
            let path = dir.path().join(format!("{prefix}{}-{attempt}.tmp", alive.id()));
            std::fs::write(&path, b"planted").unwrap();
            std::fs::File::options()
                .write(true)
                .open(&path)
                .unwrap()
                .set_modified(old)
                .unwrap();
        }
        use std::os::unix::fs::MetadataExt;
        let own_user = std::fs::metadata(dir.path()).unwrap().uid();
        let probes = sweep_stale_temporaries(dir.path(), &prefix, own_user);
        alive.kill().unwrap();
        alive.wait().unwrap();
        assert_eq!(probes, MAX_SWEEP_PROBES);
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            40,
            "a live process's files were removed"
        );
    }

    /// A small file with one page, on disk, and a reader of it.
    #[cfg(unix)]
    fn one_page_on_disk(dir: &std::path::Path, name: &str) -> (std::path::PathBuf, Vec<u8>) {
        let mut bytes = b"%PDF-1.7\n".to_vec();
        let mut offsets = Vec::new();
        for body in [
            "<< /Type /Catalog /Pages 2 0 R >>",
            "<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
            "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 9 9] >>",
        ] {
            offsets.push(bytes.len());
            bytes.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", offsets.len()).as_bytes());
        }
        let xref = bytes.len();
        bytes.extend_from_slice(b"xref\n0 4\n0000000000 65535 f \n");
        for offset in offsets {
            bytes.extend_from_slice(format!("{offset:010} 00000 n \n").as_bytes());
        }
        bytes.extend_from_slice(format!("trailer\n<< /Size 4 /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").as_bytes());
        let path = dir.join(name);
        std::fs::write(&path, &bytes).unwrap();
        (path, bytes)
    }

    /// A turned page in place, as a Save makes it.
    #[cfg(unix)]
    fn turn_in_place(path: &std::path::Path) -> AppendResult<AppendedFile> {
        let reader = IndexedReader::open(crate::source::FileSource::open(path).unwrap()).unwrap();
        append_atomically(
            &reader,
            AppendDestination::SameFile(path),
            AppendOptions::new(),
            |writer| {
                writer
                    .write_object(
                        (3, 0),
                        &Object::Dictionary(Dictionary::from_iter([
                            ("Type", Object::Name(b"Page".to_vec())),
                            ("Parent", Object::Reference((2, 0))),
                            ("Rotate", Object::Integer(90)),
                        ])),
                    )
                    .map(|_| ())
            },
        )
    }

    /// A Save writing the whole file again for one turned page, which costs a drive its whole size every time (RectoPDF's owner: "reduce SSD wear as much as
    /// we can"); or a volume that can't clone getting a different file, or nothing. A Save starts from a clone, and where the volume can't clone, from a
    /// copy: the two come out byte for byte the same, with every original byte first, and nothing left beside the file.
    #[cfg(unix)]
    #[test]
    fn a_save_starts_from_a_clone_and_a_copy_comes_out_the_same() {
        let dir = tempfile::tempdir().unwrap();
        let (cloned, original) = one_page_on_disk(dir.path(), "cloned.pdf");
        let (copied, _) = one_page_on_disk(dir.path(), "copied.pdf");
        turn_in_place(&cloned).unwrap();
        COPY_WITHOUT_CLONING.with(|copy| copy.set(true));
        let done = turn_in_place(&copied);
        COPY_WITHOUT_CLONING.with(|copy| copy.set(false));
        let done = done.unwrap();
        let (cloned, copied) = (std::fs::read(&cloned).unwrap(), std::fs::read(&copied).unwrap());
        assert!(cloned.starts_with(&original) && cloned.len() > original.len());
        assert_eq!(cloned, copied, "the clone and the copy give the same file");
        assert_eq!(done.reader.page_count().unwrap(), 1);
        let names: Vec<_> = std::fs::read_dir(dir.path())
            .unwrap()
            .flatten()
            .map(|entry| entry.file_name())
            .collect();
        assert_eq!(names.len(), 2, "nothing left beside them: {names:?}");
    }

    /// A clone taken of a file that's changed since the reader opened it being appended to as if it were the file that was read. Its length is checked, every
    /// original byte is compared, and the save is refused with nothing changed and nothing left.
    #[cfg(unix)]
    #[test]
    fn a_clone_of_a_changed_file_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let (path, original) = one_page_on_disk(dir.path(), "doc.pdf");
        let reader = IndexedReader::open(crate::source::FileSource::open(&path).unwrap()).unwrap();
        let mut changed = original.clone();
        changed.extend_from_slice(b"% someone else's\n");
        std::fs::write(&path, &changed).unwrap();
        let refused = append_atomically(
            &reader,
            AppendDestination::SameFile(&path),
            AppendOptions::new(),
            |writer| writer.add_object(&Object::Integer(1)).map(|_| ()),
        );
        assert!(refused.is_err());
        assert_eq!(std::fs::read(&path).unwrap(), changed, "the other version stays");
        assert_eq!(
            std::fs::read_dir(dir.path()).unwrap().count(),
            1,
            "nothing left beside it"
        );
    }

    /// A crash leaving a clone's folder for ever, holding a whole file's old blocks. A later save of that file removes it once its process is gone and it's
    /// an hour old, and only a real folder with nothing in it but the clone.
    #[cfg(unix)]
    #[test]
    fn a_crashed_saves_clone_folder_is_swept() {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = one_page_on_disk(dir.path(), "doc.pdf");
        let prefix = temporary_prefix(&path);
        let mut gone = std::process::Command::new("/usr/bin/true").spawn().unwrap();
        let dead = gone.id();
        gone.wait().unwrap();
        let folder = dir.path().join(format!("{prefix}{dead}-0.d"));
        std::fs::create_dir(&folder).unwrap();
        std::fs::write(folder.join("clone"), b"old blocks").unwrap();
        let old = std::time::SystemTime::now() - std::time::Duration::from_secs(24 * 60 * 60);
        std::fs::File::open(&folder).unwrap().set_modified(old).unwrap();
        assert_eq!(temporary_owner(&format!("{prefix}{dead}-0.d"), &prefix), Some(dead));
        turn_in_place(&path).unwrap();
        assert!(!folder.exists(), "the leftover went");
    }

    /// A number that can't be a process being probed, or taken as gone: `ps -p 0` and a number past `pid_t` say nothing useful.
    #[cfg(unix)]
    #[test]
    fn only_a_number_that_could_be_a_process_counts_as_one() {
        let prefix = ".append-0123456789abcdef-";
        assert_eq!(temporary_owner(&format!("{prefix}123-0.tmp"), prefix), Some(123));
        assert_eq!(temporary_owner(&format!("{prefix}0-0.tmp"), prefix), None);
        assert_eq!(
            temporary_owner(&format!("{prefix}2147483647-0.tmp"), prefix),
            Some(2_147_483_647)
        );
        assert_eq!(temporary_owner(&format!("{prefix}2147483648-0.tmp"), prefix), None);
        assert_eq!(temporary_owner(&format!("{prefix}99999999999-0.tmp"), prefix), None);
    }

    /// A process owned by someone else being taken as gone, because `kill -0` fails on those too: its file was in use.
    #[cfg(unix)]
    #[test]
    fn a_process_of_another_user_exists() {
        assert_eq!(process_exists(1), Some(true));
        assert_eq!(process_exists(std::process::id()), Some(true));
    }

    /// The temporary name surviving a power cut because its removal came after the folder sync, which left it as a second link that
    /// blocked every later save. By the time the folder is synced, the name has to be gone.
    #[test]
    fn a_new_files_temporary_name_is_gone_before_the_folder_is_synced() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().join("new.pdf");
        let (mut file, temporary) = TemporaryFile::create_beside(&target, None).unwrap();
        file.write_all(b"whole").unwrap();
        drop(file);
        let name = temporary.path.clone();
        temporary
            .commit_new_then(&target, |synced| {
                assert_eq!(synced, target);
                assert!(!name.exists(), "the temporary name was still there at the sync");
                assert_eq!(std::fs::read(&target).unwrap(), b"whole");
                Ok(())
            })
            .unwrap();
    }

    /// A bare file name having an empty parent, which used to skip the folder sync without a word.
    #[test]
    fn a_bare_file_name_syncs_the_current_folder() {
        assert_eq!(folder_of(std::path::Path::new("doc.pdf")), std::path::Path::new("."));
        assert_eq!(folder_of(std::path::Path::new("a/doc.pdf")), std::path::Path::new("a"));
        assert_eq!(folder_of(std::path::Path::new("/doc.pdf")), std::path::Path::new("/"));
    }
}
