//! Compartmentalized encryption support for the indexed append and rewrite writers.
//!
//! All encryption policy, object/dictionary encryption, streaming stream encryption
//! (RC4, AES-128-CBC, AES-256-CBC, Identity), and post-write encrypted verification
//! live here so that `append.rs` and `rewrite/` only carry small, obvious hooks and
//! upstream `lopdf` files need no fork edits.

use std::io::Read;
use std::sync::Arc;

use aes::cipher::{BlockModeEncrypt, KeyIvInit};

use super::revisions::COPY_CHUNK_BYTES;
use super::*;
use crate::encryption::crypt_filters::CryptFilter;
use crate::encryption::{self, DecryptionError, EncryptionState};

type Aes128CbcEnc = cbc::Encryptor<aes::Aes128>;
type Aes256CbcEnc = cbc::Encryptor<aes::Aes256>;

/// Check whether `reader` can be written back while preserving its encryption.
///
/// Unencrypted readers return `Ok(None)`. Authenticated encrypted readers using
/// Standard password security with supported crypt filters return `Ok(Some(state))`.
/// Any unauthenticated, malformed, or unsupported encryption configuration fails
/// closed with `Err(())` before any output bytes are written.
pub(super) fn validate_writable_encryption(reader: &IndexedReader) -> Result<Option<&EncryptionState>, ()> {
    if !reader.is_encrypted() {
        return Ok(None);
    }
    let Some(state) = reader.index.encryption_state.as_ref() else {
        return Err(());
    };
    if !matches!(state.version(), 1 | 2 | 4 | 5) || !matches!(state.revision(), 2..=6) {
        return Err(());
    }
    let key_len = state.file_encryption_key().len();
    let valid_key_len = match state.version() {
        1 | 2 => (5..=16).contains(&key_len),
        4 => key_len == 16,
        5 => key_len == 32,
        _ => false,
    };
    if !valid_key_len {
        return Err(());
    }

    if state.version() >= 4 {
        for filter_name in [state.default_stream_filter(), state.default_string_filter()] {
            if !filter_name.is_empty() && filter_name != b"Identity" && !state.crypt_filters().contains_key(filter_name)
            {
                return Err(());
            }
        }
    }
    for method in [
        state.get_stream_filter().method(),
        state.get_string_filter().method(),
    ] {
        if !matches!(method, b"Identity" | b"V2" | b"AESV2" | b"AESV3") {
            return Err(());
        }
    }

    // Verify the /Encrypt dictionary is readable and uses the Standard handler.
    let Ok(Some((_, encrypt_dict))) = resolve_encrypt_dictionary(reader) else {
        return Err(());
    };
    if encrypt_dict.get(b"Filter").and_then(Object::as_name).ok() != Some(b"Standard".as_slice()) {
        return Err(());
    }
    if state.version() >= 4
        && let Ok(eff) = encrypt_dict.get(b"EFF").and_then(Object::as_name)
        && eff != b"Identity"
        && !state.crypt_filters().contains_key(eff)
    {
        return Err(());
    }

    // Revisions 2..=4 bind the file encryption key to the permanent /ID[0] string.
    if (2..=4).contains(&state.revision()) {
        let valid_id = matches!(
            reader.index.trailer.get(b"ID"),
            Ok(Object::Array(parts))
                if parts.len() == 2 && parts.iter().all(|part| matches!(part, Object::String(..)))
        );
        if !valid_id {
            return Err(());
        }
    }

    Ok(Some(state))
}

/// Resolve the document's unencrypted `/Encrypt` dictionary, together with its
/// indirect object id when referenced rather than direct in the trailer.
pub(super) fn resolve_encrypt_dictionary(
    reader: &IndexedReader,
) -> IndexedReaderResult<Option<(Option<crate::ObjectId>, Dictionary)>> {
    let Ok(encrypt) = reader.index.trailer.get(b"Encrypt") else {
        return Ok(None);
    };
    if let Ok(dict) = encrypt.as_dict() {
        return Ok(Some((None, dict.clone())));
    }
    if let Ok(id) = encrypt.as_reference() {
        // ISO 32000-1 §7.5.7: the encryption dictionary must not live in an object stream.
        if !matches!(
            reader.index.locations.get(&id.0),
            Some(ObjectLocation64::Normal { generation, .. }) if *generation == id.1
        ) {
            return Err(IndexedReaderError::InvalidEncryptDictionary);
        }
        let mut state = ResolutionState::default();
        let object = reader.resolve_normal_plain(id, &mut state)?;
        let dict = object
            .as_dict()
            .map_err(|_| IndexedReaderError::InvalidEncryptDictionary)?
            .clone();
        return Ok(Some((Some(id), dict)));
    }
    Err(IndexedReaderError::InvalidEncryptDictionary)
}

/// Encrypt a whole indirect object before writing it, skipping `/Encrypt` itself.
pub(super) fn encrypt_object(
    state: &EncryptionState, encrypt_object_id: Option<crate::ObjectId>, id: crate::ObjectId, object: &mut Object,
) -> Result<(), DecryptionError> {
    if encrypt_object_id == Some(id) {
        return Ok(());
    }
    encryption::encrypt_object(state, id, object)
}

/// Encrypt the strings inside a stream dictionary (respecting `/XRef`, `/Metadata`,
/// and signature `/Contents` exemptions).
pub(super) fn encrypt_dictionary(
    state: &EncryptionState, id: crate::ObjectId, dict: &mut Dictionary,
) -> Result<(), DecryptionError> {
    if dict.has_type(b"XRef") || (dict.has_type(b"Metadata") && !state.encrypt_metadata()) {
        return Ok(());
    }
    let mut wrapped = Object::Dictionary(std::mem::take(dict));
    let result = encryption::encrypt_object(state, id, &mut wrapped);
    if let Object::Dictionary(encrypted) = wrapped {
        *dict = encrypted;
    }
    result
}

/// Decrypt the strings inside a stream dictionary (mirror of [`encrypt_dictionary`]).
pub(super) fn decrypt_dictionary(
    state: &EncryptionState, id: crate::ObjectId, dict: &mut Dictionary,
) -> Result<(), DecryptionError> {
    if dict.has_type(b"XRef") || (dict.has_type(b"Metadata") && !state.encrypt_metadata()) {
        return Ok(());
    }
    let mut wrapped = Object::Dictionary(std::mem::take(dict));
    let result = encryption::decrypt_object(state, id, &mut wrapped);
    if let Object::Dictionary(decrypted) = wrapped {
        *dict = decrypted;
    }
    result
}

/// Determine the crypt filter governing a stream's content bytes, or `None` when
/// the stream stays in clear (`/XRef`, unencrypted `/Metadata`, or `Identity`).
pub(super) fn stream_filter_for(
    state: &EncryptionState, dict: &Dictionary,
) -> Result<Option<Arc<dyn CryptFilter>>, DecryptionError> {
    if dict.has_type(b"XRef") {
        return Ok(None);
    }
    if dict.has_type(b"Metadata") && !state.encrypt_metadata() {
        return Ok(None);
    }
    if let Some(filters) = stream_filter_names(dict)
        && let Some(crypt_index) = filters.iter().position(|name| name.as_slice() == b"Crypt")
    {
        let params = match dict.get(b"DecodeParms").ok() {
            Some(Object::Array(params)) => params.get(crypt_index).and_then(|param| param.as_dict().ok()),
            Some(Object::Dictionary(dict)) => Some(dict),
            _ => None,
        };
        let Some(name) = params
            .and_then(|dict| dict.get(b"Name").ok())
            .and_then(|object| object.as_name().ok())
        else {
            return Ok(None);
        };
        if name == b"Identity" {
            return Ok(None);
        }
        let filter = state
            .crypt_filters()
            .get(name)
            .cloned()
            .ok_or(DecryptionError::UnsupportedEncryption)?;
        return if filter.method() == b"Identity" {
            Ok(None)
        } else {
            Ok(Some(filter))
        };
    }

    let filter = state.get_stream_filter();
    if filter.method() == b"Identity" {
        Ok(None)
    } else {
        Ok(Some(filter))
    }
}

fn stream_filter_names(dict: &Dictionary) -> Option<Vec<Vec<u8>>> {
    match dict.get(b"Filter").ok()? {
        Object::Name(name) => Some(vec![name.clone()]),
        Object::Array(items) => {
            let mut names = Vec::with_capacity(items.len());
            for item in items {
                names.push(item.as_name().ok()?.to_vec());
            }
            Some(names)
        }
        _ => None,
    }
}

/// Encrypt a whole stream payload held in memory (used for `Object::Stream` and new `ObjStm`).
pub(super) fn encrypt_stream_bytes(
    state: &EncryptionState, id: crate::ObjectId, dict: &Dictionary, plaintext: &[u8],
) -> Result<Vec<u8>, DecryptionError> {
    let Some(filter) = stream_filter_for(state, dict)? else {
        return Ok(plaintext.to_vec());
    };
    let key = filter.compute_key(state.file_encryption_key(), id)?;
    filter.encrypt(&key, plaintext)
}

/// Decrypt a whole stream payload held in memory (used when scanning source streams during rewrite).
pub(super) fn decrypt_stream_bytes(
    state: &EncryptionState, id: crate::ObjectId, dict: &Dictionary, ciphertext: &[u8],
) -> Result<Vec<u8>, DecryptionError> {
    let Some(filter) = stream_filter_for(state, dict)? else {
        return Ok(ciphertext.to_vec());
    };
    let key = filter.compute_key(state.file_encryption_key(), id)?;
    filter.decrypt(&key, ciphertext)
}

/// Exact byte length of an encrypted stream given its plaintext length.
pub(super) fn encrypted_stream_length(
    state: &EncryptionState, dict: &Dictionary, plain_len: u64,
) -> Result<u64, DecryptionError> {
    let Some(filter) = stream_filter_for(state, dict)? else {
        return Ok(plain_len);
    };
    match filter.method() {
        b"Identity" | b"V2" => Ok(plain_len),
        b"AESV2" | b"AESV3" => {
            let blocks = plain_len.checked_div(16).and_then(|n| n.checked_add(1));
            let padded = blocks.and_then(|n| n.checked_mul(16));
            padded
                .and_then(|n| n.checked_add(16))
                .ok_or(DecryptionError::InvalidCipherTextLength)
        }
        _ => Err(DecryptionError::UnsupportedEncryption),
    }
}

/// Outcome of streaming `plain_len` bytes from a reader through the stream encryptor.
pub(super) enum StreamCopyError<E> {
    LengthMismatch,
    Crypto,
    Io(std::io::Error),
    Emit(E),
}

/// Read exactly `plain_len` bytes from `content`, encrypt on the fly in bounded chunks,
/// and emit the ciphertext via `emit`. Returns the exact number of ciphertext bytes emitted.
pub(super) fn copy_encrypted_from_reader<E>(
    state: &EncryptionState, id: crate::ObjectId, dict: &Dictionary, plain_len: u64, content: &mut dyn Read,
    buffer: &mut [u8], mut emit: impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<u64, StreamCopyError<E>> {
    let mut encryptor = StreamingStreamEncryptor::new(state, id, dict).map_err(|_| StreamCopyError::Crypto)?;
    let mut emitted = 0_u64;
    encryptor.write_header(&mut |bytes| {
        emitted += bytes.len() as u64;
        emit(bytes)
    })?;

    let mut left = plain_len;
    let chunk_cap = buffer.len().clamp(1, COPY_CHUNK_BYTES);
    loop {
        let step = usize::try_from(left).map_or(chunk_cap, |left| left.min(chunk_cap));
        // Probe one extra byte once `left == 0` so an over-long reader is caught.
        let probe = if step == 0 { 1 } else { step };
        let read = match content.read(&mut buffer[..probe]) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(StreamCopyError::Io(error)),
        };
        if (read == 0 && left > 0) || (read > 0 && left == 0) {
            return Err(StreamCopyError::LengthMismatch);
        }
        if read == 0 {
            break;
        }
        encryptor.update(&buffer[..read], &mut |bytes| {
            emitted += bytes.len() as u64;
            emit(bytes)
        })?;
        left -= read as u64;
    }

    encryptor.finish(&mut |bytes| {
        emitted += bytes.len() as u64;
        emit(bytes)
    })?;
    Ok(emitted)
}

enum StreamingStreamEncryptor {
    Identity,
    Rc4(Box<StreamingRc4>),
    Aes128 {
        iv: [u8; 16],
        enc: Box<Aes128CbcEnc>,
        tail: [u8; 16],
        tail_len: usize,
    },
    Aes256 {
        iv: [u8; 16],
        enc: Box<Aes256CbcEnc>,
        tail: [u8; 16],
        tail_len: usize,
    },
}

impl StreamingStreamEncryptor {
    fn new(state: &EncryptionState, id: crate::ObjectId, dict: &Dictionary) -> Result<Self, DecryptionError> {
        let Some(filter) = stream_filter_for(state, dict)? else {
            return Ok(Self::Identity);
        };
        let key = filter.compute_key(state.file_encryption_key(), id)?;
        match filter.method() {
            b"Identity" => Ok(Self::Identity),
            b"V2" => Ok(Self::Rc4(Box::new(StreamingRc4::new(&key)?))),
            b"AESV2" => {
                let key: &[u8; 16] = key.as_slice().try_into().map_err(|_| DecryptionError::InvalidKeyLength)?;
                let mut iv = [0_u8; 16];
                getrandom::fill(&mut iv)?;
                Ok(Self::Aes128 {
                    iv,
                    enc: Box::new(Aes128CbcEnc::new(key.into(), &iv.into())),
                    tail: [0_u8; 16],
                    tail_len: 0,
                })
            }
            b"AESV3" => {
                let key: &[u8; 32] = key.as_slice().try_into().map_err(|_| DecryptionError::InvalidKeyLength)?;
                let mut iv = [0_u8; 16];
                getrandom::fill(&mut iv)?;
                Ok(Self::Aes256 {
                    iv,
                    enc: Box::new(Aes256CbcEnc::new(key.into(), &iv.into())),
                    tail: [0_u8; 16],
                    tail_len: 0,
                })
            }
            _ => Err(DecryptionError::UnsupportedEncryption),
        }
    }

    fn write_header<E>(&mut self, emit: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), StreamCopyError<E>> {
        match self {
            Self::Identity | Self::Rc4(_) => Ok(()),
            Self::Aes128 { iv, .. } | Self::Aes256 { iv, .. } => emit(iv).map_err(StreamCopyError::Emit),
        }
    }

    fn update<E>(
        &mut self, chunk: &[u8], emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
    ) -> Result<(), StreamCopyError<E>> {
        match self {
            Self::Identity => emit(chunk).map_err(StreamCopyError::Emit),
            Self::Rc4(rc4) => {
                let mut out = vec![0_u8; chunk.len()];
                rc4.apply(chunk, &mut out);
                emit(&out).map_err(StreamCopyError::Emit)
            }
            Self::Aes128 { enc, tail, tail_len, .. } => {
                encrypt_aes_chunk(chunk, tail, tail_len, |block| enc.encrypt_block(block.into()), emit)
            }
            Self::Aes256 { enc, tail, tail_len, .. } => {
                encrypt_aes_chunk(chunk, tail, tail_len, |block| enc.encrypt_block(block.into()), emit)
            }
        }
    }

    fn finish<E>(self, emit: &mut impl FnMut(&[u8]) -> Result<(), E>) -> Result<(), StreamCopyError<E>> {
        match self {
            Self::Identity | Self::Rc4(_) => Ok(()),
            Self::Aes128 {
                mut enc,
                mut tail,
                tail_len,
                ..
            } => {
                let pad = (16 - tail_len) as u8;
                tail[tail_len..16].fill(pad);
                enc.encrypt_block((&mut tail).into());
                emit(&tail).map_err(StreamCopyError::Emit)
            }
            Self::Aes256 {
                mut enc,
                mut tail,
                tail_len,
                ..
            } => {
                let pad = (16 - tail_len) as u8;
                tail[tail_len..16].fill(pad);
                enc.encrypt_block((&mut tail).into());
                emit(&tail).map_err(StreamCopyError::Emit)
            }
        }
    }
}

fn encrypt_aes_chunk<E>(
    mut chunk: &[u8], tail: &mut [u8; 16], tail_len: &mut usize, mut encrypt_block: impl FnMut(&mut [u8; 16]),
    emit: &mut impl FnMut(&[u8]) -> Result<(), E>,
) -> Result<(), StreamCopyError<E>> {
    let mut out = Vec::with_capacity((chunk.len() + *tail_len) & !15);
    if *tail_len > 0 {
        let take = (16 - *tail_len).min(chunk.len());
        tail[*tail_len..*tail_len + take].copy_from_slice(&chunk[..take]);
        *tail_len += take;
        chunk = &chunk[take..];
        if *tail_len == 16 {
            encrypt_block(tail);
            out.extend_from_slice(tail);
            *tail_len = 0;
        }
    }
    let (blocks, rem) = chunk.as_chunks::<16>();
    for &block_bytes in blocks {
        let mut block = block_bytes;
        encrypt_block(&mut block);
        out.extend_from_slice(&block);
    }
    if !rem.is_empty() {
        tail[..rem.len()].copy_from_slice(rem);
        *tail_len = rem.len();
    }
    if !out.is_empty() {
        emit(&out).map_err(StreamCopyError::Emit)?;
    }
    Ok(())
}

/// Streaming RC4 cipher state (kept local to this compartment so upstream `encryption::rc4`
/// needs no visibility edits).
struct StreamingRc4 {
    state: [u8; 256],
    i: u8,
    j: u8,
}

impl StreamingRc4 {
    fn new(key: &[u8]) -> Result<Self, DecryptionError> {
        if key.is_empty() || key.len() > 256 {
            return Err(DecryptionError::InvalidKeyLength);
        }
        let mut state = [0_u8; 256];
        for (idx, slot) in state.iter_mut().enumerate() {
            *slot = idx as u8;
        }
        let mut j = 0_u8;
        for i in 0..256 {
            j = j.wrapping_add(state[i]).wrapping_add(key[i % key.len()]);
            state.swap(i, j as usize);
        }
        Ok(Self { state, i: 0, j: 0 })
    }

    fn apply(&mut self, input: &[u8], output: &mut [u8]) {
        for (src, dst) in input.iter().zip(output.iter_mut()) {
            self.i = self.i.wrapping_add(1);
            self.j = self.j.wrapping_add(self.state[self.i as usize]);
            self.state.swap(self.i as usize, self.j as usize);
            let k = self.state[self.state[self.i as usize].wrapping_add(self.state[self.j as usize]) as usize];
            *dst = *src ^ k;
        }
    }
}

/// Re-open a written output file for post-write verification without requiring the
/// caller's plaintext password to remain stored in `IndexedReaderOptions`.
///
/// For unencrypted documents, opens normally. For encrypted documents, verifies that
/// the written output carries the exact same `/Encrypt` dictionary (and permanent `/ID[0]`
/// for revisions 2..=4) and attaches the source reader's `EncryptionState` so every
/// written object, stream, `/Root`, and page count is decrypted and verified.
pub(super) fn open_verified_output(
    source: &IndexedReader, written: Arc<dyn RandomAccessSource>,
) -> Result<IndexedReader, &'static str> {
    let Some(expected_state) = source.index.encryption_state.as_ref() else {
        return IndexedReader::open_shared(written, source.options.clone())
            .map_err(|_| "the written file couldn't be reopened");
    };
    let expected_encrypt = resolve_encrypt_dictionary(source)
        .ok()
        .flatten()
        .ok_or("the source /Encrypt dictionary is unreadable")?;
    let mut reopened = IndexedReader::open_unauthenticated_shared(written, source.options.clone())
        .map_err(|_| "the written encrypted file couldn't be reopened")?;
    let actual_encrypt = resolve_encrypt_dictionary(&reopened)
        .ok()
        .flatten()
        .ok_or("the written file's /Encrypt dictionary is missing or invalid")?;
    if actual_encrypt.1 != expected_encrypt.1 {
        return Err("the written file's /Encrypt dictionary changed");
    }
    if (2..=4).contains(&expected_state.revision()) {
        let id0 = |reader: &IndexedReader| {
            reader
                .index
                .trailer
                .get(b"ID")
                .ok()
                .and_then(|id| id.as_array().ok())
                .and_then(|ids| ids.first())
                .cloned()
        };
        if id0(source) != id0(&reopened) {
            return Err("the permanent /ID changed on an encrypted file");
        }
    }
    reopened.install_verified_encryption(expected_state.clone(), actual_encrypt.0);
    Ok(reopened)
}
