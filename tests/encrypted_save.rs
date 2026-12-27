//! Integration tests for compartmentalized encrypted Save (`append_atomically` and
//! `rewrite_atomically`) across V2 (RC4-128), V4 (AES-128), V5/R6 (AES-256),
//! permissions-only encryption, `/EncryptMetadata false`, streaming writes, and
//! fail-closed refusal guards.

use std::collections::BTreeMap;
use std::io::Cursor;
use std::sync::Arc;

use lopdf::encryption::crypt_filters::{Aes128CryptFilter, Aes256CryptFilter, CryptFilter};
use lopdf::{
    AppendDestination, AppendError, AppendOptions, AppendWriter, BytesSource, Dictionary, Document, EncryptionState,
    EncryptionVersion, FileSource, IndexedReader, IndexedReaderError, IndexedReaderOptions, LoadOptions, Object,
    Permissions, RewriteChanges, RewriteError, RewriteForm, RewriteFormChoice, RewriteOptions, RewritePolicy,
    SaveOptions, Stream, StringFormat, append_atomically, dictionary, rewrite_atomically,
};

#[derive(Clone, Copy, Debug)]
enum Scheme {
    V2Rc4,
    V4Aes128,
    V4Aes128PlainMetadata,
    V5Aes256,
    V5Aes256PlainMetadata,
    V5PermissionsOnly,
}

impl Scheme {
    fn user_password(self) -> &'static str {
        match self {
            Self::V5PermissionsOnly => "",
            _ => "user-pass-42",
        }
    }

    fn owner_password(self) -> &'static str {
        "owner-pass-99"
    }

    fn encrypt_metadata(self) -> bool {
        !matches!(self, Self::V4Aes128PlainMetadata | Self::V5Aes256PlainMetadata)
    }

    fn requires_password(self) -> bool {
        !matches!(self, Self::V5PermissionsOnly)
    }
}

fn build_two_page_doc() -> Document {
    let mut doc = Document::with_version("1.7");
    let pages_id = doc.new_object_id();
    let font_id = doc.add_object(dictionary! {
        "Type" => "Font",
        "Subtype" => "Type1",
        "BaseFont" => "Helvetica",
    });
    let resources_id = doc.add_object(dictionary! {
        "Font" => dictionary! { "F1" => font_id },
    });

    let c1 = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Original Page One) Tj ET".to_vec(),
    ));
    let p1 = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Resources" => resources_id,
        "Contents" => c1,
    });

    let c2 = doc.add_object(Stream::new(
        dictionary! {},
        b"BT /F1 12 Tf 72 720 Td (Original Page Two) Tj ET".to_vec(),
    ));
    let p2 = doc.add_object(dictionary! {
        "Type" => "Page",
        "Parent" => pages_id,
        "MediaBox" => vec![0.into(), 0.into(), 612.into(), 792.into()],
        "Resources" => resources_id,
        "Contents" => c2,
    });

    doc.objects.insert(
        pages_id,
        Object::Dictionary(dictionary! {
            "Type" => "Pages",
            "Kids" => vec![p1.into(), p2.into()],
            "Count" => 2,
        }),
    );

    let catalog_id = doc.add_object(dictionary! {
        "Type" => "Catalog",
        "Pages" => pages_id,
    });
    let info_id = doc.add_object(dictionary! {
        "Title" => Object::String(b"Secret Title".to_vec(), StringFormat::Literal),
    });
    doc.trailer.set("Root", catalog_id);
    doc.trailer.set("Info", info_id);
    doc.trailer.set(
        "ID",
        Object::Array(vec![
            Object::String(b"0123456789abcdef".to_vec(), StringFormat::Hexadecimal),
            Object::String(b"fedcba9876543210".to_vec(), StringFormat::Hexadecimal),
        ]),
    );
    doc
}

fn encrypted_pdf_bytes(scheme: Scheme, use_xref_streams: bool) -> Vec<u8> {
    let mut doc = build_two_page_doc();
    let user = scheme.user_password();
    let owner = scheme.owner_password();
    let permissions = Permissions::PRINTABLE | Permissions::MODIFIABLE | Permissions::ASSEMBLABLE;

    let version = match scheme {
        Scheme::V2Rc4 => EncryptionVersion::V2 {
            document: &doc,
            owner_password: owner,
            user_password: user,
            key_length: 128,
            permissions,
        },
        Scheme::V4Aes128 | Scheme::V4Aes128PlainMetadata => {
            let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
            filters.insert(b"StdCF".to_vec(), Arc::new(Aes128CryptFilter));
            EncryptionVersion::V4 {
                document: &doc,
                encrypt_metadata: scheme.encrypt_metadata(),
                crypt_filters: filters,
                stream_filter: b"StdCF".to_vec(),
                string_filter: b"StdCF".to_vec(),
                owner_password: owner,
                user_password: user,
                permissions,
            }
        }
        Scheme::V5Aes256 | Scheme::V5Aes256PlainMetadata | Scheme::V5PermissionsOnly => {
            let mut filters: BTreeMap<Vec<u8>, Arc<dyn CryptFilter>> = BTreeMap::new();
            filters.insert(b"StdCF".to_vec(), Arc::new(Aes256CryptFilter));
            EncryptionVersion::V5 {
                encrypt_metadata: scheme.encrypt_metadata(),
                crypt_filters: filters,
                file_encryption_key: &[0x5A; 32],
                stream_filter: b"StdCF".to_vec(),
                string_filter: b"StdCF".to_vec(),
                owner_password: owner,
                user_password: user,
                permissions,
            }
        }
    };

    let state = EncryptionState::try_from(version).expect("encryption state");
    doc.encrypt(&state).expect("encrypt document");
    let mut bytes = Vec::new();
    doc.save_with_options(
        &mut bytes,
        SaveOptions {
            use_xref_streams,
            use_object_streams: false,
            ..Default::default()
        },
    )
    .expect("save encrypted fixture");
    bytes
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn open_with_password(bytes: Vec<u8>, password: Option<&str>) -> IndexedReader {
    let mut options = IndexedReaderOptions::default();
    if let Some(pw) = password {
        options.password = Some(pw.as_bytes().to_vec());
    }
    IndexedReader::open_with_options(BytesSource::from(bytes), options).expect("open encrypted")
}

#[test]
fn encrypted_append_round_trips_all_schemes_including_streaming_and_metadata() {
    let schemes = [
        Scheme::V2Rc4,
        Scheme::V4Aes128,
        Scheme::V4Aes128PlainMetadata,
        Scheme::V5Aes256,
        Scheme::V5Aes256PlainMetadata,
        Scheme::V5PermissionsOnly,
    ];
    let secret_str = b"CONFIDENTIAL_APPEND_MARKER_99182";
    let secret_stream_text = b"SECRET_STREAM_PAYLOAD_77123_".repeat(3_500); // > 64 KiB multi-chunk streaming
    let metadata_xml = b"<?xpacket begin=''?><x:xmpmeta>UNENCRYPTED_XMP_MARKER</x:xmpmeta>";

    for scheme in schemes {
        for use_xref_streams in [false, true] {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("encrypted.pdf");
            let original = encrypted_pdf_bytes(scheme, use_xref_streams);
            std::fs::write(&path, &original).unwrap();

            let mut options = IndexedReaderOptions::default();
            if scheme.requires_password() {
                options.password = Some(scheme.user_password().as_bytes().to_vec());
            }
            let reader = IndexedReader::open_with_options(FileSource::open(&path).unwrap(), options).unwrap();
            assert!(reader.is_encrypted());
            assert!(reader.is_authenticated());
            reader.check_appendable().unwrap();

            let mut added_string_id = (0, 0);
            let mut added_stream_id = (0, 0);
            let mut added_empty_stream_id = (0, 0);
            let mut added_metadata_id = (0, 0);

            let appended = append_atomically(
                &reader,
                AppendDestination::SameFile(&path),
                AppendOptions::new(),
                |writer| {
                    added_string_id = writer
                        .add_object(&Object::Dictionary(dictionary! {
                            "Note" => Object::String(secret_str.to_vec(), StringFormat::Literal),
                        }))?
                        .id;

                    // Multi-chunk streaming write (> 64 KiB) to test StreamingStreamEncryptor.
                    added_stream_id = writer.allocate()?;
                    let mut cursor = Cursor::new(secret_stream_text.as_slice());
                    writer.write_stream_from(
                        added_stream_id,
                        &Dictionary::new(),
                        secret_stream_text.len() as u64,
                        &mut cursor,
                    )?;

                    // 0-byte streaming write to test AES empty-block PKCS#7 padding.
                    added_empty_stream_id = writer.allocate()?;
                    let mut empty = Cursor::new(&[][..]);
                    writer.write_stream_from(added_empty_stream_id, &Dictionary::new(), 0, &mut empty)?;

                    // Metadata stream to verify `/EncryptMetadata false` leaves it in clear.
                    added_metadata_id = writer
                        .add_object(&Object::Stream(Stream::new(
                            dictionary! { "Type" => "Metadata", "Subtype" => "XML" },
                            metadata_xml.to_vec(),
                        )))?
                        .id;
                    Ok(())
                },
            )
            .unwrap_or_else(|err| {
                panic!("append_atomically failed for {scheme:?} (xref_stream={use_xref_streams}): {err}")
            });

            let saved = std::fs::read(&path).unwrap();
            assert_eq!(saved.len() as u64, appended.summary.new_len);
            assert!(saved.starts_with(&original), "original bytes must remain untouched");

            // Ciphertext check: secret plaintext must NOT appear in raw saved bytes.
            assert!(
                !contains_subslice(&saved, secret_str),
                "{scheme:?}: appended string leaked in plaintext"
            );
            assert!(
                !contains_subslice(&saved, b"SECRET_STREAM_PAYLOAD_77123_"),
                "{scheme:?}: appended stream leaked in plaintext"
            );
            if scheme.encrypt_metadata() {
                assert!(
                    !contains_subslice(&saved, b"UNENCRYPTED_XMP_MARKER"),
                    "{scheme:?}: metadata should be encrypted when EncryptMetadata=true"
                );
            } else {
                assert!(
                    contains_subslice(&saved, b"UNENCRYPTED_XMP_MARKER"),
                    "{scheme:?}: metadata should stay plaintext when EncryptMetadata=false"
                );
            }

            // Opening without password must still fail when a user password is set.
            if scheme.requires_password() {
                let unauth = IndexedReader::open(BytesSource::from(saved.clone()));
                assert!(
                    matches!(unauth, Err(IndexedReaderError::PasswordRequired)),
                    "{scheme:?}: expected PasswordRequired without password"
                );
            }

            // Re-open fresh with user password (and owner password) and verify every object.
            for pw in [scheme.user_password(), scheme.owner_password()] {
                let reopened = open_with_password(saved.clone(), Some(pw));
                assert_eq!(reopened.page_map().unwrap().len(), 2);

                let note_obj = reopened.resolve_object(added_string_id).unwrap();
                assert_eq!(
                    note_obj.as_dict().unwrap().get(b"Note").unwrap().as_str().unwrap(),
                    secret_str
                );

                let stream_obj = reopened.resolve_object(added_stream_id).unwrap();
                assert_eq!(stream_obj.as_stream().unwrap().content, secret_stream_text);

                let empty_obj = reopened.resolve_object(added_empty_stream_id).unwrap();
                assert!(empty_obj.as_stream().unwrap().content.is_empty());

                let meta_obj = reopened.resolve_object(added_metadata_id).unwrap();
                assert_eq!(meta_obj.as_stream().unwrap().content, metadata_xml);

                // Eager lopdf::Document oracle must also load and extract original text cleanly.
                let eager = Document::load_mem_with_options(&saved, LoadOptions::with_password(pw)).unwrap();
                assert_eq!(eager.get_pages().len(), 2);
                let text = eager.extract_text(&[1, 2]).unwrap();
                assert!(text.contains("Original Page One"), "{scheme:?}: {text:?}");
                assert!(text.contains("Original Page Two"), "{scheme:?}: {text:?}");
            }
        }
    }
}

#[test]
fn encrypted_rewrite_round_trips_all_schemes_forms_page_removal_and_imported_streams() {
    let schemes = [
        Scheme::V2Rc4,
        Scheme::V4Aes128,
        Scheme::V4Aes128PlainMetadata,
        Scheme::V5Aes256,
        Scheme::V5Aes256PlainMetadata,
        Scheme::V5PermissionsOnly,
    ];
    let imported_text = b"BT /F1 12 Tf 72 700 Td (IMPORTED_SECRET_PAGE_88421) Tj ET";
    let streaming_payload = b"REWRITE_STREAMING_SECRET_5512_".repeat(3_000); // > 64 KiB

    for scheme in schemes {
        for form in [RewriteForm::Table, RewriteForm::Stream] {
            let dir = tempfile::tempdir().unwrap();
            let src_path = dir.path().join("src.pdf");
            let dst_path = dir.path().join("rewritten.pdf");
            let original = encrypted_pdf_bytes(scheme, form == RewriteForm::Stream);
            std::fs::write(&src_path, &original).unwrap();

            let mut options = IndexedReaderOptions::default();
            if scheme.requires_password() {
                options.password = Some(scheme.user_password().as_bytes().to_vec());
            }
            let reader = IndexedReader::open_with_options(FileSource::open(&src_path).unwrap(), options).unwrap();
            reader.check_rewritable().unwrap();

            let page0_id = reader.page_map().unwrap().get(0).unwrap().id();
            let page0_base = reader.resolve_object(page0_id).unwrap().as_dict().unwrap().clone();
            let mut note_id = (0, 0);
            let mut extra_stream_id = (0, 0);

            let policy = RewritePolicy::new().form(RewriteFormChoice::Force(form));
            let _rewritten = rewrite_atomically(
                &reader,
                AppendDestination::NewFile(&dst_path),
                RewriteOptions::new().policy(policy),
                |changes| {
                    // Remove page 1 (second page) to exercise encrypted content-stream scanning & resource pruning.
                    changes.remove_page(1);

                    let new_content_id = changes.allocate()?;
                    changes.write_object(
                        new_content_id,
                        Object::Stream(Stream::new(Dictionary::new(), imported_text.to_vec())),
                    )?;
                    extra_stream_id = changes.allocate()?;
                    let cursor = Cursor::new(streaming_payload.clone());
                    changes.write_stream_from(
                        extra_stream_id,
                        Dictionary::new(),
                        streaming_payload.len() as u64,
                        cursor,
                    )?;
                    note_id = changes.add_object(Object::Dictionary(dictionary! {
                        "SecretNote" => Object::String(b"REWRITE_NOTE_4491".to_vec(), StringFormat::Literal),
                        "Blob" => extra_stream_id,
                    }))?;
                    let mut page0_dict = page0_base.clone();
                    page0_dict.set("Contents", new_content_id);
                    page0_dict.set("RectoTestNote", note_id);
                    changes.write_object(page0_id, Object::Dictionary(page0_dict))?;
                    Ok(())
                },
            )
            .unwrap_or_else(|err| panic!("rewrite_atomically failed for {scheme:?} ({form:?}): {err}"));

            let saved = std::fs::read(&dst_path).unwrap();

            // Ciphertext check: neither new strings, new streams, nor original title may appear in plaintext.
            assert!(
                !contains_subslice(&saved, b"IMPORTED_SECRET_PAGE_88421"),
                "{scheme:?}/{form:?}: rewritten content stream leaked"
            );
            assert!(
                !contains_subslice(&saved, b"REWRITE_STREAMING_SECRET_5512_"),
                "{scheme:?}/{form:?}: streaming rewrite payload leaked"
            );
            assert!(
                !contains_subslice(&saved, b"REWRITE_NOTE_4491"),
                "{scheme:?}/{form:?}: rewritten dict string leaked"
            );
            assert!(
                !contains_subslice(&saved, b"Secret Title"),
                "{scheme:?}/{form:?}: /Info title leaked"
            );

            // Opening without password must fail if a user password is set.
            if scheme.requires_password() {
                let unauth = IndexedReader::open(BytesSource::from(saved.clone()));
                assert!(matches!(unauth, Err(IndexedReaderError::PasswordRequired)));
            }

            // Re-open fresh with password and verify 1 page, replaced text, note, and streaming blob.
            let reopened = open_with_password(saved.clone(), Some(scheme.user_password()));
            assert!(reopened.is_encrypted());
            assert_eq!(reopened.page_map().unwrap().len(), 1);
            let resolved_note = reopened.resolve_object(note_id).unwrap();
            assert_eq!(
                resolved_note
                    .as_dict()
                    .unwrap()
                    .get(b"SecretNote")
                    .unwrap()
                    .as_str()
                    .unwrap(),
                b"REWRITE_NOTE_4491"
            );
            let resolved_blob = reopened.resolve_object(extra_stream_id).unwrap();
            assert_eq!(resolved_blob.as_stream().unwrap().content, streaming_payload);

            // Eager Document oracle check.
            let eager = Document::load_mem_with_options(&saved, LoadOptions::with_password(scheme.user_password()))
                .unwrap();
            assert_eq!(eager.get_pages().len(), 1);
            let text = eager.extract_text(&[1]).unwrap();
            assert!(text.contains("IMPORTED_SECRET_PAGE_88421"), "{scheme:?}/{form:?}: {text:?}");
            assert!(
                !text.contains("Original Page Two"),
                "{scheme:?}/{form:?}: removed page stayed"
            );
        }
    }
}

#[test]
fn cannot_overwrite_or_remove_encrypt_dictionary() {
    let original = encrypted_pdf_bytes(Scheme::V5Aes256, false);
    let reader = open_with_password(original, Some("user-pass-42"));
    let encrypt_id = reader
        .trailer_entry_raw_owned(b"Encrypt")
        .unwrap()
        .as_reference()
        .expect("indirect /Encrypt");

    let mut append = AppendWriter::new(&reader, Vec::new()).unwrap();
    assert!(matches!(
        append.write_object(encrypt_id, &Object::Dictionary(Dictionary::new())),
        Err(AppendError::InvalidObject { .. })
    ));

    let mut rewrite = RewriteChanges::new(&reader).unwrap();
    assert!(matches!(
        rewrite.write_object(encrypt_id, Object::Dictionary(Dictionary::new())),
        Err(RewriteError::InvalidObject { .. })
    ));

    let mut rewrite_remove = RewriteChanges::new(&reader).unwrap();
    rewrite_remove.remove_object(encrypt_id);
    assert!(matches!(
        rewrite_remove.write_unverified_to(RewritePolicy::new(), Vec::new()),
        Err(RewriteError::InvalidObject { .. })
    ));
}
