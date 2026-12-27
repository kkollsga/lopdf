//! `Writer::write_object` is public so that callers writing a document
//! incrementally can serialize single objects with lopdf's own formatting.

use lopdf::{Dictionary, Object, Stream, StringFormat, Writer};

fn write(object: &Object) -> Vec<u8> {
    let mut out = Vec::new();
    Writer::write_object(&mut out, object).unwrap();
    out
}

#[test]
fn writes_scalars() {
    assert_eq!(write(&Object::Null), b"null");
    assert_eq!(write(&Object::Boolean(true)), b"true");
    assert_eq!(write(&Object::Boolean(false)), b"false");
    assert_eq!(write(&Object::Integer(-42)), b"-42");
    assert_eq!(write(&Object::Real(1.5)), b"1.5");
}

#[test]
fn writes_names_and_strings() {
    assert_eq!(write(&Object::Name(b"Type".to_vec())), b"/Type");
    // A space is escaped as #20.
    assert_eq!(write(&Object::Name(b"Two Words".to_vec())), b"/Two#20Words");
    assert_eq!(write(&Object::String(b"hi".to_vec(), StringFormat::Literal)), b"(hi)");
    assert_eq!(
        write(&Object::String(b"hi".to_vec(), StringFormat::Hexadecimal)),
        b"<6869>"
    );
}

#[test]
fn writes_dictionaries_and_arrays() {
    let mut dict = Dictionary::new();
    dict.set("Type", "Catalog");
    dict.set("Count", 3);
    assert_eq!(write(&Object::Dictionary(dict)), b"<</Type/Catalog/Count 3>>");

    assert_eq!(
        write(&Object::Array(vec![Object::Integer(1), Object::Integer(2)])),
        b"[1 2]"
    );
}

#[test]
fn writes_streams_with_length() {
    let stream = Stream::new(Dictionary::new(), b"abc".to_vec());
    assert_eq!(write(&Object::Stream(stream)), b"<</Length 3>>stream\nabc\nendstream");
}

#[test]
fn matches_document_save_bytes() {
    // The point of exposing the writer: hand-assembled output is byte-identical
    // to what `Document::save` produces for the same object.
    let mut dict = Dictionary::new();
    dict.set("Type", "Catalog");
    dict.set("Pages", Object::Reference((2, 0)));
    let object = Object::Dictionary(dict);

    let mut doc = lopdf::Document::with_version("1.5");
    let id = doc.add_object(object.clone());
    let mut saved = Vec::new();
    doc.save_to(&mut saved).unwrap();

    let needle = format!("{} {} obj\n", id.0, id.1);
    let start = saved
        .windows(needle.len())
        .position(|w| w == needle.as_bytes())
        .expect("object header in saved document")
        + needle.len();
    let end = saved[start..]
        .windows(b"\nendobj".len())
        .position(|w| w == b"\nendobj")
        .expect("endobj in saved document")
        + start;

    assert_eq!(&saved[start..end], write(&object).as_slice());
}

/// A literal string full of bytes to escape taking time quadratic in its length: 4 MiB of them, which
/// the reader's object limit lets through from a hostile file, would run for hours. The work runs on its own
/// thread with a limit, so a regression fails here instead of hanging the whole test run.
#[test]
fn a_long_string_of_escapes_is_written_in_reasonable_time() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let unbalanced = vec![b'('; 2 * 1_024 * 1_024];
        let written = write(&Object::String(unbalanced.clone(), StringFormat::Literal));
        assert_eq!(written.len(), unbalanced.len() * 2 + 2);
        assert!(written[1..written.len() - 1].chunks(2).all(|pair| pair == b"\\("));

        let backslashes = vec![b'\\'; 2 * 1_024 * 1_024];
        let written = write(&Object::String(backslashes.clone(), StringFormat::Literal));
        assert_eq!(written.len(), backslashes.len() * 2 + 2);
        done.send(()).unwrap();
    });
    // Generous for a loaded machine on a debug build, and nowhere near what quadratic time would take.
    finished
        .recv_timeout(std::time::Duration::from_secs(120))
        .expect("writing two 2 MiB strings took over two minutes, or panicked");
}

/// The sorted lookup changing which bytes get escaped: balanced parentheses stay bare, and the rest of
/// a mixed string is escaped where it was.
#[test]
fn escapes_land_on_the_same_bytes() {
    let mixed = b"a(b)c)d(e\\f\rg".to_vec();
    let written = write(&Object::String(mixed, StringFormat::Literal));
    assert_eq!(written, b"(a(b)c\\)d\\(e\\\\f\\rg)".to_vec());
}

#[test]
fn escapes_long_literal_strings_in_linear_time() {
    // This took minutes when the indices to escape were kept in a list and searched for each byte.
    let n = 100_000;
    let mut text = vec![b'\\'; n];
    text.extend(vec![b')'; n]);
    text.extend(vec![b'('; n]);
    let mut expected = b"(".to_vec();
    expected.extend(b"\\\\".repeat(n));
    expected.extend(b"\\)".repeat(n));
    expected.extend(b"\\(".repeat(n));
    expected.extend(b")");
    assert_eq!(write(&Object::String(text, StringFormat::Literal)), expected);
}
