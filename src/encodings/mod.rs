pub mod cmap;
mod differences;
mod glyphnames;
mod mappings;

pub use self::differences::Differences;
pub use self::glyphnames::Glyph;
pub use self::mappings::*;
use crate::Error;
use crate::Object;
use crate::Result;
use cmap::ToUnicodeCMap;
use encoding_rs::UTF_16BE;
use indexmap::IndexMap;
use log::debug;

pub fn bytes_to_string(encoding: &CodedCharacterSet, bytes: &[u8], out: &mut String) -> Result<()> {
    for b in bytes {
        let Some(g) = encoding.get(*b as usize).copied().flatten() else {
            continue;
        };

        for ch in char::decode_utf16([g.utf16_code_unit()]).flatten() {
            out.push(ch);
        }
    }

    Ok(())
}

pub fn string_to_bytes(encoding: &CodedCharacterSet, text: &str) -> Vec<u8> {
    let mut out = Vec::new();
    write_to_bytes(encoding, text, &mut out);
    out
}

pub fn write_to_bytes(encoding: &CodedCharacterSet, text: &str, out: &mut Vec<u8>) {
    for c in text.encode_utf16() {
        let g = Glyph::from_utf16_code_unit(c);

        let Some(n) = encoding.iter().position(|glyph| glyph.is_some_and(|f| f == g)) else {
            continue;
        };

        out.push(n as u8);
    }
}

/// The predefined CMaps whose character codes are Unicode values (ISO 32000-1:2008, 9.7.5.2,
/// Table 118): names containing "UCS2" use UCS-2 and names containing "UTF16" use UTF-16BE,
/// so both are decoded as UTF-16BE.
const UNICODE_PREDEFINED_CMAPS: &[&[u8]] = &[
    b"UniGB-UCS2-H",
    b"UniGB-UCS2-V",
    b"UniGB-UTF16-H",
    b"UniGB-UTF16-V",
    b"UniCNS-UCS2-H",
    b"UniCNS-UCS2-V",
    b"UniCNS-UTF16-H",
    b"UniCNS-UTF16-V",
    b"UniJIS-UCS2-H",
    b"UniJIS-UCS2-V",
    b"UniJIS-UCS2-HW-H",
    b"UniJIS-UCS2-HW-V",
    b"UniJIS-UTF16-H",
    b"UniJIS-UTF16-V",
    b"UniKS-UCS2-H",
    b"UniKS-UCS2-V",
    b"UniKS-UTF16-H",
    b"UniKS-UTF16-V",
];

/// The legacy multi-byte charset whose codes a predefined CJK CMap reads (ISO 32000-1,
/// Table 118), for CMaps whose character codes are that charset's byte sequences.
/// Decoding the codes with the charset gives the text a font with such a CMap shows
/// when it has no `/ToUnicode` CMap. Vertical (`-V`) CMaps use the same codes.
fn legacy_cjk_cmap_charset(name: &[u8]) -> Option<&'static encoding_rs::Encoding> {
    let base = name.strip_suffix(b"-H").or_else(|| name.strip_suffix(b"-V"))?;
    match base {
        b"GB-EUC" | b"GBpc-EUC" | b"GBK-EUC" | b"GBKp-EUC" => Some(encoding_rs::GBK),
        b"GBK2K" => Some(encoding_rs::GB18030),
        b"B5pc" | b"HKscs-B5" | b"ETen-B5" | b"ETenms-B5" => Some(encoding_rs::BIG5),
        b"EUC" => Some(encoding_rs::EUC_JP),
        b"83pv-RKSJ" | b"90ms-RKSJ" | b"90msp-RKSJ" | b"90pv-RKSJ" | b"Add-RKSJ" => Some(encoding_rs::SHIFT_JIS),
        b"KSC-EUC" | b"KSCms-UHC" | b"KSCms-UHC-HW" | b"KSCpc-EUC" => Some(encoding_rs::EUC_KR),
        _ => None,
    }
}

/// Encode text in the decoding charset, skipping characters it cannot represent.
fn encode_legacy_cjk_cmap_text(charset: &'static encoding_rs::Encoding, text: &str, out: &mut Vec<u8>) {
    use encoding_rs::EncoderResult;

    let mut encoder = charset.new_encoder();
    let mut input = text;
    let mut buffer = [0u8; 1024];
    loop {
        let (result, read, written) = encoder.encode_from_utf8_without_replacement(input, &mut buffer, true);
        out.extend_from_slice(&buffer[..written]);
        input = &input[read..];
        match result {
            EncoderResult::InputEmpty => break,
            EncoderResult::OutputFull => continue,
            EncoderResult::Unmappable(ch) => log::warn!("Skipping character {ch:?} not in legacy CJK encoding"),
        }
    }
}

pub enum Encoding<'a> {
    OneByteEncoding(&'a CodedCharacterSet),
    SimpleEncoding(&'a [u8]),
    UnicodeMapEncoding(ToUnicodeCMap),
    Differences(Differences<'a>),
}

/// An owned text encoding for callers that resolve PDF objects without retaining
/// borrows into a [`crate::Document`].
///
/// This type is deliberately limited to encoding construction and exact
/// byte-to-text conversion. It performs no object lookup, stream decoding, or
/// fallback policy: callers provide already-decoded ToUnicode bytes and the
/// resolved `/Differences` array.
pub struct OwnedEncoding {
    kind: OwnedEncodingKind,
}

enum OwnedEncodingKind {
    OneByte(&'static CodedCharacterSet),
    Simple(Vec<u8>),
    UnicodeMap(ToUnicodeCMap),
    Differences {
        base: Box<OwnedEncoding>,
        map: IndexMap<u8, Glyph>,
    },
}

impl std::fmt::Debug for OwnedEncoding {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.kind {
            OwnedEncodingKind::OneByte(_) => f.debug_tuple("OwnedEncoding::OneByte").finish(),
            OwnedEncodingKind::Simple(name) => f.debug_tuple("OwnedEncoding::Simple").field(name).finish(),
            OwnedEncodingKind::UnicodeMap(_) => f.debug_tuple("OwnedEncoding::UnicodeMap").finish(),
            OwnedEncodingKind::Differences { .. } => f.debug_tuple("OwnedEncoding::Differences").finish(),
        }
    }
}

impl OwnedEncoding {
    const MAP_SLOT_ENVELOPE: usize = 128;

    /// Construct the standard one-byte encoding.
    pub fn standard() -> Self {
        Self {
            kind: OwnedEncodingKind::OneByte(&STANDARD_ENCODING),
        }
    }

    /// Construct an encoding from a resolved PDF encoding name.
    ///
    /// The five predefined one-byte names use the same tables as
    /// [`Dictionary::get_font_encoding`](crate::Dictionary::get_font_encoding).
    /// Every other name is retained as a simple encoding; this includes the predefined
    /// Unicode CMaps, which decode as UTF-16BE, and unknown names that return
    /// [`Error::CharacterEncoding`] when text is written. `Identity-H` and
    /// `Identity-V` require the already-decoded `/ToUnicode` bytes in
    /// `to_unicode`; other names ignore that argument.
    pub fn from_named(name: &[u8], to_unicode: Option<Vec<u8>>) -> Result<Self> {
        if matches!(name, b"Identity-H" | b"Identity-V") {
            let content = to_unicode.ok_or_else(|| Error::DictKey("ToUnicode".to_string()))?;
            return Self::from_to_unicode(content);
        }
        let kind = match name {
            b"StandardEncoding" => OwnedEncodingKind::OneByte(&STANDARD_ENCODING),
            b"MacRomanEncoding" => OwnedEncodingKind::OneByte(&MAC_ROMAN_ENCODING),
            b"MacExpertEncoding" => OwnedEncodingKind::OneByte(&MAC_EXPERT_ENCODING),
            b"WinAnsiEncoding" => OwnedEncodingKind::OneByte(&WIN_ANSI_ENCODING),
            b"PDFDocEncoding" => OwnedEncodingKind::OneByte(&PDF_DOC_ENCODING),
            name => OwnedEncodingKind::Simple(name.to_vec()),
        };
        Ok(Self { kind })
    }

    /// Parse already-decoded `/ToUnicode` stream bytes with lopdf's exact CMap
    /// parser and retain the resulting variable-width map.
    pub fn from_to_unicode(content: Vec<u8>) -> Result<Self> {
        Ok(Self {
            kind: OwnedEncodingKind::UnicodeMap(ToUnicodeCMap::parse(content)?),
        })
    }

    /// Parse already-decoded `/ToUnicode` bytes for forward text extraction.
    ///
    /// This preserves [`Self::from_to_unicode`]'s exact byte-to-text behavior while omitting the
    /// reverse Unicode-to-source map. The reverse map is unnecessary for
    /// [`Self::write_to_string`] and can otherwise enumerate every source code covered by a
    /// compact `bfrange`.
    ///
    /// This reads the CMap as it stands, which is right for a `Type0` font. For a simple font, use
    /// [`Self::for_simple_font_text`].
    pub fn from_to_unicode_for_extraction(content: Vec<u8>) -> Result<Self> {
        Ok(Self {
            kind: OwnedEncodingKind::UnicodeMap(ToUnicodeCMap::parse_forward_only(content)?),
        })
    }

    /// The encoding that turns a **simple font's** character codes into text, reading its `/ToUnicode` first and its `/Encoding` for
    /// the codes the CMap leaves out, as ISO 32000-1, 9.10.2 orders them. It reads text exactly as
    /// [`Dictionary::get_font_encoding`](crate::Dictionary::get_font_encoding) does for such a font.
    ///
    /// `to_unicode` is the decoded bytes of the font's `/ToUnicode` stream. `font_encoding` is what the font's `/Encoding` says: `None`
    /// if it has none, and [`Self::standard`] if it has one that can't be read, which is `Document`'s rule.
    ///
    /// **Only for a font whose `/Subtype` is `Type1`, `MMType1`, `TrueType` or `Type3`.** A simple font's codes are one byte, so a key such as
    /// `<0041>` means the code 0x41 here. For a `Type0` font, whose codes really can be that wide, use
    /// [`Self::from_to_unicode_for_extraction`], which reads the CMap as it stands.
    ///
    /// **This decides the text, and `/Encoding` decides the glyph that's drawn.** They're meant to agree, but nothing makes them, so on a
    /// hostile file a page can show one thing and read as another. That's what the file says and isn't an error here: a caller who
    /// needs to know can decode with both and compare.
    ///
    /// The result is for reading only, and costs no reverse map, so a compact range in a hostile CMap stays cheap.
    ///
    /// # Errors
    ///
    /// Fails if the CMap can't be parsed. `Document` then uses `/Encoding` alone, and a caller should too.
    pub fn for_simple_font_text(to_unicode: Vec<u8>, font_encoding: Option<&OwnedEncoding>) -> Result<Self> {
        let cmap = ToUnicodeCMap::parse_forward_only(to_unicode)?;
        let cmap = cmap.for_simple_font_forward_only(|code| match font_encoding {
            Some(encoding) if matches!(encoding.kind, OwnedEncodingKind::Simple(_)) => {
                // Simple fonts only accept the predefined one-byte encodings; any other name
                // falls back to StandardEncoding, matching `Dictionary::base_encoding`.
                Some(STANDARD_ENCODING[code as usize].map_or_else(Vec::new, |glyph| vec![glyph.utf16_code_unit()]))
            }
            Some(encoding) => {
                let mut text = String::new();
                encoding.write_to_string(&[code], &mut text).ok()?;
                Some(text.encode_utf16().collect())
            }
            None => STANDARD_ENCODING[code as usize].map(|glyph| vec![glyph.utf16_code_unit()]),
        });
        Ok(Self {
            kind: OwnedEncodingKind::UnicodeMap(cmap),
        })
    }

    /// Apply a resolved encoding dictionary's required `/Differences` array.
    ///
    /// The caller owns the encoding dictionary's required-entry policy; this
    /// function validates the resolved array exactly.
    pub fn with_differences(self, differences: &[Object]) -> Result<Self> {
        let mut map = IndexMap::new();
        let mut current_code = 0;

        for object in differences {
            match object {
                Object::Integer(code) => {
                    if !(0..=255).contains(code) {
                        return Err(Error::InvalidEncodingDifferenceCode { code: *code });
                    }
                    current_code = *code as u8;
                }
                Object::Name(name) => {
                    let Some(glyph) = Glyph::from_name(name) else {
                        return Err(Error::InvalidEncodingDifferenceGlyph {
                            name: String::from_utf8_lossy(name).into_owned(),
                        });
                    };
                    map.insert(current_code, glyph);
                    current_code = current_code.wrapping_add(1);
                }
                object => {
                    return Err(Error::ObjectType {
                        expected: "Integer or Name",
                        found: object.enum_variant(),
                    });
                }
            }
        }

        Ok(Self {
            kind: OwnedEncodingKind::Differences {
                base: Box::new(self),
                map,
            },
        })
    }

    /// Decode bytes with the same tables, CMap recognition, replacement, and
    /// error behavior as [`Encoding::write_to_string`].
    pub fn write_to_string(&self, bytes: &[u8], out: &mut String) -> Result<()> {
        match &self.kind {
            OwnedEncodingKind::OneByte(map) => bytes_to_string(map, bytes, out),
            OwnedEncodingKind::Simple(name) => write_simple_to_string(name, bytes, out),
            OwnedEncodingKind::UnicodeMap(unicode_map) => write_unicode_map_to_string(unicode_map, bytes, out),
            OwnedEncodingKind::Differences { base, map } => {
                for byte in bytes {
                    let Some(glyph) = map.get(byte) else {
                        base.write_to_string(&[*byte], out)?;
                        continue;
                    };
                    write_glyph_to_string(*glyph, out);
                }
                Ok(())
            }
        }
    }

    /// Conservative retained allocation weight for this owned encoding.
    ///
    /// Static predefined tables add no dynamic weight. Owned names, CMap range
    /// and reverse-map storage, Differences slots, and nested base encodings
    /// are measured by allocator capacity rather than logical length.
    pub fn retained_bytes(&self) -> u64 {
        let heap = match &self.kind {
            OwnedEncodingKind::OneByte(_) => 0,
            OwnedEncodingKind::Simple(name) => name.capacity(),
            OwnedEncodingKind::UnicodeMap(unicode_map) => unicode_map.retained_heap_bytes(),
            OwnedEncodingKind::Differences { base, map } => usize::try_from(base.retained_bytes())
                .unwrap_or(usize::MAX)
                .saturating_add(
                    map.capacity()
                        .saturating_mul(std::mem::size_of::<(u8, Glyph)>().saturating_add(Self::MAP_SLOT_ENVELOPE)),
                ),
        };
        u64::try_from(std::mem::size_of::<Self>().saturating_add(heap)).unwrap_or(u64::MAX)
    }
}

fn write_glyph_to_string(glyph: Glyph, out: &mut String) {
    for character in char::decode_utf16([glyph.utf16_code_unit()]).flatten() {
        out.push(character);
    }
}

fn write_simple_to_string(name: &[u8], bytes: &[u8], out: &mut String) -> Result<()> {
    match name {
        name if UNICODE_PREDEFINED_CMAPS.contains(&name) => {
            out.push_str(UTF_16BE.decode(bytes).0.as_ref());
            Ok(())
        }
        b"WinAnsiEncoding" => bytes_to_string(&WIN_ANSI_ENCODING, bytes, out),
        name => match legacy_cjk_cmap_charset(name) {
            Some(charset) => {
                out.push_str(charset.decode_without_bom_handling(bytes).0.as_ref());
                Ok(())
            }
            None => Err(Error::CharacterEncoding),
        },
    }
}

fn write_unicode_map_to_string(unicode_map: &ToUnicodeCMap, bytes: &[u8], out: &mut String) -> Result<()> {
    let mut output_bytes = Vec::new();

    // Source codes can have a variadic length from 1 to 4 bytes.
    let mut bytes_in_considered_code = 0u8;
    let mut considered_source_code = 0u32;
    for byte in bytes {
        if bytes_in_considered_code == 4 {
            let mut value = unicode_map.get_or_replacement_char(considered_source_code, 4);
            considered_source_code = 0;
            bytes_in_considered_code = 0;
            output_bytes.append(&mut value);
        }
        bytes_in_considered_code += 1;
        considered_source_code = considered_source_code * 256 + *byte as u32;
        if let Some(mut value) = unicode_map.get_for_decoding(considered_source_code, bytes_in_considered_code) {
            considered_source_code = 0;
            bytes_in_considered_code = 0;
            output_bytes.append(&mut value);
        }
    }
    if bytes_in_considered_code > 0 {
        let mut value = unicode_map.get_or_replacement_char(considered_source_code, bytes_in_considered_code);
        output_bytes.append(&mut value);
    }
    let utf16_bytes: Vec<u8> = output_bytes
        .iter()
        .flat_map(|unit| [(unit / 256) as u8, (unit % 256) as u8])
        .collect();

    out.push_str(UTF_16BE.decode(&utf16_bytes).0.as_ref());
    Ok(())
}

impl std::fmt::Debug for Encoding<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            // UnicodeCMap and Bytes encoding ommitted to not bloat debug log
            Self::OneByteEncoding(_arg0) => f.debug_tuple("OneByteEncoding").finish(),
            Self::SimpleEncoding(arg0) => f.debug_tuple("SimpleEncoding").field(arg0).finish(),
            Self::UnicodeMapEncoding(_arg0) => f.debug_tuple("UnicodeMapEncoding").finish(),
            Self::Differences(_arg0) => f.debug_tuple("Differences").finish(),
        }
    }
}

impl Encoding<'_> {
    pub fn bytes_to_string(&self, bytes: &[u8]) -> Result<String> {
        let mut out = String::new();
        self.write_to_string(bytes, &mut out)?;
        Ok(out)
    }

    pub fn write_to_string(&self, bytes: &[u8], out: &mut String) -> Result<()> {
        match self {
            Self::OneByteEncoding(map) => bytes_to_string(map, bytes, out),
            Self::SimpleEncoding(name) => write_simple_to_string(name, bytes, out),
            Self::UnicodeMapEncoding(unicode_map) => write_unicode_map_to_string(unicode_map, bytes, out),
            Self::Differences(differences) => differences.bytes_to_string(bytes, out),
        }
    }

    pub fn string_to_bytes(&self, text: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        self.write_to_bytes(text, &mut bytes);
        bytes
    }

    pub fn write_to_bytes(&self, text: &str, out: &mut Vec<u8>) {
        match self {
            Self::OneByteEncoding(map) => write_to_bytes(map, text, out),
            Self::SimpleEncoding(b"UniGB-UCS2-H") | Self::SimpleEncoding(b"UniGB-UTF16-H") => {
                encode_utf16_be(text, out)
            }
            Self::SimpleEncoding(b"WinAnsiEncoding") => write_to_bytes(&WIN_ANSI_ENCODING, text, out),
            Self::UnicodeMapEncoding(unicode_map) => {
                for c in text.chars() {
                    let current_unicode_seq: Vec<u16> = c.encode_utf16(&mut [0u16; 2]).to_vec();

                    if let Some(entries) = unicode_map.get_source_codes_for_unicode(&current_unicode_seq) {
                        if let Some(entry) = entries.first() {
                            // TODO: Add logic to pick the best entry if multiple
                            let mut bytes_for_code = Vec::new();
                            let val = entry.source_code;
                            match entry.code_len {
                                1 => bytes_for_code.push(val as u8),
                                2 => bytes_for_code.extend_from_slice(&(val as u16).to_be_bytes()),
                                3 => {
                                    bytes_for_code.push((val >> 16) as u8);
                                    bytes_for_code.push((val >> 8) as u8);
                                    bytes_for_code.push(val as u8);
                                }
                                4 => bytes_for_code.extend_from_slice(&val.to_be_bytes()),
                                _ => { /* Should not happen */ }
                            }
                            out.extend(bytes_for_code);
                        } else {
                            // No specific entry, handle as unmappable
                            log::warn!(
                                "Unicode sequence {current_unicode_seq:04X?} found in map but no entries, skipping."
                            );
                        }
                    } else {
                        // Character or sequence not found in CMap
                        log::warn!(
                            "Unicode sequence {current_unicode_seq:04X?} not found in ToUnicode CMap, skipping."
                        );
                    }
                }
            }
            Self::SimpleEncoding(name) => {
                if let Some(charset) = legacy_cjk_cmap_charset(name) {
                    encode_legacy_cjk_cmap_text(charset, text, out);
                } else {
                    debug!("Unknown encoding used to encode text {self:?}");
                    out.extend_from_slice(text.as_bytes());
                }
            }
            Self::Differences(differences) => {
                differences.string_to_bytes(text, out);
            }
        }
    }
}

/// Encodes the given `str` to UTF-16BE.
/// The recommended way to encode text strings, as it supports all of
/// unicode and all major PDF readers support it.
pub fn encode_utf16_be(text: &str, out: &mut Vec<u8>) {
    // Prepend BOM to the mark string as UTF-16BE encoded.
    let bom_be: [u8; 2] = [0xFE, 0xFF];
    out.extend_from_slice(&bom_be);
    out.extend(text.encode_utf16().flat_map(|b| b.to_be_bytes()));
}

/// Encodes the given `str` to UTF-8. This method of encoding text strings
/// is first specified in PDF2.0 and reader support is still lacking
/// (notably, Adobe Acrobat Reader doesn't support it at the time of writing).
/// Thus, using it is **NOT RECOMMENDED**.
pub fn encode_utf8(text: &str) -> Vec<u8> {
    // Prepend BOM to the mark string as UTF-8 encoded.
    let mut bytes = vec![0xEF, 0xBB, 0xBF];
    bytes.extend(text.bytes());
    bytes
}

#[cfg(test)]
mod tests {

    use super::*;
    use crate::Document;

    fn exact_cmap() -> Vec<u8> {
        b"/CIDInit /ProcSet findresource begin\n\
          12 dict begin\n\
          begincmap\n\
          /CIDSystemInfo << /Registry (Adobe) /Ordering (UCS) /Supplement 0 >> def\n\
          /CMapName /Owned-Exact def\n\
          /CMapType 2 def\n\
          4 begincodespacerange\n\
          <01> <01>\n\
          <0200> <02FF>\n\
          <040000> <04FFFF>\n\
          <07000000> <FFFFFFFF>\n\
          endcodespacerange\n\
          4 beginbfchar\n\
          <01> <0041>\n\
          <0203> <0042>\n\
          <040506> <D83DDE00>\n\
          <0708090A> <0044>\n\
          endbfchar\n\
          endcmap\n\
          CMapName currentdict /CMap defineresource pop\n\
          end\n\
          end\n"
            .to_vec()
    }

    fn owned_text(encoding: &OwnedEncoding, bytes: &[u8]) -> Result<String> {
        let mut output = String::new();
        encoding.write_to_string(bytes, &mut output)?;
        Ok(output)
    }

    #[test]
    fn owned_named_tables_match_borrowed_encodings_for_every_byte() {
        let bytes: Vec<u8> = (0..=u8::MAX).collect();
        for (name, table) in [
            (b"StandardEncoding".as_slice(), &STANDARD_ENCODING),
            (b"MacRomanEncoding".as_slice(), &MAC_ROMAN_ENCODING),
            (b"MacExpertEncoding".as_slice(), &MAC_EXPERT_ENCODING),
            (b"WinAnsiEncoding".as_slice(), &WIN_ANSI_ENCODING),
            (b"PDFDocEncoding".as_slice(), &PDF_DOC_ENCODING),
        ] {
            let borrowed = Encoding::OneByteEncoding(table).bytes_to_string(&bytes).unwrap();
            let encoding = OwnedEncoding::from_named(name, None).unwrap();
            let owned = owned_text(&encoding, &bytes).unwrap();
            assert_eq!(owned, borrowed, "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn owned_simple_encodings_match_unknown_and_unigb_replacement_behavior() {
        for name in [b"UniGB-UCS2-H".as_slice(), b"UniGB-UTF16-H".as_slice()] {
            // Includes a valid scalar, an unpaired high surrogate, and an odd trailing byte.
            let bytes = [0x00, 0x41, 0xd8, 0x00, 0x42];
            let borrowed = Encoding::SimpleEncoding(name).bytes_to_string(&bytes).unwrap();
            let encoding = OwnedEncoding::from_named(name, None).unwrap();
            let owned = owned_text(&encoding, &bytes).unwrap();
            assert_eq!(owned, borrowed);
            assert_eq!(owned, "A�");
        }

        let borrowed = Encoding::SimpleEncoding(b"UnknownEncoding").bytes_to_string(b"text");
        let encoding = OwnedEncoding::from_named(b"UnknownEncoding", None).unwrap();
        let owned = owned_text(&encoding, b"text");
        assert!(matches!(borrowed, Err(Error::CharacterEncoding)));
        assert!(matches!(owned, Err(Error::CharacterEncoding)));
    }

    #[test]
    fn owned_unicode_matches_mixed_width_cmap_and_replacement_boundaries() {
        let content = exact_cmap();
        let borrowed = Encoding::UnicodeMapEncoding(ToUnicodeCMap::parse(content.clone()).unwrap());
        let owned = OwnedEncoding::from_to_unicode(content.clone()).unwrap();
        let forward = OwnedEncoding::from_to_unicode_for_extraction(content.clone()).unwrap();
        let bytes = [
            0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, // A B 😀 D
            0xaa, 0xbb, 0xcc, 0xdd, // unmatched four-byte code
            0xee, 0xff, // unmatched tail
        ];
        let expected = borrowed.bytes_to_string(&bytes).unwrap();
        assert_eq!(owned_text(&owned, &bytes).unwrap(), expected);
        assert_eq!(owned_text(&forward, &bytes).unwrap(), expected);
        assert_eq!(expected, "AB😀D��");

        let identity = OwnedEncoding::from_named(b"Identity-H", Some(content)).unwrap();
        assert_eq!(owned_text(&identity, &bytes).unwrap(), expected);
        assert!(matches!(
            OwnedEncoding::from_named(b"Identity-V", None),
            Err(Error::DictKey(key)) if key == "ToUnicode"
        ));
    }

    #[test]
    fn owned_unicode_rejects_the_same_malformed_cmap_as_borrowed_parser() {
        for malformed in [
            b"not a cmap\n".to_vec(),
            b"begincmap\n1 beginbfrange\n<02> <01> <0041>\nendbfrange\nendcmap\n".to_vec(),
        ] {
            let borrowed = ToUnicodeCMap::parse(malformed.clone()).unwrap_err();
            let owned = OwnedEncoding::from_to_unicode(malformed.clone()).unwrap_err();
            let forward = OwnedEncoding::from_to_unicode_for_extraction(malformed).unwrap_err();
            assert_eq!(owned.to_string(), forward.to_string());
            assert_eq!(owned.to_string(), Error::ToUnicodeCMap(borrowed).to_string());
        }
    }

    #[test]
    fn forward_only_unicode_matches_existing_owned_bfrange_targets() {
        let content = b"/CIDInit /ProcSet findresource begin\n\
            12 dict begin\n\
            begincmap\n\
            /CMapName /Owned-Ranges def\n\
            /CMapType 2 def\n\
            1 begincodespacerange\n\
            <00> <FF>\n\
            endcodespacerange\n\
            3 beginbfrange\n\
            <10> <12> <0041>\n\
            <20> <21> <00610062>\n\
            <30> <32> [<0044> <0045> <D83DDE00>]\n\
            endbfrange\n\
            endcmap\n\
            CMapName currentdict /CMap defineresource pop\n\
            end\n\
            end\n"
            .to_vec();
        let existing = OwnedEncoding::from_to_unicode(content.clone()).unwrap();
        let forward = OwnedEncoding::from_to_unicode_for_extraction(content).unwrap();
        let bytes = [0x10, 0x11, 0x12, 0x20, 0x21, 0x30, 0x31, 0x32, 0xff];

        let expected = owned_text(&existing, &bytes).unwrap();
        assert_eq!(owned_text(&forward, &bytes).unwrap(), expected);
        assert_eq!(expected, "ABCabacDE😀�");
    }

    #[test]
    fn forward_only_owned_encoding_decodes_full_four_byte_range() {
        let content = b"/CIDInit /ProcSet findresource begin\n\
            12 dict begin\n\
            begincmap\n\
            /CMapName /Full-Four-Byte-Range def\n\
            /CMapType 2 def\n\
            1 begincodespacerange\n\
            <00000000> <FFFFFFFF>\n\
            endcodespacerange\n\
            1 beginbfrange\n\
            <00000000> <FFFFFFFF> <0041>\n\
            endbfrange\n\
            endcmap\n\
            CMapName currentdict /CMap defineresource pop\n\
            end\n\
            end\n"
            .to_vec();
        let encoding = OwnedEncoding::from_to_unicode_for_extraction(content).unwrap();

        assert_eq!(owned_text(&encoding, &[0, 0, 0, 0, 0, 0, 0, 1]).unwrap(), "AB");
    }

    #[test]
    fn owned_differences_match_borrowed_valid_and_wrapping_codes() {
        let objects = [
            Object::Integer(65),
            Object::Name(b"Aacute".to_vec()),
            Object::Integer(255),
            Object::Name(b"A".to_vec()),
            Object::Name(b"B".to_vec()),
        ];
        let owned = OwnedEncoding::standard().with_differences(&objects).unwrap();

        let mut map = IndexMap::new();
        let mut inverse = IndexMap::new();
        for (code, glyph) in [
            (65, Glyph::from_name(b"Aacute").unwrap()),
            (255, Glyph::from_name(b"A").unwrap()),
            (0, Glyph::from_name(b"B").unwrap()),
        ] {
            map.insert(code, glyph);
            inverse.insert(glyph, code);
        }
        let borrowed = Encoding::Differences(Differences {
            base: Box::new(Encoding::OneByteEncoding(&STANDARD_ENCODING)),
            map,
            inverse,
        });
        let bytes = [65, 66, 255, 0];
        assert_eq!(
            owned_text(&owned, &bytes).unwrap(),
            borrowed.bytes_to_string(&bytes).unwrap()
        );
        assert_eq!(owned_text(&owned, &bytes).unwrap(), "ÁBAB");
    }

    #[test]
    fn owned_differences_preserve_strict_error_variants() {
        assert!(matches!(
            OwnedEncoding::standard().with_differences(&[Object::Integer(-1)]),
            Err(Error::InvalidEncodingDifferenceCode { code: -1 })
        ));
        assert!(matches!(
            OwnedEncoding::standard().with_differences(&[Object::Integer(256)]),
            Err(Error::InvalidEncodingDifferenceCode { code: 256 })
        ));
        assert!(matches!(
            OwnedEncoding::standard().with_differences(&[Object::Name(b"not-a-glyph".to_vec())]),
            Err(Error::InvalidEncodingDifferenceGlyph { name }) if name == "not-a-glyph"
        ));
        assert!(matches!(
            OwnedEncoding::standard().with_differences(&[Object::Boolean(true)]),
            Err(Error::ObjectType {
                expected: "Integer or Name",
                found: "Boolean"
            })
        ));
    }

    #[test]
    fn owned_encoding_retained_weight_tracks_dynamic_map_capacity() {
        let standard = OwnedEncoding::standard();
        assert_eq!(
            standard.retained_bytes(),
            u64::try_from(std::mem::size_of::<OwnedEncoding>()).unwrap()
        );
        let standard_weight = standard.retained_bytes();

        let mut differences = Vec::new();
        for code in 0..64 {
            differences.push(Object::Integer(code));
            differences.push(Object::Name(b"A".to_vec()));
        }
        let mapped = standard.with_differences(&differences).unwrap();
        assert!(mapped.retained_bytes() > standard_weight);

        let unicode = OwnedEncoding::from_to_unicode_for_extraction(exact_cmap()).unwrap();
        assert!(unicode.retained_bytes() > u64::try_from(std::mem::size_of::<OwnedEncoding>()).unwrap());
    }

    #[test]
    fn owned_base_encoding_matches_borrowed_dictionary_without_differences() {
        let font = dictionary! {
            "Type" => "Font",
            "Encoding" => dictionary! {
                "Type" => "Encoding",
                "BaseEncoding" => "MacRomanEncoding",
            },
        };
        let document = Document::new();
        let borrowed = font.get_font_encoding(&document).unwrap();
        let bytes = [0x80, b'A'];
        let owned = OwnedEncoding::from_named(b"MacRomanEncoding", None).unwrap();
        assert_eq!(borrowed.bytes_to_string(&bytes).unwrap(), "\u{c4}A");
        assert_eq!(owned_text(&owned, &bytes).unwrap(), "\u{c4}A");
    }

    #[test]
    fn unicode_with_2byte_code_does_not_convert_single_bytes() {
        let mut cmap = ToUnicodeCMap::new();

        cmap.put(0x0000, 0x0002, 2, cmap::BfRangeTarget::UTF16CodePoint { offset: 0 });
        cmap.put(0x0024, 0x0025, 2, cmap::BfRangeTarget::UTF16CodePoint { offset: 0 });

        let bytes: [u8; 2] = [0x00, 0x24];

        let result = Encoding::UnicodeMapEncoding(cmap).bytes_to_string(&bytes);

        assert_eq!(result.unwrap(), "\u{0024}");
    }

    /// The fork's owned encoding, which the indexed route uses, refusing the predefined Unicode CMaps that `Encoding` decodes:
    /// a font using one would fail text extraction on one route and work on the other.
    #[test]
    fn owned_encoding_decodes_every_predefined_unicode_cmap() {
        for name in UNICODE_PREDEFINED_CMAPS {
            let encoding = OwnedEncoding::from_named(name, None).unwrap();
            let mut decoded = String::new();
            encoding
                .write_to_string(&[0x30, 0x42, 0xAC, 0x00], &mut decoded)
                .unwrap();
            assert_eq!(decoded, "あ가", "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn unicode_predefined_cmaps_decode_as_utf16_be() {
        // Every name in ISO 32000-1 Table 118 that contains "UCS2" or "UTF16".
        let names: [&[u8]; 18] = [
            b"UniGB-UCS2-H",
            b"UniGB-UCS2-V",
            b"UniGB-UTF16-H",
            b"UniGB-UTF16-V",
            b"UniCNS-UCS2-H",
            b"UniCNS-UCS2-V",
            b"UniCNS-UTF16-H",
            b"UniCNS-UTF16-V",
            b"UniJIS-UCS2-H",
            b"UniJIS-UCS2-V",
            b"UniJIS-UCS2-HW-H",
            b"UniJIS-UCS2-HW-V",
            b"UniJIS-UTF16-H",
            b"UniJIS-UTF16-V",
            b"UniKS-UCS2-H",
            b"UniKS-UCS2-V",
            b"UniKS-UTF16-H",
            b"UniKS-UTF16-V",
        ];
        for name in names {
            let decoded = Encoding::SimpleEncoding(name).bytes_to_string(&[0x30, 0x42, 0xAC, 0x00]);
            assert_eq!(decoded.unwrap(), "あ가", "{}", String::from_utf8_lossy(name));
        }
    }

    #[test]
    fn unicode_predefined_utf16_cmap_decodes_surrogate_pairs() {
        // U+2000B, a CJK Extension B character, as a UTF-16BE surrogate pair.
        let decoded = Encoding::SimpleEncoding(b"UniJIS-UTF16-V").bytes_to_string(&[0xD8, 0x40, 0xDC, 0x0B]);
        assert_eq!(decoded.unwrap(), "\u{2000B}");
    }

    #[test]
    fn legacy_cjk_predefined_cmaps_decode_with_their_charset() {
        let cases: [(&[u8], &[u8], &str); 8] = [
            (b"KSCms-UHC-H", &[0xC7, 0xD1, 0xB1, 0xDB, 0x41], "한글A"),
            (b"KSC-EUC-V", &[0xB0, 0xA1], "가"),
            (b"90ms-RKSJ-H", &[0x82, 0xA0, 0x41], "あA"),
            (b"EUC-H", &[0xA4, 0xA2], "あ"),
            (b"GBK-EUC-H", &[0xD6, 0xD0, 0xCE, 0xC4], "中文"),
            (b"GBK2K-H", &[0xD6, 0xD0], "中"),
            (b"B5pc-H", &[0xA4, 0xA4, 0xA4, 0xE5], "中文"),
            (b"ETen-B5-V", &[0xA4, 0xA4], "中"),
        ];
        for (name, bytes, expected) in cases {
            let encoding = Encoding::SimpleEncoding(name);
            let decoded = encoding.bytes_to_string(bytes);
            assert_eq!(decoded.unwrap(), expected, "{}", String::from_utf8_lossy(name));
            assert_eq!(
                encoding.string_to_bytes(expected),
                bytes,
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn legacy_cjk_predefined_cmaps_skip_unmappable_characters_on_encode() {
        let encoding = Encoding::SimpleEncoding(b"KSCms-UHC-H");
        let bytes = encoding.string_to_bytes("한😀글");
        assert_eq!(encoding.bytes_to_string(&bytes).unwrap(), "한글");
    }

    #[test]
    fn other_non_unicode_predefined_cmaps_are_still_unsupported() {
        // CNS-EUC (EUC-TW) and the ISO-2022 style `H`/`V` CMaps have no decoder here.
        for name in [b"CNS-EUC-H".as_slice(), b"H", b"V"] {
            let decoded = Encoding::SimpleEncoding(name).bytes_to_string(&[0x30, 0x22]);
            assert!(
                matches!(decoded, Err(Error::CharacterEncoding)),
                "{}",
                String::from_utf8_lossy(name)
            );
        }
    }

    #[test]
    fn winansi_bytes_to_string() {
        // 0xe9 = é in WinAnsi, 0xfc = ü, 0xdf = ß
        let bytes = [0x41, 0xe9, 0x42, 0xfc, 0xdf]; // AéBüß
        let result = Encoding::SimpleEncoding(b"WinAnsiEncoding")
            .bytes_to_string(&bytes)
            .expect("WinAnsi decode should succeed");
        assert_eq!(result, "AéBüß");
    }

    #[test]
    fn winansi_string_to_bytes() {
        let text = "Sébastien 0,019€ ü ÄÖÜ ß";
        let bytes = Encoding::SimpleEncoding(b"WinAnsiEncoding").string_to_bytes(text);
        // Round-trip: decode the bytes back via the same encoding
        let decoded = Encoding::OneByteEncoding(&WIN_ANSI_ENCODING)
            .bytes_to_string(&bytes)
            .expect("WinAnsi decode should succeed");
        assert_eq!(decoded, text);
    }
}
