#![doc = include_str!("../README.md")]
#![forbid(unsafe_code)]
#![deny(clippy::all)]

pub mod content;
pub mod encryption;
pub mod filters;
pub mod source;
pub mod xobject;
pub mod xref;

#[macro_use]
mod object;
mod document;
mod incremental_document;
#[cfg_attr(not(test), allow(dead_code))]
mod indexed_reader;
mod linearization;

mod bookmarks;
mod cmap_section;
mod common_data_structures;
mod creator;
mod datetime;
mod destinations;
mod encodings;
mod error;
mod outlines;
mod processor;
mod toc;
mod writer;

mod load_options;
mod object_stream;
mod parser;
mod parser_aux;
mod reader;
mod reader_extensions;
mod save_options;
mod scalar_budget;
mod source_cache;

#[cfg(feature = "font_embedding")]
mod font;

pub use document::Document;
pub use object::{Dictionary, Object, ObjectId, Stream, StringFormat};

pub use bookmarks::Bookmark;
pub use common_data_structures::{decode_text_string, text_string};
pub use datetime::DateTime;
pub use destinations::Destination;
pub use encodings::{Encoding, OwnedEncoding, encode_utf8, encode_utf16_be};
pub use encryption::{EncryptionState, EncryptionVersion, Permissions};
pub use error::{DecompressError, Error, ParseError, Result};
pub use incremental_document::IncrementalDocument;
#[cfg(any(unix, windows))]
pub use indexed_reader::{AppendDestination, AppendOptions, AppendedFile, TemporaryOutput, append_atomically};
pub use indexed_reader::{
    AppendError, AppendOutput, AppendResult, AppendSummary, AppendWriter, AppendedObject,
    BOUNDED_OBJECT_STREAM_STRUCTURAL_ENVELOPE_BYTES, BoundedObjectStream, DocumentDataKept, EncodedStreamLength,
    EncodedStreamLengthUnavailableReason, EncodedStreamProtection, EncodedStreamReader, IndexedObjectCacheStats,
    IndexedObjectLocation, IndexedObjectStreamCacheStats, IndexedReader, IndexedReaderCacheOptions,
    IndexedReaderCacheStats, IndexedReaderError, IndexedReaderIndexStats, IndexedReaderOptions, IndexedReaderResult,
    IndexedReaderSourceCacheStats, IndexedRevision, IndexedRevisionChain, IndexedSignature, IndexedSignatureKind,
    IndexedStreamDescriptor, IndexedStreamReadError, IndexedStreamReadResult, IndexedXrefKind,
    InheritedPageAttributeOwners, MissingNormalObjectReason, ObjectLimitProvenance, PageMap, PageMapEntry,
    RemovalReport, RewriteChanges, RewriteError, RewriteForm, RewriteFormChoice, RewritePolicy, RewriteResult,
    RewriteSummary, SharedIndexedReaderResult, SignatureRemoval, UnverifiedRewrite,
};
#[cfg(any(unix, windows))]
pub use indexed_reader::{RewriteOptions, RewrittenFile, rewrite_atomically};
pub use linearization::Linearization;
pub use load_options::{DEFAULT_MAX_DECOMPRESSED_SIZE, FilterFunc, LoadOptions};
pub use object_stream::{MAX_SELECTED_OBJECT_STREAM_MEMBERS, ObjectStream, ObjectStreamBuilder, ObjectStreamConfig};
pub use outlines::Outline;
pub use reader::{DecompressionBudget, PdfMetadata, Reader};
pub use save_options::{SaveOptions, SaveOptionsBuilder};
pub use scalar_budget::{
    BoundedObject, BoundedScalar, BoundedStream, BoundedStreamContent, ScalarResolutionPermit, ScalarResolutionStats,
};
#[cfg(any(unix, windows))]
pub use source::FileSource;
pub use source::{BytesSource, RandomAccessSource, SourceError, SourceResult};
pub use toc::{Toc, TocType};
pub use writer::Writer;

pub use parser_aux::substr;
pub use parser_aux::substring;

#[cfg(feature = "font_embedding")]
pub use font::FontData;
