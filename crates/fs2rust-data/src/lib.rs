#![forbid(unsafe_code)]

pub mod addr;
pub mod codegen;
pub mod compare;
pub mod csv_view;
pub mod encoding;
pub mod error;
pub mod exif;
pub mod html2text;
pub mod query;

use guap_mcp::McpServerRegistry;
use guap_table::TableProvider;
use std::io::Read;
use std::path::Path;
use std::sync::Arc;

/// Maximum single input file size loaded into memory by `fs2rust-data` file readers (128 MiB).
pub const MAX_DATA_FILE_BYTES: u64 = 128 * 1024 * 1024;

/// Read a regular file into memory up to `max_bytes`, rejecting symlinks/reparse points,
/// non-regular files, and oversized or concurrently growing inputs.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Result<Vec<u8>, DataError> {
    let sym_meta = std::fs::symlink_metadata(path)?;
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        if sym_meta.file_type().is_symlink() || (sym_meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(DataError::InvalidInput(format!(
                "refusing to read symlink or reparse point '{}'",
                path.display()
            )));
        }
    }
    #[cfg(not(windows))]
    {
        if sym_meta.file_type().is_symlink() {
            return Err(DataError::InvalidInput(format!(
                "refusing to read symlink '{}'",
                path.display()
            )));
        }
    }
    if !sym_meta.is_file() {
        return Err(DataError::InvalidInput(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        )));
    }
    let file = std::fs::File::open(path)?;
    let opened_meta = file.metadata()?;
    if !opened_meta.is_file() {
        return Err(DataError::InvalidInput(format!(
            "refusing to read non-regular file '{}'",
            path.display()
        )));
    }
    if opened_meta.len() > max_bytes {
        return Err(DataError::InvalidInput(format!(
            "file '{}' exceeds maximum allowed size ({} bytes > {} bytes)",
            path.display(),
            opened_meta.len(),
            max_bytes
        )));
    }
    let mut buf = Vec::new();
    file.take(max_bytes.saturating_add(1)).read_to_end(&mut buf)?;
    if buf.len() as u64 > max_bytes {
        return Err(DataError::InvalidInput(format!(
            "file '{}' grew beyond maximum allowed size ({} bytes)",
            path.display(),
            max_bytes
        )));
    }
    Ok(buf)
}

pub use addr::{AddrViewProvider, ContactFormat, ContactRecord};
pub use codegen::{
    CodegenInput, CodegenResult, CodegenTarget, CodegenTemplate, EscapeMode, SimpleCodeGeneratorProvider, generate_code,
};
pub use compare::{CompareKeyMode, TableCompareOptions, TableCompareProvider, TableCompareResult, TableInput};
pub use csv_view::{CsvTableProvider, CsvViewOptions, HeaderMode};
pub use encoding::{DecodedText, TextEncoding, decode_bytes, decode_windows_1252};
pub use error::DataError;
pub use exif::{ExifDataViewProvider, ExifDocument, ExifEntry, IfdKind, TiffEndianness, TiffFieldType, parse_exif};
pub use html2text::{
    HeadingStyle, HtmlAsTextOptions, HtmlAsTextOutput, HtmlAsTextProvider, HtmlBlock, HtmlLink, HtmlLinksProvider,
    MAX_HTML_NESTING_DEPTH, MAX_HTML_RENDER_INDENT, MAX_HTML_TABLE_CELL_PAD, MAX_HTML_TEXT_OUTPUT_BYTES, html_to_text,
};
pub use query::{
    TabularQueryEvaluation, TabularQueryFormat, TabularQueryProvider, TabularQueryRequest, TabularQuerySource,
    evaluate_query, format_aligned_text,
};

/// Return static descriptor metadata (`(tool_id, description)`) for all 7 `fs2rust-data` tools.
pub fn provider_descriptors() -> Vec<(&'static str, &'static str)> {
    vec![
        (
            "fs2rust.data.csv_file_view",
            "Dynamic CSV/TSV viewer with auto-delimiter, encoding detection, and typed column inference",
        ),
        (
            "fs2rust.data.table_text_compare",
            "Compare two CSV/TSV/JSONL/TableData inputs by key columns or row position",
        ),
        (
            "fs2rust.data.query",
            "Evaluate tabular queries (columns, where, sort, top) and format outputs",
        ),
        (
            "fs2rust.data.exif_data_view",
            "Pure-Rust JPEG APP1 and TIFF IFD0/Exif/GPS/Interop/IFD1 EXIF metadata parser",
        ),
        (
            "fs2rust.data.simple_code_generator",
            "Template-based snippet generator from regex captures, CSV, JSON, or TableData",
        ),
        (
            "fs2rust.data.html_as_text",
            "Pure-Rust HTML-to-text extractor preserving headings, lists, tables, preformatted blocks, and link footnotes",
        ),
        (
            "fs2rust.data.addr_view",
            "Pure-Rust contact book reader for vCard (.vcf), LDIF (.ldif), and contact CSV files",
        ),
    ]
}

/// Register any caller-supplied `fs2rust-data` `TableProvider` instances on an `McpServerRegistry`.
pub fn register_data_tools(registry: &mut McpServerRegistry, providers: Vec<Arc<dyn TableProvider>>) {
    for provider in providers {
        registry.register_table(provider);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_regular_file_bounded_accepts_small_and_rejects_oversized_or_dir() {
        let dir = tempfile::tempdir().unwrap();
        let ok_file = dir.path().join("ok.csv");
        std::fs::write(&ok_file, b"a,b\n1,2\n").unwrap();
        assert_eq!(read_regular_file_bounded(&ok_file, 16).unwrap(), b"a,b\n1,2\n");

        let err_big = read_regular_file_bounded(&ok_file, 4).unwrap_err();
        assert!(matches!(err_big, DataError::InvalidInput(_)));

        let err_dir = read_regular_file_bounded(dir.path(), 1024).unwrap_err();
        assert!(matches!(err_dir, DataError::InvalidInput(_)));
    }
}
