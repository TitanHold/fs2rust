use crate::encoding::{decode_bytes, decode_windows_1252};
use crate::error::DataError;
use guap_table::{
    CellValue, ColumnDef, ColumnType, Row, TableData, TableError, TableProvider, TableQuery, TableSchema, apply_query,
};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::path::PathBuf;

/// Heading formatting style for HTML-to-text conversion.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum HeadingStyle {
    #[default]
    Markdown,
    Underline,
    Plain,
}

/// Configuration options for HTML-to-text conversion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HtmlAsTextOptions {
    pub heading_style: HeadingStyle,
    pub include_link_footnotes: bool,
    pub include_alt_text: bool,
    pub ignore_javascript_links: bool,
    pub table_cell_separator: String,
}

impl Default for HtmlAsTextOptions {
    fn default() -> Self {
        Self {
            heading_style: HeadingStyle::Markdown,
            include_link_footnotes: true,
            include_alt_text: true,
            ignore_javascript_links: true,
            table_cell_separator: " | ".to_string(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlLink {
    pub index: usize,
    pub text: String,
    pub href: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlBlock {
    pub kind: String,
    pub text: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HtmlAsTextOutput {
    pub title: String,
    pub text: String,
    pub links: Vec<HtmlLink>,
    pub blocks: Vec<HtmlBlock>,
    pub word_count: usize,
}

/// Maximum list nesting depth tracked on `list_stack` before switching to `list_overflow_depth`.
pub const MAX_HTML_NESTING_DEPTH: usize = 64;
/// Maximum rendered indentation depth for blockquotes (`"> "`) and lists (`"  "`).
pub const MAX_HTML_RENDER_INDENT: usize = 32;
/// Default aggregate maximum output byte budget enforced by [`html_to_text`].
pub const MAX_HTML_TEXT_OUTPUT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum column padding width used when rendering Markdown pipe tables.
pub const MAX_HTML_TABLE_CELL_PAD: usize = 128;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListKind {
    Unordered,
    Ordered(usize),
}

enum HtmlToken {
    Text(String),
    StartTag { name: String, attrs: Vec<(String, String)> },
    EndTag(String),
}

fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

fn push_bounded(buf: &mut String, chunk: &str, max_len: usize, collapse_ws: bool) {
    if buf.len() >= max_len || chunk.is_empty() {
        return;
    }
    if collapse_ws && buf.chars().last().is_some_and(char::is_whitespace) && chunk.chars().all(char::is_whitespace) {
        return;
    }
    let avail = max_len - buf.len();
    if chunk.len() <= avail {
        buf.push_str(chunk);
    } else {
        buf.push_str(truncate_utf8(chunk, avail));
    }
}

struct OutputAccumulator {
    max_bytes: usize,
    used_bytes: usize,
    out_sections: Vec<String>,
    blocks: Vec<HtmlBlock>,
    truncated: bool,
}

impl OutputAccumulator {
    fn new(max_bytes: usize) -> Self {
        Self {
            max_bytes,
            used_bytes: 0,
            out_sections: Vec::new(),
            blocks: Vec::new(),
            truncated: max_bytes == 0,
        }
    }

    fn remaining(&self) -> usize {
        if self.truncated {
            return 0;
        }
        let sep_len = if self.out_sections.is_empty() { 0 } else { 2 };
        self.max_bytes.saturating_sub(self.used_bytes).saturating_sub(sep_len)
    }

    fn is_full(&self) -> bool {
        self.remaining() == 0
    }

    fn push_section(&mut self, block_kind: Option<&str>, content: String) {
        if content.is_empty() {
            return;
        }
        let avail = self.remaining();
        if avail == 0 {
            self.truncated = true;
            return;
        }
        let sep_len = if self.out_sections.is_empty() { 0 } else { 2 };
        let final_str = if content.len() <= avail {
            content
        } else {
            self.truncated = true;
            let clipped = truncate_utf8(&content, avail);
            if clipped.is_empty() {
                return;
            }
            clipped.to_string()
        };
        self.used_bytes += sep_len + final_str.len();
        if let Some(kind) = block_kind {
            self.blocks.push(HtmlBlock {
                kind: kind.to_string(),
                text: final_str.clone(),
            });
        }
        self.out_sections.push(final_str);
    }
}

/// Convert raw HTML bytes into structured plain text, blocks, and deduplicated link footnotes.
pub fn html_to_text(bytes: &[u8], opts: &HtmlAsTextOptions) -> HtmlAsTextOutput {
    html_to_text_with_max_output(bytes, opts, MAX_HTML_TEXT_OUTPUT_BYTES)
}

/// Internal bounded HTML-to-text entry point for deterministic small-limit tests.
#[doc(hidden)]
pub fn html_to_text_with_max_output(
    bytes: &[u8],
    opts: &HtmlAsTextOptions,
    max_output_bytes: usize,
) -> HtmlAsTextOutput {
    let decoded = decode_bytes(bytes);
    let tokens = tokenize_html(&decoded.text);

    let title_cap = max_output_bytes.clamp(1024, MAX_HTML_TEXT_OUTPUT_BYTES);
    let links_cap = max_output_bytes.clamp(4096, MAX_HTML_TEXT_OUTPUT_BYTES);

    let mut title = String::new();
    let mut out = OutputAccumulator::new(max_output_bytes);
    let mut links: Vec<HtmlLink> = Vec::new();
    let mut links_bytes = 0usize;
    let mut link_index_by_href: HashMap<String, usize> = HashMap::new();

    let mut in_title = false;
    let mut in_pre = false;
    let mut in_code = false;
    let mut blockquote_depth = 0usize;
    let mut heading_level: Option<usize> = None;
    let mut heading_buf = String::new();

    let mut list_stack: Vec<ListKind> = Vec::new();
    let mut list_overflow_depth = 0usize;
    let mut active_list_item: Option<(usize, String, String)> = None; // (depth, prefix, text)

    let mut in_table = false;
    let mut current_table_rows: Vec<Vec<String>> = Vec::new();
    let mut current_row: Option<Vec<String>> = None;
    let mut current_cell: Option<String> = None;
    let mut table_est_bytes = 0usize;

    let mut active_link: Option<(String, String)> = None; // (href, text)
    let mut para_buf = String::new();

    let flush_paragraph = |buf: &mut String, out: &mut OutputAccumulator, bq_depth: usize| {
        let trimmed = collapse_inline_whitespace(buf);
        buf.clear();
        if !trimmed.is_empty() && !out.is_full() {
            let line = if bq_depth > 0 {
                format!("{}{trimmed}", "> ".repeat(bq_depth.min(MAX_HTML_RENDER_INDENT)))
            } else {
                trimmed
            };
            out.push_section(Some("paragraph"), line);
        }
    };

    let flush_list_item = |item: &mut Option<(usize, String, String)>, out: &mut OutputAccumulator| {
        if let Some((depth, prefix, text)) = item.take() {
            let trimmed = collapse_inline_whitespace(&text);
            if !trimmed.is_empty() && !out.is_full() {
                let indent = "  ".repeat(depth.saturating_sub(1).min(MAX_HTML_RENDER_INDENT));
                let line = format!("{indent}{prefix}{trimmed}");
                out.push_section(Some("list_item"), line);
            }
        }
    };

    #[allow(clippy::too_many_arguments)]
    let push_text = |chunk: &str,
                     in_title: bool,
                     in_pre: bool,
                     title: &mut String,
                     heading_level: Option<usize>,
                     heading_buf: &mut String,
                     active_link: &mut Option<(String, String)>,
                     current_cell: &mut Option<String>,
                     active_list_item: &mut Option<(usize, String, String)>,
                     para_buf: &mut String,
                     remaining_out: usize| {
        if in_title {
            push_bounded(title, chunk, title_cap, true);
            return;
        }
        if remaining_out == 0 {
            return;
        }
        let buf_cap = remaining_out.saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
        if let Some((_, link_text)) = active_link.as_mut() {
            push_bounded(link_text, chunk, buf_cap, true);
        }
        if let Some(cell) = current_cell.as_mut() {
            push_bounded(cell, chunk, buf_cap, true);
            return;
        }
        if heading_level.is_some() {
            push_bounded(heading_buf, chunk, buf_cap, true);
            return;
        }
        if let Some((_, _, li_text)) = active_list_item.as_mut() {
            push_bounded(li_text, chunk, buf_cap, true);
            return;
        }
        push_bounded(para_buf, chunk, buf_cap, !in_pre);
    };

    for tok in tokens {
        if out.is_full() {
            break;
        }
        match tok {
            HtmlToken::Text(raw) => {
                let decoded_text = decode_html_entities(&raw);
                push_text(
                    &decoded_text,
                    in_title,
                    in_pre,
                    &mut title,
                    heading_level,
                    &mut heading_buf,
                    &mut active_link,
                    &mut current_cell,
                    &mut active_list_item,
                    &mut para_buf,
                    out.remaining(),
                );
            }
            HtmlToken::StartTag { name, attrs } => {
                if in_title {
                    if name == "body" {
                        in_title = false;
                    }
                    continue;
                }
                match name.as_str() {
                    "title" => {
                        in_title = true;
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        let lvl = name[1..].parse::<usize>().unwrap_or(1);
                        heading_level = Some(lvl);
                        heading_buf.clear();
                    }
                    "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "nav" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                    }
                    "blockquote" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        blockquote_depth = blockquote_depth.saturating_add(1);
                    }
                    "br" => {
                        if current_cell.is_some() {
                            if let Some(c) = current_cell.as_mut() {
                                let buf_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
                                push_bounded(c, " ", buf_cap, true);
                            }
                        } else if in_pre {
                            let buf_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
                            push_bounded(&mut para_buf, "\n", buf_cap, false);
                        } else {
                            flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        }
                    }
                    "hr" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        out.push_section(None, "---".to_string());
                    }
                    "ul" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        if list_stack.len() < MAX_HTML_NESTING_DEPTH {
                            list_stack.push(ListKind::Unordered);
                        } else {
                            list_overflow_depth = list_overflow_depth.saturating_add(1);
                        }
                    }
                    "ol" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        if list_stack.len() < MAX_HTML_NESTING_DEPTH {
                            list_stack.push(ListKind::Ordered(1));
                        } else {
                            list_overflow_depth = list_overflow_depth.saturating_add(1);
                        }
                    }
                    "li" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        let depth = list_stack.len().saturating_add(list_overflow_depth).max(1);
                        let prefix = if list_overflow_depth > 0 {
                            "- ".to_string()
                        } else {
                            match list_stack.last_mut() {
                                Some(ListKind::Unordered) | None => "- ".to_string(),
                                Some(ListKind::Ordered(n)) => {
                                    let cur = *n;
                                    *n += 1;
                                    format!("{cur}. ")
                                }
                            }
                        };
                        active_list_item = Some((depth, prefix, String::new()));
                    }
                    "table" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        in_table = true;
                        current_table_rows.clear();
                        current_row = None;
                        current_cell = None;
                        table_est_bytes = 0;
                    }
                    "tr" if in_table => {
                        let table_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
                        if table_est_bytes < table_cap {
                            current_row = Some(Vec::new());
                        } else {
                            current_row = None;
                        }
                    }
                    "th" | "td" if in_table => {
                        let table_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
                        if current_row.is_some() && table_est_bytes < table_cap {
                            current_cell = Some(String::new());
                        }
                    }
                    "pre" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        in_pre = true;
                    }
                    "code" => {
                        if !in_pre {
                            in_code = true;
                            push_text(
                                "`",
                                in_title,
                                in_pre,
                                &mut title,
                                heading_level,
                                &mut heading_buf,
                                &mut active_link,
                                &mut current_cell,
                                &mut active_list_item,
                                &mut para_buf,
                                out.remaining(),
                            );
                        }
                    }
                    "a" => {
                        if let Some(href) = attrs
                            .iter()
                            .find(|(k, _)| k == "href")
                            .map(|(_, v)| v.trim().to_string())
                        {
                            let scheme_check: String = href
                                .chars()
                                .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
                                .collect::<String>()
                                .to_ascii_lowercase();
                            let ignore = opts.ignore_javascript_links
                                && (scheme_check.starts_with("javascript:") || scheme_check.starts_with("vbscript:"));
                            if !href.is_empty() && !ignore {
                                active_link = Some((href, String::new()));
                            }
                        }
                    }
                    "img" if opts.include_alt_text => {
                        if let Some(alt) = attrs
                            .iter()
                            .find(|(k, _)| k == "alt")
                            .map(|(_, v)| v.trim().to_string())
                            && !alt.is_empty()
                        {
                            let tag = format!("[img: {alt}]");
                            push_text(
                                &tag,
                                in_title,
                                in_pre,
                                &mut title,
                                heading_level,
                                &mut heading_buf,
                                &mut active_link,
                                &mut current_cell,
                                &mut active_list_item,
                                &mut para_buf,
                                out.remaining(),
                            );
                        }
                    }
                    "body" => {
                        in_title = false;
                    }
                    _ => {}
                }
            }
            HtmlToken::EndTag(name) => {
                if in_title {
                    if matches!(name.as_str(), "title" | "head") {
                        in_title = false;
                    }
                    continue;
                }
                match name.as_str() {
                    "title" => {
                        in_title = false;
                    }
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        if let Some(lvl) = heading_level.take() {
                            let text = collapse_inline_whitespace(&heading_buf);
                            heading_buf.clear();
                            if !text.is_empty() && !out.is_full() {
                                let rendered = match opts.heading_style {
                                    HeadingStyle::Markdown => format!("{} {text}", "#".repeat(lvl)),
                                    HeadingStyle::Underline => {
                                        let ch = if lvl == 1 { '=' } else { '-' };
                                        format!("{text}\n{}", ch.to_string().repeat(text.chars().count().max(3)))
                                    }
                                    HeadingStyle::Plain => text,
                                };
                                out.push_section(Some("heading"), rendered);
                            }
                        }
                    }
                    "p" | "div" | "section" | "article" | "header" | "footer" | "main" | "nav" => {
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                    }
                    "blockquote" => {
                        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);
                        blockquote_depth = blockquote_depth.saturating_sub(1);
                    }
                    "ul" | "ol" => {
                        flush_list_item(&mut active_list_item, &mut out);
                        if list_overflow_depth > 0 {
                            list_overflow_depth -= 1;
                        } else {
                            list_stack.pop();
                        }
                    }
                    "li" => {
                        flush_list_item(&mut active_list_item, &mut out);
                    }
                    "th" | "td" if in_table => {
                        if let Some(cell) = current_cell.take()
                            && let Some(row) = current_row.as_mut()
                        {
                            let table_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
                            if table_est_bytes < table_cap {
                                let collapsed = collapse_inline_whitespace(&cell);
                                table_est_bytes = table_est_bytes.saturating_add(collapsed.len().max(3) + 3);
                                row.push(collapsed);
                            }
                        }
                    }
                    "tr" if in_table => {
                        if let Some(row) = current_row.take()
                            && !row.is_empty()
                        {
                            table_est_bytes = table_est_bytes.saturating_add(4);
                            current_table_rows.push(row);
                        }
                    }
                    "table" if in_table => {
                        in_table = false;
                        if let Some(row) = current_row.take()
                            && !row.is_empty()
                        {
                            current_table_rows.push(row);
                        }
                        current_cell = None;
                        if !current_table_rows.is_empty() {
                            let rem = out.remaining();
                            if rem > 0 {
                                let rendered = render_pipe_table(&current_table_rows, &opts.table_cell_separator, rem);
                                out.push_section(Some("table"), rendered);
                            }
                            current_table_rows.clear();
                        }
                        table_est_bytes = 0;
                    }
                    "pre" => {
                        in_pre = false;
                        let raw_pre = para_buf.trim_matches('\n').to_string();
                        para_buf.clear();
                        if !raw_pre.is_empty() && !out.is_full() {
                            out.push_section(Some("pre"), raw_pre);
                        }
                    }
                    "code" => {
                        if in_code {
                            in_code = false;
                            push_text(
                                "`",
                                in_title,
                                in_pre,
                                &mut title,
                                heading_level,
                                &mut heading_buf,
                                &mut active_link,
                                &mut current_cell,
                                &mut active_list_item,
                                &mut para_buf,
                                out.remaining(),
                            );
                        }
                    }
                    "a" => {
                        if let Some((href, link_text)) = active_link.take() {
                            let idx = if let Some(&existing) = link_index_by_href.get(&href) {
                                Some(existing)
                            } else if links_bytes < links_cap {
                                let next = links.len() + 1;
                                let cleaned_text = collapse_inline_whitespace(&link_text);
                                links_bytes = links_bytes
                                    .saturating_add(href.len())
                                    .saturating_add(cleaned_text.len());
                                link_index_by_href.insert(href.clone(), next);
                                links.push(HtmlLink {
                                    index: next,
                                    text: cleaned_text,
                                    href,
                                });
                                Some(next)
                            } else {
                                None
                            };
                            if opts.include_link_footnotes
                                && let Some(idx) = idx
                            {
                                let marker = format!("[{idx}]");
                                push_text(
                                    &marker,
                                    in_title,
                                    in_pre,
                                    &mut title,
                                    heading_level,
                                    &mut heading_buf,
                                    &mut None,
                                    &mut current_cell,
                                    &mut active_list_item,
                                    &mut para_buf,
                                    out.remaining(),
                                );
                            }
                        }
                    }
                    "head" => {
                        in_title = false;
                    }
                    _ => {}
                }
            }
        }
    }

    if !out.is_full() {
        if let Some((href, link_text)) = active_link.take() {
            let idx = if let Some(&existing) = link_index_by_href.get(&href) {
                Some(existing)
            } else if links_bytes < links_cap {
                let next = links.len() + 1;
                let cleaned_text = collapse_inline_whitespace(&link_text);
                link_index_by_href.insert(href.clone(), next);
                links.push(HtmlLink {
                    index: next,
                    text: cleaned_text,
                    href,
                });
                Some(next)
            } else {
                None
            };
            if opts.include_link_footnotes
                && let Some(idx) = idx
            {
                let marker = format!("[{idx}]");
                push_text(
                    &marker,
                    in_title,
                    in_pre,
                    &mut title,
                    heading_level,
                    &mut heading_buf,
                    &mut None,
                    &mut current_cell,
                    &mut active_list_item,
                    &mut para_buf,
                    out.remaining(),
                );
            }
        }

        if in_table {
            let table_cap = out.remaining().saturating_add(256).min(MAX_HTML_TEXT_OUTPUT_BYTES);
            if let Some(cell) = current_cell.take()
                && table_est_bytes < table_cap
            {
                let text = collapse_inline_whitespace(&cell);
                if let Some(row) = current_row.as_mut() {
                    row.push(text);
                } else {
                    current_row = Some(vec![text]);
                }
            }
            if let Some(row) = current_row.take()
                && !row.is_empty()
            {
                current_table_rows.push(row);
            }
            if !current_table_rows.is_empty() {
                let rem = out.remaining();
                if rem > 0 {
                    let rendered = render_pipe_table(&current_table_rows, &opts.table_cell_separator, rem);
                    out.push_section(Some("table"), rendered);
                }
                current_table_rows.clear();
            }
        }

        if let Some(lvl) = heading_level.take() {
            let text = collapse_inline_whitespace(&heading_buf);
            heading_buf.clear();
            if !text.is_empty() && !out.is_full() {
                let rendered = match opts.heading_style {
                    HeadingStyle::Markdown => format!("{} {text}", "#".repeat(lvl)),
                    HeadingStyle::Underline => {
                        let ch = if lvl == 1 { '=' } else { '-' };
                        format!("{text}\n{}", ch.to_string().repeat(text.chars().count().max(3)))
                    }
                    HeadingStyle::Plain => text,
                };
                out.push_section(Some("heading"), rendered);
            }
        }

        if in_pre {
            let raw_pre = para_buf.trim_matches('\n').to_string();
            para_buf.clear();
            if !raw_pre.is_empty() && !out.is_full() {
                out.push_section(Some("pre"), raw_pre);
            }
        }

        flush_list_item(&mut active_list_item, &mut out);
        flush_paragraph(&mut para_buf, &mut out, blockquote_depth);

        if opts.include_link_footnotes && !links.is_empty() && !out.is_full() {
            let rem = out.remaining();
            let mut refs = String::from("References:\n");
            for l in &links {
                if refs.len() >= rem {
                    break;
                }
                let line = format!("[{}] {}\n", l.index, l.href);
                refs.push_str(&line);
            }
            out.push_section(None, refs.trim_end().to_string());
        }
    }

    let text = out.out_sections.join("\n\n");
    let word_count = text.split_whitespace().count();
    let title = collapse_inline_whitespace(&title);

    HtmlAsTextOutput {
        title,
        text,
        links,
        blocks: out.blocks,
        word_count,
    }
}

fn render_pipe_table(rows: &[Vec<String>], sep: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let col_count = rows.iter().map(Vec::len).max().unwrap_or(0);
    if col_count == 0 {
        return String::new();
    }
    let mut widths = vec![3usize; col_count];
    for r in rows {
        for (i, cell) in r.iter().enumerate() {
            widths[i] = widths[i].max(cell.chars().count()).min(MAX_HTML_TABLE_CELL_PAD);
        }
    }

    let mut out = String::new();
    for (row_idx, r) in rows.iter().enumerate() {
        let need_nl = !out.is_empty();
        let rem = max_bytes.saturating_sub(out.len()).saturating_sub(usize::from(need_nl));
        if rem == 0 {
            break;
        }
        let mut line = String::new();
        let push_piece = |line: &mut String, piece: &str| -> bool {
            let avail = rem.saturating_sub(line.len());
            if avail == 0 {
                return false;
            }
            if piece.len() <= avail {
                line.push_str(piece);
                true
            } else {
                line.push_str(truncate_utf8(piece, avail));
                false
            }
        };

        let mut ok = push_piece(&mut line, "| ");
        if ok {
            for (i, &w) in widths.iter().enumerate() {
                if i > 0 && !push_piece(&mut line, sep) {
                    ok = false;
                    break;
                }
                let val = r.get(i).map(String::as_str).unwrap_or("");
                if !push_piece(&mut line, val) {
                    ok = false;
                    break;
                }
                let char_len = val.chars().count();
                if char_len < w {
                    let pad = w - char_len;
                    let avail = rem.saturating_sub(line.len());
                    let take = pad.min(avail);
                    for _ in 0..take {
                        line.push(' ');
                    }
                    if take < pad {
                        ok = false;
                        break;
                    }
                }
            }
        }
        if ok {
            ok = push_piece(&mut line, " |");
        }
        if line.is_empty() {
            break;
        }
        if need_nl {
            out.push('\n');
        }
        out.push_str(&line);
        if !ok {
            break;
        }

        if row_idx == 0 {
            let rem_dash = max_bytes.saturating_sub(out.len()).saturating_sub(1);
            if rem_dash == 0 {
                break;
            }
            let mut dash_line = String::new();
            let push_dash = |dash_line: &mut String, piece: &str| -> bool {
                let avail = rem_dash.saturating_sub(dash_line.len());
                if avail == 0 {
                    return false;
                }
                if piece.len() <= avail {
                    dash_line.push_str(piece);
                    true
                } else {
                    dash_line.push_str(truncate_utf8(piece, avail));
                    false
                }
            };
            let mut dash_ok = push_dash(&mut dash_line, "| ");
            if dash_ok {
                for (i, &w) in widths.iter().enumerate() {
                    if i > 0 && !push_dash(&mut dash_line, sep) {
                        dash_ok = false;
                        break;
                    }
                    let avail = rem_dash.saturating_sub(dash_line.len());
                    let take = w.min(avail);
                    for _ in 0..take {
                        dash_line.push('-');
                    }
                    if take < w {
                        dash_ok = false;
                        break;
                    }
                }
            }
            if dash_ok {
                dash_ok = push_dash(&mut dash_line, " |");
            }
            if dash_line.is_empty() {
                break;
            }
            out.push('\n');
            out.push_str(&dash_line);
            if !dash_ok {
                break;
            }
        }
    }
    out
}

fn collapse_inline_whitespace(s: &str) -> String {
    s.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn tokenize_html(input: &str) -> Vec<HtmlToken> {
    let mut tokens = Vec::new();
    let bytes = input.as_bytes();
    let mut i = 0usize;
    let mut text_start = 0usize;

    while i < bytes.len() {
        if bytes[i] != b'<' {
            i += 1;
            continue;
        }

        if i > text_start {
            tokens.push(HtmlToken::Text(input[text_start..i].to_string()));
        }

        // Comment <!-- ... -->
        if input[i..].starts_with("<!--") {
            if let Some(end_rel) = input[i + 4..].find("-->") {
                i = i + 4 + end_rel + 3;
                text_start = i;
                continue;
            } else {
                text_start = bytes.len();
                break;
            }
        }

        // DOCTYPE / declaration <! ... >
        if input[i..].starts_with("<!") || input[i..].starts_with("<?") {
            if let Some(end_rel) = input[i + 2..].find('>') {
                i = i + 2 + end_rel + 1;
                text_start = i;
                continue;
            } else {
                text_start = bytes.len();
                break;
            }
        }

        // Scan tag end respecting quoted attributes
        let Some(tag_end) = find_tag_close(input, i + 1) else {
            tokens.push(HtmlToken::Text(input[i..].to_string()));
            text_start = bytes.len();
            break;
        };

        let inner = input[i + 1..tag_end].trim();
        i = tag_end + 1;
        text_start = i;

        if inner.is_empty() {
            continue;
        }
        if let Some(rest) = inner.strip_prefix('/') {
            let name = rest.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
            if !name.is_empty() {
                tokens.push(HtmlToken::EndTag(name));
            }
            continue;
        }

        let (name, attrs, self_closing) = parse_start_tag(inner);
        if name.is_empty() {
            continue;
        }

        // Suppress raw text content inside <script>, <style>, <noscript>, <template>
        if !self_closing && matches!(name.as_str(), "script" | "style" | "noscript" | "template") {
            if matches!(name.as_str(), "template" | "noscript") {
                i = skip_nested_raw_element(input, i, &name);
            } else {
                let needle = match name.as_str() {
                    "script" => b"</script".as_slice(),
                    _ => b"</style".as_slice(),
                };
                if let Some(close_rel) = input.as_bytes()[i..]
                    .windows(needle.len())
                    .position(|w| w.eq_ignore_ascii_case(needle))
                {
                    let after_name = i + close_rel + needle.len();
                    if let Some(gt_rel) = input[after_name..].find('>') {
                        i = after_name + gt_rel + 1;
                    } else {
                        i = bytes.len();
                    }
                } else {
                    i = bytes.len();
                }
            }
            text_start = i;
            continue;
        }

        let end_name = if self_closing && !matches!(name.as_str(), "br" | "hr" | "img") {
            Some(name.clone())
        } else {
            None
        };
        tokens.push(HtmlToken::StartTag { name, attrs });
        if let Some(end) = end_name {
            tokens.push(HtmlToken::EndTag(end));
        }
    }

    if text_start < bytes.len() {
        tokens.push(HtmlToken::Text(input[text_start..].to_string()));
    }

    tokens
}

fn skip_nested_raw_element(input: &str, mut pos: usize, tag: &str) -> usize {
    let bytes = input.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut depth = 1usize;
    while pos < bytes.len() {
        if bytes[pos] != b'<' {
            pos += 1;
            continue;
        }
        if input[pos..].starts_with("<!--") {
            if let Some(end_rel) = input[pos + 4..].find("-->") {
                pos = pos + 4 + end_rel + 3;
                continue;
            } else {
                return bytes.len();
            }
        }
        if bytes.get(pos + 1) == Some(&b'/') {
            let name_start = pos + 2;
            let name_end = name_start + tag_bytes.len();
            if name_end <= bytes.len()
                && bytes[name_start..name_end].eq_ignore_ascii_case(tag_bytes)
                && bytes
                    .get(name_end)
                    .is_some_and(|&b| b == b'>' || b.is_ascii_whitespace())
            {
                if let Some(gt) = find_tag_close(input, pos + 1) {
                    pos = gt + 1;
                } else {
                    return bytes.len();
                }
                depth -= 1;
                if depth == 0 {
                    return pos;
                }
                continue;
            }
        } else {
            let name_start = pos + 1;
            let name_end = name_start + tag_bytes.len();
            if name_end <= bytes.len()
                && bytes[name_start..name_end].eq_ignore_ascii_case(tag_bytes)
                && bytes
                    .get(name_end)
                    .is_some_and(|&b| b == b'>' || b == b'/' || b.is_ascii_whitespace())
            {
                if let Some(gt) = find_tag_close(input, pos + 1) {
                    let self_closing = input[pos + 1..gt].trim_end().ends_with('/');
                    pos = gt + 1;
                    if !self_closing {
                        depth += 1;
                    }
                    continue;
                } else {
                    return bytes.len();
                }
            }
        }
        pos += 1;
    }
    bytes.len()
}

fn find_tag_close(input: &str, start: usize) -> Option<usize> {
    let bytes = input.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = start;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
        i += 1;
    }
    None
}

fn parse_start_tag(inner: &str) -> (String, Vec<(String, String)>, bool) {
    let trimmed = inner.trim();
    let (body, self_closing) = if let Some(s) = trimmed.strip_suffix('/') {
        (s.trim_end(), true)
    } else {
        (trimmed, false)
    };

    let mut chars = body.char_indices().peekable();
    let mut name_end = body.len();
    for (idx, ch) in chars.by_ref() {
        if ch.is_whitespace() {
            name_end = idx;
            break;
        }
    }
    let name = body[..name_end].to_ascii_lowercase();
    let mut attrs = Vec::new();
    let rest = body[name_end..].trim_start();
    let rbytes = rest.as_bytes();
    let mut pos = 0usize;

    while pos < rbytes.len() {
        while pos < rbytes.len() && rbytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= rbytes.len() {
            break;
        }
        let key_start = pos;
        while pos < rbytes.len() && !rbytes[pos].is_ascii_whitespace() && rbytes[pos] != b'=' {
            pos += 1;
        }
        let key = rest[key_start..pos].to_ascii_lowercase();
        while pos < rbytes.len() && rbytes[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let mut val = String::new();
        if pos < rbytes.len() && rbytes[pos] == b'=' {
            pos += 1;
            while pos < rbytes.len() && rbytes[pos].is_ascii_whitespace() {
                pos += 1;
            }
            if pos < rbytes.len() && (rbytes[pos] == b'"' || rbytes[pos] == b'\'') {
                let q = rbytes[pos];
                pos += 1;
                let v_start = pos;
                while pos < rbytes.len() && rbytes[pos] != q {
                    pos += 1;
                }
                val = rest[v_start..pos].to_string();
                if pos < rbytes.len() {
                    pos += 1;
                }
            } else {
                let v_start = pos;
                while pos < rbytes.len() && !rbytes[pos].is_ascii_whitespace() {
                    pos += 1;
                }
                val = rest[v_start..pos].to_string();
            }
        }
        if !key.is_empty() {
            attrs.push((key, decode_html_entities(&val)));
        }
    }

    (name, attrs, self_closing)
}

/// Decode numeric (`&#123;`, `&#x1F;`, arbitrarily zero-padded HTML5 numeric refs) and common HTML named entities.
pub fn decode_html_entities(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut pos = 0usize;
    let bytes = s.as_bytes();

    while pos < bytes.len() {
        if bytes[pos] == b'&' {
            if bytes.get(pos + 1) == Some(&b'#') {
                if let Some((ch, end_pos)) = parse_numeric_entity(bytes, pos + 2) {
                    out.push(ch);
                    pos = end_pos;
                    continue;
                }
            } else {
                let search_end = (pos + 14).min(bytes.len());
                if let Some(semi_rel) = bytes[pos + 1..search_end].iter().position(|&b| b == b';')
                    && semi_rel > 0
                {
                    let entity = &s[pos + 1..pos + 1 + semi_rel];
                    if let Some(ch) = resolve_named_entity(entity) {
                        out.push(ch);
                        pos += semi_rel + 2;
                        continue;
                    }
                }
            }
        }
        let Some(ch) = s[pos..].chars().next() else {
            break;
        };
        out.push(ch);
        pos += ch.len_utf8();
    }
    out
}

fn parse_numeric_entity(bytes: &[u8], start: usize) -> Option<(char, usize)> {
    let (is_hex, digit_start) = match bytes.get(start) {
        Some(b'x' | b'X') => (true, start + 1),
        Some(_) => (false, start),
        None => return None,
    };

    let mut scan = digit_start;
    if is_hex {
        while scan < bytes.len() && bytes[scan].is_ascii_hexdigit() {
            scan += 1;
        }
    } else {
        while scan < bytes.len() && bytes[scan].is_ascii_digit() {
            scan += 1;
        }
    }

    if scan == digit_start || bytes.get(scan) != Some(&b';') {
        return None;
    }

    let digits = &bytes[digit_start..scan];
    let code = match digits.iter().position(|&b| b != b'0') {
        None => 0u32,
        Some(sig_idx) => {
            let sig = std::str::from_utf8(&digits[sig_idx..]).ok()?;
            if is_hex {
                if sig.len() > 6 {
                    return None;
                }
                u32::from_str_radix(sig, 16).ok()?
            } else {
                if sig.len() > 7 {
                    return None;
                }
                sig.parse::<u32>().ok()?
            }
        }
    };

    let ch = decode_numeric_char(code)?;
    Some((ch, scan + 1))
}

fn resolve_named_entity(entity: &str) -> Option<char> {
    match entity {
        "amp" => Some('&'),
        "lt" => Some('<'),
        "gt" => Some('>'),
        "quot" => Some('"'),
        "apos" => Some('\''),
        "nbsp" => Some('\u{00A0}'),
        "ndash" => Some('\u{2013}'),
        "mdash" => Some('\u{2014}'),
        "lsquo" => Some('\u{2018}'),
        "rsquo" => Some('\u{2019}'),
        "ldquo" => Some('\u{201C}'),
        "rdquo" => Some('\u{201D}'),
        "bull" => Some('\u{2022}'),
        "hellip" => Some('\u{2026}'),
        "copy" => Some('\u{00A9}'),
        "reg" => Some('\u{00AE}'),
        "trade" => Some('\u{2122}'),
        "euro" => Some('\u{20AC}'),
        "pound" => Some('\u{00A3}'),
        "yen" => Some('\u{00A5}'),
        "cent" => Some('\u{00A2}'),
        "sect" => Some('\u{00A7}'),
        "deg" => Some('\u{00B0}'),
        "plusmn" => Some('\u{00B1}'),
        "times" => Some('\u{00D7}'),
        "divide" => Some('\u{00F7}'),
        "laquo" => Some('\u{00AB}'),
        "raquo" => Some('\u{00BB}'),
        "middot" => Some('\u{00B7}'),
        "rarr" => Some('\u{2192}'),
        "larr" => Some('\u{2190}'),
        "uarr" => Some('\u{2191}'),
        "darr" => Some('\u{2193}'),
        "check" => Some('\u{2713}'),
        _ => None,
    }
}

fn decode_numeric_char(code: u32) -> Option<char> {
    if code == 0 {
        return Some(char::REPLACEMENT_CHARACTER);
    }
    if (0x80..=0x9F).contains(&code) {
        let decoded = decode_windows_1252(&[u8::try_from(code).expect("0x80..=0x9F fits u8")]);
        return decoded.chars().next();
    }
    char::from_u32(code)
}

/// Primary `TableProvider` for HTML-to-text extraction.
pub struct HtmlAsTextProvider {
    items: Vec<(String, HtmlAsTextOutput)>,
}

impl HtmlAsTextProvider {
    pub fn from_bytes(source_path: impl Into<String>, bytes: &[u8], opts: &HtmlAsTextOptions) -> Self {
        let out = html_to_text(bytes, opts);
        Self {
            items: vec![(source_path.into(), out)],
        }
    }

    pub fn from_paths(paths: &[PathBuf], opts: &HtmlAsTextOptions) -> Result<Self, DataError> {
        let mut items = Vec::with_capacity(paths.len());
        for p in paths {
            let bytes = crate::read_regular_file_bounded(p, crate::MAX_DATA_FILE_BYTES)?;
            items.push((p.to_string_lossy().into_owned(), html_to_text(&bytes, opts)));
        }
        Ok(Self { items })
    }

    pub fn outputs(&self) -> &[(String, HtmlAsTextOutput)] {
        &self.items
    }

    pub fn schema_def() -> TableSchema {
        TableSchema::new(
            "fs2rust.data.html_as_text",
            "HTML Text & Structure Extractor",
            vec![
                ColumnDef::new("source_path", "Source Path", ColumnType::Text).with_width_hint(240),
                ColumnDef::new("title", "Title", ColumnType::Text).with_width_hint(180),
                ColumnDef::new("links_count", "Links", ColumnType::Uint).with_width_hint(80),
                ColumnDef::new("word_count", "Words", ColumnType::Uint).with_width_hint(80),
                ColumnDef::new("extracted_text", "Extracted Text", ColumnType::Text).with_width_hint(420),
            ],
        )
    }
}

impl TableProvider for HtmlAsTextProvider {
    fn tool_id(&self) -> &'static str {
        "fs2rust.data.html_as_text"
    }

    fn description(&self) -> &'static str {
        "Pure-Rust HTML-to-text extractor preserving headings, lists, tables, preformatted blocks, and link footnotes"
    }

    fn schema(&self) -> TableSchema {
        Self::schema_def()
    }

    fn is_read_only(&self) -> bool {
        true
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let rows: Vec<Row> = self
            .items
            .iter()
            .enumerate()
            .map(|(idx, (src, out))| {
                let detail = json!({
                    "links": out.links,
                    "blocks": out.blocks,
                });
                Row::new(
                    idx as u64,
                    vec![
                        CellValue::Text(src.clone()),
                        CellValue::Text(out.title.clone()),
                        CellValue::Uint(out.links.len() as u64),
                        CellValue::Uint(out.word_count as u64),
                        CellValue::Text(out.text.clone()),
                    ],
                )
                .with_detail_json(detail)
            })
            .collect();
        apply_query(&self.schema(), &rows, req)
    }
}

/// Companion `TableProvider` exposing extracted hyperlinks as individual rows.
pub struct HtmlLinksProvider {
    items: Vec<(String, HtmlAsTextOutput)>,
}

impl HtmlLinksProvider {
    pub fn from_bytes(source_path: impl Into<String>, bytes: &[u8], opts: &HtmlAsTextOptions) -> Self {
        Self {
            items: vec![(source_path.into(), html_to_text(bytes, opts))],
        }
    }

    pub fn schema_def() -> TableSchema {
        TableSchema::new(
            "fs2rust.data.html_links",
            "HTML Extracted Links",
            vec![
                ColumnDef::new("source_path", "Source Path", ColumnType::Text).with_width_hint(220),
                ColumnDef::new("index", "Index", ColumnType::Uint).with_width_hint(70),
                ColumnDef::new("link_text", "Link Text", ColumnType::Text).with_width_hint(200),
                ColumnDef::new("href", "Href", ColumnType::Text).with_width_hint(300),
            ],
        )
    }
}

impl TableProvider for HtmlLinksProvider {
    fn tool_id(&self) -> &'static str {
        "fs2rust.data.html_links"
    }

    fn description(&self) -> &'static str {
        "Extracted hyperlink footnotes from HTML documents"
    }

    fn schema(&self) -> TableSchema {
        Self::schema_def()
    }

    fn is_read_only(&self) -> bool {
        true
    }

    fn query(&self, req: &TableQuery) -> Result<TableData, TableError> {
        let mut rows = Vec::new();
        for (src, out) in &self.items {
            for link in &out.links {
                let id = rows.len() as u64;
                rows.push(Row::new(
                    id,
                    vec![
                        CellValue::Text(src.clone()),
                        CellValue::Uint(link.index as u64),
                        CellValue::Text(link.text.clone()),
                        CellValue::Text(link.href.clone()),
                    ],
                ));
            }
        }
        apply_query(&self.schema(), &rows, req)
    }
}
