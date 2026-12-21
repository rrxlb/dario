use std::collections::{HashMap, HashSet};
use std::sync::LazyLock;

use regex::Regex;

use super::html5::tokenizer::{Sink, State, Token, Tokenizer};
use super::html5::{self, Dom, Kind, Ns};

const MAX_PAGE_BYTES: usize = 16 * 1024 * 1024;

const MERMAID_BEGIN: &str = "<!--claude-mermaid-runtime-begin:";
const MERMAID_END: &str = "<!--claude-mermaid-runtime-end-->";
const HLJS_BEGIN: &str = "<!--claude-hljs-runtime-begin:";
const HLJS_END: &str = "<!--claude-hljs-runtime-end-->";
const CHART_BEGIN: &str = "<!-- chart-runtime -->";
const CHART_END: &str = "<!-- /chart-runtime -->";
const FRAME_BEGIN: &str = "<!-- frame-runtime -->";
const FRAME_END: &str = "<!-- /frame-runtime -->";
const MERMAID_LOADER: &str = "<script src=\"/_runtime/mermaid-11.16.1.min.js\">";
const MERMAID_STYLE: &str = "<style>.mermaid-diagram{margin-block:4px}.mermaid-diagram svg{display:block;margin:0 auto;max-width:100%;height:auto}</style>";
const PREAMBLE: &str = "window.__FRAME_PREAMBLE={\"v\":1";
const DOC_ANCHORS: &str = "// DOC:anchors:begin";

pub(super) const FRAME_RUNTIME_SCAN: usize = 8192;
pub(super) const FRAME_RUNTIME_SPAN: usize = 300_000;

static CHART_BUNDLE: &crate::bundled_assets::Packed = &crate::bundled_assets::ARTIFACT_CHART_BUNDLE;
static CHART_INIT: &str = include_str!("../../assets/artifact/chart-init.js");
static HLJS_BUNDLE: &crate::bundled_assets::Packed = &crate::bundled_assets::ARTIFACT_HLJS_BUNDLE;
static HLJS_INIT: &str = include_str!("../../assets/artifact/hljs-init.js");
static MERMAID_INIT: &str = include_str!("../../assets/artifact/mermaid-init.js");

static HLJS_LANGUAGES: LazyLock<HashSet<&'static str>> = LazyLock::new(|| include_str!("../../assets/artifact/hljs-languages.txt").lines().collect());

fn utf16_len(text: &str) -> usize {
    text.encode_utf16().count()
}

fn advance_units(text: &str, from: usize, units: usize) -> Option<usize> {
    let mut left = units;
    let mut at = from;
    for ch in text.get(from..)?.chars() {
        if left == 0 {
            return Some(at);
        }
        let width = ch.len_utf16();
        if width > left {
            return None;
        }
        left -= width;
        at += ch.len_utf8();
    }
    (left == 0).then_some(at)
}

fn window_end(text: &str, from: usize, units: usize) -> usize {
    let mut left = units;
    let mut at = from;
    for ch in text[from..].chars() {
        let width = ch.len_utf16();
        if width > left {
            break;
        }
        left -= width;
        at += ch.len_utf8();
    }
    at
}

fn starts_with_ci(text: &str, at: usize, pattern: &str) -> bool {
    text.as_bytes().get(at..at + pattern.len()).is_some_and(|slice| slice.eq_ignore_ascii_case(pattern.as_bytes()))
}

fn find_ci(text: &str, from: usize, pattern: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let needle = pattern.as_bytes();
    if needle.len() > bytes.len() {
        return None;
    }
    (from..=bytes.len() - needle.len()).find(|&at| bytes[at..at + needle.len()].eq_ignore_ascii_case(needle))
}

fn find_from(text: &str, from: usize, pattern: &str) -> Option<usize> {
    text.get(from..)?.find(pattern).map(|at| at + from)
}

fn last_index_of(text: &str, pattern: &str, from: isize) -> Option<usize> {
    let end = (from.max(0) as usize).saturating_add(pattern.len()).min(text.len());
    let mut end = end;
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    text[..end].rfind(pattern)
}

fn html_space(byte: u8) -> bool {
    matches!(byte, b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

fn tag_end(byte: u8) -> bool {
    html_space(byte) || byte == b'/' || byte == b'>'
}

fn js_space(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\x0b' | '\x0c' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}')
}

fn byte_at(text: &str, at: usize) -> Option<u8> {
    text.as_bytes().get(at).copied()
}

fn trim_html(text: &str) -> &str {
    text.trim_matches(|ch: char| ch.is_ascii() && html_space(ch as u8))
}

fn cut(text: &str, ranges: &[(usize, usize)]) -> String {
    if ranges.is_empty() {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    for &(start, end) in ranges {
        out.push_str(&text[at..start]);
        at = end;
    }
    out.push_str(&text[at..]);
    out
}

fn double_escaped(text: &str) -> bool {
    text.contains("<!--") && find_ci(text, 0, "<script").is_some()
}

fn bundle_unsafe(text: &str) -> Option<&'static str> {
    if find_ci(text, 0, "</script").is_some() {
        return Some("bundle contains </script");
    }
    if double_escaped(text) {
        return Some("bundle contains <!-- together with <script (double-escaped state)");
    }
    let mut from = 0;
    while let Some(at) = find_ci(text, from, "<base") {
        let rest = &text[at + 5..];
        let spaced = rest.trim_start_matches(js_space);
        if spaced.len() < rest.len() && starts_with_ci(spaced, 0, "href=\"/_f/") {
            return Some("bundle matches the stale /_f/ base-tag strip regex");
        }
        from = at + 1;
    }
    let mut from = 0;
    while let Some(at) = find_ci(text, from, "data-frame-runtime=\"") {
        if text[..at].chars().next_back().is_some_and(js_space) {
            return Some("bundle matches the stale data-frame-runtime strip regex");
        }
        from = at + 1;
    }
    if text.contains(MERMAID_BEGIN) || text.contains(MERMAID_END) {
        return Some("bundle contains a mermaid runtime sentinel");
    }
    if text.contains(HLJS_BEGIN) || text.contains(HLJS_END) {
        return Some("bundle contains an hljs runtime sentinel");
    }
    if text.contains(CHART_BEGIN) || text.contains(CHART_END) {
        return Some("bundle contains the chart-runtime sentinel");
    }
    if text.contains(FRAME_BEGIN) || text.contains(FRAME_END) {
        return Some("bundle contains a frame-runtime serve sentinel");
    }
    None
}

fn end_tag(text: &str, name: &str) -> Option<(usize, usize)> {
    let pattern = format!("</{name}");
    let mut from = 0;
    let at = loop {
        let at = find_ci(text, from, &pattern)?;
        if byte_at(text, at + pattern.len()).is_some_and(tag_end) {
            break at;
        }
        from = at + 1;
    };
    let rest = at + pattern.len();
    let close = find_from(text, rest, ">")?;
    if text[rest..close].contains(['\'', '"']) {
        return None;
    }
    Some((at, close + 1))
}

fn script_close(text: &str) -> Option<usize> {
    let (data, after) = end_tag(text, "script")?;
    (!double_escaped(&text[..data])).then_some(after)
}

fn data_id(text: &str, at: usize) -> usize {
    const LEAD: &str = " data-id=\"";
    if !text[at.min(text.len())..].starts_with(LEAD) {
        return 0;
    }
    let start = at + LEAD.len();
    let Some(id) = text.as_bytes().get(start..start + 16) else {
        return 0;
    };
    let valid = id[0] != b'-' && id.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') && !id.windows(2).any(|pair| pair == b"--");
    if valid && byte_at(text, start + 16) == Some(b'"') { LEAD.len() + 17 } else { 0 }
}

fn open_tag(text: &str, at: usize, tag: &str) -> usize {
    if text[at.min(text.len())..].starts_with(tag) {
        return tag.len();
    }
    let head = tag.len() - 1;
    if !text[at.min(text.len())..].starts_with(&tag[..head]) {
        return 0;
    }
    let annotation = data_id(text, at + head);
    if annotation != 0 && byte_at(text, at + head + annotation) == Some(b'>') { head + annotation + 1 } else { 0 }
}

fn mermaid_loader(text: &str, at: usize) -> Option<(usize, bool)> {
    static LOADER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"^<script src="/_runtime/mermaid-[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.min\.js""#).unwrap());
    let found = LOADER.find(&text[at..])?;
    let end = at + found.end();
    if byte_at(text, end) == Some(b'>') {
        return Some((end + 1 - at, false));
    }
    let annotation = data_id(text, end);
    (annotation != 0 && byte_at(text, end + annotation) == Some(b'>')).then(|| (end + annotation + 1 - at, true))
}

fn script_run(text: &str) -> isize {
    let mut rest = trim_html(text);
    if rest.is_empty() {
        return -1;
    }
    let mut annotated = 0;
    while !rest.is_empty() {
        let open = open_tag(rest, 0, "<script>");
        if open == 0 {
            return -1;
        }
        if open > 8 {
            annotated += 1;
        }
        let Some(close) = script_close(&rest[open..]) else {
            return -1;
        };
        rest = trim_html(&rest[open + close..]);
    }
    annotated
}

fn tag_close(text: &str, from: usize) -> isize {
    let bytes = text.as_bytes();
    let mut state = 0;
    let mut at = from;
    while at < bytes.len() {
        let byte = bytes[at];
        if state == 3 {
            if byte == b'"' || byte == b'\'' {
                let Some(close) = find_from(text, at + 1, if byte == b'"' { "\"" } else { "'" }) else {
                    return -1;
                };
                at = close + 1;
                state = 5;
                continue;
            }
            if html_space(byte) {
                at += 1;
                continue;
            }
            if byte == b'>' {
                return (at + 1) as isize;
            }
            state = 4;
            at += 1;
            continue;
        }
        if byte == b'>' {
            return (at + 1) as isize;
        }
        if html_space(byte) {
            state = if state == 1 || state == 2 { 2 } else { 0 };
        } else if byte == b'/' && state != 4 {
            state = 0;
        } else if byte == b'=' && (state == 1 || state == 2) {
            state = 3;
        } else {
            state = if state == 4 { 4 } else { 1 };
        }
        at += 1;
    }
    -1
}

fn hljs_block_valid(block: &str, annotated: usize) -> bool {
    block.starts_with('\n') && open_tag(block, 1, "<script>") > 0 && block.ends_with("</script>\n") && !block.contains(HLJS_BEGIN) && script_run(block) == annotated as isize
}

fn mermaid_block_valid(block: &str, annotated: usize) -> bool {
    let style = if block.starts_with('\n') { open_tag(block, 1, "<style>") } else { 0 };
    if style == 0 || !block.ends_with("</script>\n") || block.contains(MERMAID_BEGIN) {
        return false;
    }
    let start = 1 + style;
    let Some((data, after)) = end_tag(&block[start..], "style") else {
        return false;
    };
    if find_from(block, start, "<") != Some(start + data) {
        return false;
    }
    let mut count = usize::from(style > 7);
    let mut rest = trim_html(&block[start + after..]);
    if let Some((len, marked)) = mermaid_loader(rest, 0) {
        if !rest[len..].starts_with("</script>") {
            return false;
        }
        count += usize::from(marked);
        rest = &rest[len + 9..];
    }
    let scripts = script_run(rest);
    scripts >= 0 && scripts as usize + count == annotated
}

struct BlockShape {
    begin: &'static str,
    end: &'static str,
    digits_max: usize,
    max_span: usize,
    open_tags: usize,
    validate: fn(&str, usize) -> bool,
}

const MERMAID_SHAPE: BlockShape = BlockShape { begin: MERMAID_BEGIN, end: MERMAID_END, digits_max: 8, max_span: 8_388_608, open_tags: 3, validate: mermaid_block_valid };
const HLJS_SHAPE: BlockShape = BlockShape { begin: HLJS_BEGIN, end: HLJS_END, digits_max: 8, max_span: 4_194_304, open_tags: 2, validate: hljs_block_valid };

fn strip_sized_blocks(text: &str, shape: &BlockShape) -> String {
    let mut ranges = Vec::new();
    let mut begin = text.find(shape.begin);
    while let Some(start) = begin {
        let digits_start = start + shape.begin.len();
        let next = find_from(text, digits_start, shape.begin);
        let digits_end = digits_start + text.as_bytes()[digits_start..].iter().take(shape.digits_max).take_while(|b| b.is_ascii_digit()).count();
        if digits_end > digits_start && text[digits_end..].starts_with("-->") {
            let length: usize = text[digits_start..digits_end].parse().unwrap_or(usize::MAX);
            let body_start = digits_end + 3;
            if length < shape.max_span {
                let mut opens = 0;
                let mut close = advance_units(text, body_start, length);
                while opens <= shape.open_tags && !close.is_some_and(|at| text[at..].starts_with(shape.end)) {
                    opens += 1;
                    close = advance_units(text, body_start, length + opens * 27);
                }
                if let (true, Some(close)) = (opens <= shape.open_tags, close) {
                    if next.is_none_or(|next| next > close) && (shape.validate)(&text[body_start..close], opens) {
                        let mut end = close + shape.end.len();
                        if byte_at(text, end) == Some(b'\n') {
                            end += 1;
                        }
                        let from = if start > 0 && byte_at(text, start - 1) == Some(b'\n') { start - 1 } else { start };
                        ranges.push((from, end));
                    }
                }
            }
        }
        begin = next;
    }
    cut(text, &ranges)
}

fn strip_chart_blocks(text: &str) -> String {
    let mut ranges = Vec::new();
    let mut begin = text.find(CHART_BEGIN);
    let mut end: Option<usize> = None;
    while let Some(start) = begin {
        let inner = start + CHART_BEGIN.len();
        if end.is_none_or(|end| end < inner) {
            end = find_from(text, inner, CHART_END);
            if end.is_none() {
                break;
            }
        }
        let close = end.unwrap_or(0);
        let next = find_from(text, inner, CHART_BEGIN);
        if next.is_none_or(|next| next > close) && script_run(&text[inner..close]) >= 0 {
            ranges.push((start, close + CHART_END.len()));
        }
        begin = next;
    }
    cut(text, &ranges)
}

fn preamble(text: &str) -> bool {
    text.starts_with(PREAMBLE) && matches!(byte_at(text, PREAMBLE.len()), Some(b',' | b'}'))
}

fn leading_base(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    if !text.starts_with("<base") {
        return None;
    }
    let mut at = 5;
    let spaces = bytes[at..].iter().take_while(|&&b| html_space(b)).count();
    if spaces == 0 {
        return None;
    }
    at += spaces;
    if !text[at..].starts_with("href=\"/_f/") {
        return None;
    }
    at += "href=\"/_f/".len();
    at += bytes[at..].iter().take_while(|&&b| b != b'"' && b != b'>').count();
    if byte_at(text, at) != Some(b'"') {
        return None;
    }
    at += 1;
    let close = |from: usize| {
        let mut at = from + bytes[from..].iter().take_while(|&&b| html_space(b)).count();
        if byte_at(text, at) == Some(b'/') {
            at += 1;
        }
        (byte_at(text, at) == Some(b'>')).then_some(at + 1)
    };
    let annotation = data_id(text, at);
    if annotation != 0 {
        if let Some(end) = close(at + annotation) {
            return Some(end);
        }
    }
    close(at)
}

fn runtime_scripts(text: &str) -> bool {
    let mut rest = trim_html(text);
    let based = match leading_base(rest) {
        Some(len) => {
            rest = trim_html(&rest[len..]);
            true
        }
        None => {
            if rest.is_empty() {
                return false;
            }
            false
        }
    };
    let mut seen = based;
    while !rest.is_empty() {
        if !(rest.starts_with("<script") && byte_at(rest, 7).is_some_and(tag_end)) {
            return false;
        }
        let close = tag_close(rest, 7);
        if close < 0 {
            return false;
        }
        let close = close as usize;
        let body = &rest[close..];
        if !seen && (open_tag(rest, 0, "<script>") != close || !preamble(body)) {
            return false;
        }
        seen = true;
        let Some(end) = script_close(body) else {
            return false;
        };
        rest = trim_html(&body[end..]);
    }
    true
}

fn runtime_head(text: &str) -> bool {
    let trimmed = trim_html(text);
    if trimmed.starts_with("<head>") && trimmed.ends_with("</head>") && trimmed.len() >= 13 {
        return runtime_scripts(&trimmed[6..trimmed.len() - 7]);
    }
    runtime_scripts(trimmed)
}

pub(super) fn strip_frame_runtime(page: &[u8]) -> Option<Vec<u8>> {
    let find = |haystack: &[u8], needle: &[u8], from: usize| haystack.get(from..)?.windows(needle.len()).position(|window| window == needle).map(|at| at + from);
    let mut start = find(page, FRAME_BEGIN.as_bytes(), 0);
    while let Some(at) = start {
        if at >= FRAME_RUNTIME_SCAN {
            break;
        }
        let inner = at + FRAME_BEGIN.len();
        let limit = (at + FRAME_RUNTIME_SPAN + FRAME_END.len()).min(page.len());
        let close = find(&page[..limit], FRAME_END.as_bytes(), inner);
        if let Some(close) = close {
            if runtime_head(&String::from_utf8_lossy(&page[inner..close])) {
                let mut out = page[..at].to_vec();
                out.extend_from_slice(&page[close + FRAME_END.len()..]);
                return Some(out);
            }
        }
        start = find(page, FRAME_BEGIN.as_bytes(), inner);
    }
    None
}

type TagTest = fn(&str, usize) -> bool;

fn is_body_tag(text: &str, at: usize) -> bool {
    starts_with_ci(text, at, "<body") && byte_at(text, at + 5).is_some_and(tag_end)
}

fn is_meta_or_wbr(text: &str, at: usize) -> bool {
    (starts_with_ci(text, at, "<meta") && byte_at(text, at + 5).is_some_and(tag_end)) || (starts_with_ci(text, at, "<wbr") && byte_at(text, at + 4).is_some_and(tag_end))
}

const RAW_TEXT: &[&str] = &["plaintext", "noscript", "noframes", "textarea", "noembed", "script", "iframe", "style", "title", "xmp"];

fn scan_tags(text: &str, test: TagTest, from: usize) -> isize {
    let mut at = from;
    loop {
        let Some(open) = find_from(text, at, "<") else {
            return -1;
        };
        at = open;
        if text[at..].starts_with("<!--") {
            let end = if text[at + 4..].starts_with('>') {
                Some(at + 5)
            } else if text[at + 4..].starts_with("->") {
                Some(at + 6)
            } else {
                let mut dash = find_from(text, at + 4, "--");
                loop {
                    match dash {
                        None => break None,
                        Some(d) if text[d + 2..].starts_with('>') => break Some(d + 3),
                        Some(d) if text[d + 2..].starts_with("!>") => break Some(d + 4),
                        Some(d) => dash = find_from(text, d + 1, "--"),
                    }
                }
            };
            match end {
                Some(end) => at = end,
                None => return -1,
            }
            continue;
        }
        let raw = RAW_TEXT.iter().find(|name| starts_with_ci(text, at + 1, name) && byte_at(text, at + 1 + name.len()).is_some_and(tag_end));
        if let Some(name) = raw {
            let open_end = if *name == "plaintext" { -1 } else { tag_close(text, at + 1 + name.len()) };
            if open_end < 0 {
                return -1;
            }
            let open_end = open_end as usize;
            let pattern = format!("</{name}");
            let mut search = open_end;
            let close = loop {
                match find_ci(text, search, &pattern) {
                    Some(found) if byte_at(text, found + pattern.len()).is_some_and(tag_end) => break Some(found),
                    Some(found) => search = found + 1,
                    None => break None,
                }
            };
            let Some(close) = close else {
                return -1;
            };
            let after = tag_close(text, close + pattern.len());
            if after < 0 || (*name == "script" && double_escaped(&text[open_end..close])) {
                return -1;
            }
            at = after as usize;
        } else if test(text, at) {
            return at as isize;
        } else if byte_at(text, at + 1).is_some_and(|b| b.is_ascii_alphabetic()) || (byte_at(text, at + 1) == Some(b'/') && byte_at(text, at + 2).is_some_and(|b| b.is_ascii_alphabetic())) {
            let Some(name_end) = text.as_bytes()[at + 2..].iter().position(|&b| tag_end(b)).map(|p| p + at + 2) else {
                return -1;
            };
            let close = tag_close(text, name_end);
            if close < 0 {
                return -1;
            }
            at = close as usize;
        } else if matches!(byte_at(text, at + 1), Some(b'?' | b'!')) || (byte_at(text, at + 1) == Some(b'/') && byte_at(text, at + 2) != Some(b'>')) {
            let Some(close) = find_from(text, at + 2, ">") else {
                return -1;
            };
            at = close + 1;
        } else {
            at += 1;
        }
    }
}

fn strip_markers(text: &str) -> String {
    static RUNTIME_ATTR: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r#"[\t\n\x0B\x0C\r \u{a0}\u{1680}\u{2000}-\u{200a}\u{2028}\u{2029}\u{202f}\u{205f}\u{3000}\u{feff}][dD][aA][tT][aA]-[fF][rR][aA][mM][eE]-[rR][uU][nN][tT][iI][mM][eE]="[^">]*""#).unwrap()
    });
    let mut out = String::with_capacity(text.len());
    let mut at = 0;
    let mut from = 0;
    while let Some(start) = find_ci(text, from, "<base") {
        if let Some(end) = base_tag_end(text, start + 5) {
            out.push_str(&text[at..start]);
            at = if byte_at(text, end) == Some(b'\n') { end + 1 } else { end };
            from = at;
        } else {
            from = start + 1;
        }
    }
    out.push_str(&text[at..]);
    RUNTIME_ATTR.replace_all(&out, "").into_owned()
}

fn base_tag_end(text: &str, from: usize) -> Option<usize> {
    let rest = &text[from..];
    let spaced = rest.trim_start_matches(js_space);
    if spaced.len() == rest.len() {
        return None;
    }
    let mut at = from + rest.len() - spaced.len();
    if !starts_with_ci(text, at, "href=\"/_f/") {
        return None;
    }
    at += "href=\"/_f/".len();
    at += text[at..].find(['"', '>'])?;
    if byte_at(text, at) != Some(b'"') {
        return None;
    }
    at += 1;
    let close = |from: usize| {
        let rest = &text[from..];
        let mut at = from + rest.len() - rest.trim_start_matches(js_space).len();
        if byte_at(text, at) == Some(b'/') {
            at += 1;
        }
        (byte_at(text, at) == Some(b'>')).then_some(at + 1)
    };
    let annotation = data_id_ci(text, at);
    if annotation != 0 {
        if let Some(end) = close(at + annotation) {
            return Some(end);
        }
    }
    close(at)
}

fn data_id_ci(text: &str, at: usize) -> usize {
    if !starts_with_ci(text, at, " data-id=\"") {
        return 0;
    }
    let start = at + 10;
    let Some(id) = text.as_bytes().get(start..start + 16) else {
        return 0;
    };
    let valid = id[0] != b'-' && id.iter().all(|&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-') && !id.windows(2).any(|pair| pair == b"--");
    if valid && byte_at(text, start + 16) == Some(b'"') { 27 } else { 0 }
}

fn strip_serve_pass(text: &str) -> String {
    let body = scan_tags(text, is_body_tag, 0);
    let body = if body < 0 { usize::MAX } else { body as usize };
    let mut ranges = Vec::new();
    let mut removed_units = 0;
    let mut close: Option<usize> = None;
    let mut begin = text.find(FRAME_BEGIN);
    while let Some(start) = begin {
        if start >= body || utf16_len(&text[..start]) - removed_units >= FRAME_RUNTIME_SCAN {
            break;
        }
        let inner = start + FRAME_BEGIN.len();
        if close.is_none_or(|close| close < inner) {
            close = find_from(text, inner, FRAME_END);
            if close.is_none() {
                break;
            }
        }
        let end = close.unwrap_or(0);
        let next = find_from(text, inner, FRAME_BEGIN);
        if next.is_none_or(|next| next > end) && utf16_len(&text[start..end]) < FRAME_RUNTIME_SPAN && runtime_head(&text[inner..end]) {
            let mut stop = end + FRAME_END.len();
            if byte_at(text, stop) == Some(b'\n') {
                stop += 1;
            }
            ranges.push((start, stop));
            removed_units += utf16_len(&text[start..stop]);
        }
        begin = next;
    }
    let stripped = cut(text, &ranges);
    let stripped = strip_sized_blocks(&stripped, &MERMAID_SHAPE);
    let stripped = strip_sized_blocks(&stripped, &HLJS_SHAPE);
    strip_markers(&stripped)
}

#[derive(Clone, Copy)]
enum Unsettled {
    Blocks,
    Author,
    Levels,
}

fn unsettled_message(kind: Unsettled) -> String {
    match kind {
        Unsettled::Blocks => "This page carries `<!-- frame-runtime -->` serve-marker blocks or `data-frame-runtime` attributes nested so that removing one keeps exposing another \u{2014} nothing a genuine page or a fetched artifact contains. Delete those comment blocks and attributes from the source and publish again.".into(),
        Unsettled::Author => "This page carries runtime-marker comment blocks (`<!-- frame-runtime -->…<!-- /frame-runtime -->`, `<!-- chart-runtime -->…<!-- /chart-runtime -->`, `<!--claude-mermaid-runtime-begin…`, `<!--claude-hljs-runtime-begin…`), `data-frame-runtime` attributes, `<base href=\"/_f/…\">` tags, or repeated artifact skeletons (`<!doctype html><html><head>…` wrapped around the page again and again) nested so that removing one keeps exposing another \u{2014} nothing a genuine page or a fetched artifact contains. Delete every such comment block, attribute, tag, and repeated outer skeleton from the source, keep the innermost document, and publish again.".into(),
        Unsettled::Levels => format!("This page is a published artifact page wrapped inside more than {UNWRAP_LEVELS} nested copies of the artifact skeleton (`<!doctype html><html><head><!-- frame-runtime -->…` repeated) \u{2014} nothing a genuine page contains. Publish the innermost document on its own: delete the repeated outer skeletons from the source and publish again."),
    }
}

struct Budget {
    spent: usize,
    cap: usize,
    kind: Unsettled,
}

impl Budget {
    fn spend(&mut self) -> Result<(), String> {
        if self.spent == self.cap {
            return Err(unsettled_message(self.kind));
        }
        self.spent += 1;
        Ok(())
    }
}

fn settle(mut text: String, pass: &dyn Fn(&str) -> String, budget: &mut Budget) -> Result<String, String> {
    loop {
        budget.spend()?;
        let next = pass(&text);
        if next == text {
            return Ok(next);
        }
        text = next;
    }
}

pub(super) fn strip_served_markers(page: &str) -> Result<String, String> {
    settle(page.to_string(), &strip_serve_pass, &mut Budget { spent: 0, cap: 64, kind: Unsettled::Blocks })
}

const DOCTYPE: &str = "<!doctype html>";
const SKELETON_OPEN: &str = "<!doctype html><html";
const META_COVER: &str = "<meta charset=utf8><meta name=viewport content=\"width=device-width,initial-scale=1,viewport-fit=cover\">";
const META_PLAIN: &str = "<meta charset=utf8><meta name=viewport content=\"width=device-width,initial-scale=1\">";
const RESET: &str = "body{margin:0;padding:0;font:14px -apple-system,BlinkMacSystemFont,sans-serif;background:#fff;color:#000}img{max-width:100%}[hidden]:not([hidden=until-found i]){display:none!important}</style>";
const HEAD_CLOSE: &str = "</head><body>\n";
const BODY_CLOSE: &str = "\n</body></html>";
const UNWRAP_LEVELS: usize = 64;

fn valid_lang(lang: &str) -> bool {
    static LANG: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z]{2,3}(-[A-Za-z0-9]{1,8})*$").unwrap());
    utf16_len(lang) <= 35 && LANG.is_match(lang)
}

fn fit_cover(content: &str) -> bool {
    static PAIR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"([^\t\n\x0c\r =,]+)[^=,]*[\t\n\x0c\r =]*([^\t\n\x0c\r =,]*)").unwrap());
    let mut fit = String::new();
    for pair in PAIR.captures_iter(content) {
        if pair[1].to_lowercase() == "viewport-fit" {
            fit = pair[2].to_lowercase();
        }
    }
    fit == "cover"
}

fn tag_attrs(text: &str, from: usize, close: usize) -> HashMap<String, String> {
    let bytes = text.as_bytes();
    let mut attrs = HashMap::new();
    let end = close.saturating_sub(1);
    let mut at = from;
    loop {
        while at < end && matches!(bytes[at], b'\t' | b'\n' | b'\x0c' | b'\r' | b' ' | b'/') {
            at += 1;
        }
        if at >= end {
            return attrs;
        }
        let name_start = at;
        at += 1;
        while at < end && !matches!(bytes[at], b'\t' | b'\n' | b'\x0c' | b'\r' | b' ' | b'/' | b'=' | b'>') {
            at += 1;
        }
        while !text.is_char_boundary(at) {
            at += 1;
        }
        let name = text[name_start..at].to_lowercase();
        while at < end && html_space(bytes[at]) {
            at += 1;
        }
        let mut value = String::new();
        if at < end && bytes[at] == b'=' {
            at += 1;
            while at < end && html_space(bytes[at]) {
                at += 1;
            }
            if at < end && (bytes[at] == b'"' || bytes[at] == b'\'') {
                let quote = if bytes[at] == b'"' { "\"" } else { "'" };
                match find_from(text, at + 1, quote) {
                    Some(close) if close < end => {
                        value = text[at + 1..close].to_string();
                        at = close + 1;
                    }
                    _ => return attrs,
                }
            } else {
                let value_start = at;
                while at < end && !matches!(bytes[at], b'\t' | b'\n' | b'\x0c' | b'\r' | b' ' | b'>') {
                    at += 1;
                }
                while !text.is_char_boundary(at) {
                    at += 1;
                }
                value = text[value_start..at].to_string();
            }
        }
        attrs.entry(name).or_insert(value);
    }
}

fn wants_cover(page: &str, fallback: bool) -> bool {
    if !has_meta_tag(page) {
        return fallback;
    }
    let scan = format!("{page}<wbr>");
    let mut viewport: Option<String> = None;
    let mut resume = 0;
    let mut at = scan_tags(&scan, is_meta_or_wbr, 0);
    while at >= 0 && (at as usize) < page.len() {
        let start = at as usize;
        let name_len = if matches!(byte_at(&scan, start + 1), Some(b'm' | b'M')) { 5 } else { 4 };
        let close = tag_close(&scan, start + name_len);
        if close < 0 || close as usize > page.len() {
            at = -1;
            break;
        }
        if name_len == 5 {
            let attrs = tag_attrs(&scan, start + name_len, close as usize);
            if attrs.get("name").is_some_and(|name| name.to_lowercase() == "viewport") {
                viewport = Some(attrs.get("content").cloned().unwrap_or_default());
            }
        }
        resume = close as usize;
        at = scan_tags(&scan, is_meta_or_wbr, close as usize);
    }
    if at < 0 && !viewport.as_deref().is_some_and(fit_cover) {
        let mut from = resume;
        while let Some(found) = find_ci(page, from, "<meta") {
            from = found + 1;
            if !byte_at(page, found + 5).is_some_and(|b| html_space(b) || b == b'/') {
                continue;
            }
            let window = &page[found..window_end(page, found, 1024)];
            let close = if window.contains('>') { tag_close(window, 5) } else { -1 };
            if close < 0 {
                continue;
            }
            let attrs = tag_attrs(window, 5, close as usize);
            if attrs.get("name").is_some_and(|name| name.to_lowercase() == "viewport") {
                let content = attrs.get("content").cloned().unwrap_or_default();
                if fit_cover(&content) {
                    return true;
                }
                viewport = Some(content);
            }
        }
    }
    match viewport {
        None => fallback,
        Some(content) => fit_cover(&content),
    }
}

fn has_meta_tag(page: &str) -> bool {
    let mut from = 0;
    while let Some(found) = find_ci(page, from, "<meta") {
        if byte_at(page, found + 5).is_some_and(tag_end) {
            return true;
        }
        from = found + 1;
    }
    false
}

pub(super) fn skeleton(body: &str, lang: Option<&str>, cover: Option<bool>) -> String {
    let lang = lang.filter(|lang| valid_lang(lang)).map(|lang| format!(" lang=\"{lang}\"")).unwrap_or_default();
    let head = if wants_cover(body, cover.unwrap_or(true)) {
        format!("{META_COVER}<style>:root{{color-scheme:light;box-sizing:border-box;padding-top:env(safe-area-inset-top,0px);padding-bottom:env(safe-area-inset-bottom,0px)}}html{{scroll-padding-top:env(safe-area-inset-top,0px)}}{RESET}")
    } else {
        format!("{META_PLAIN}<style>:root{{color-scheme:light}}{RESET}")
    };
    format!("{SKELETON_OPEN}{lang}><head>{head}{HEAD_CLOSE}{body}{BODY_CLOSE}")
}

fn skeleton_start(text: &str) -> bool {
    starts_with_ci(text, 0, DOCTYPE) && text[DOCTYPE.len()..].starts_with("<html")
}

fn lone_comment(text: &str) -> bool {
    let trimmed = text.trim_end_matches(js_space);
    if !trimmed.starts_with("<!--") || !trimmed.ends_with("-->") || utf16_len(trimmed) < 7 {
        return false;
    }
    let inner = &trimmed[4..trimmed.len() - 3];
    !inner.starts_with('>') && !inner.starts_with("->") && !inner.contains("-->") && !inner.contains("--!>") && !inner.contains("<!--") && !inner.ends_with("<!-")
}

fn body_end(text: &str, from: usize) -> Option<(usize, bool)> {
    let mut comments = false;
    let mut end = text.len();
    let mut html_seen = false;
    loop {
        while end > from && html_space(text.as_bytes()[end - 1]) {
            end -= 1;
        }
        if text[..end].ends_with("-->") {
            let open = last_index_of(text, "<!--", end as isize - 7)?;
            if open < from || !lone_comment(&text[open..end]) {
                return None;
            }
            comments = true;
            end = open;
        } else if !html_seen && end - from >= 7 && text[..end].ends_with("</html>") {
            html_seen = true;
            end -= 7;
        } else if html_seen && end - from >= 7 && text[..end].ends_with("</body>") {
            let body = end - 7;
            if comments {
                if let Some(open) = last_index_of(text, "<!--", body as isize) {
                    if open >= from && last_index_of(text, "-->", body as isize).is_none_or(|close| close < open + 4) {
                        return None;
                    }
                }
            }
            return Some((body, comments));
        } else {
            return None;
        }
    }
}

struct Unwrapped {
    body: String,
    lang: Option<String>,
    cover: bool,
}

fn own_skeleton(page: &str) -> Option<Unwrapped> {
    if !skeleton_start(page) {
        return None;
    }
    let page: std::borrow::Cow<str> = if page.starts_with(DOCTYPE) { page.into() } else { format!("{DOCTYPE}{}", &page[DOCTYPE.len()..]).into() };
    let page = page.as_ref();
    let after_html = SKELETON_OPEN.len();
    if !byte_at(page, after_html).is_some_and(|b| html_space(b) || b == b'>') {
        return None;
    }
    let html_close = find_from(page, after_html, ">")?;
    let group = &page[after_html..html_close];
    if !page[html_close + 1..].starts_with("<head") || !byte_at(page, html_close + 6).is_some_and(|b| html_space(b) || b == b'>') {
        return None;
    }
    let head_open_end = find_from(page, html_close + 6, ">")? + 1;
    let head_start = SKELETON_OPEN.len() + group.len() + 1;
    if tag_close(page, SKELETON_OPEN.len()) != head_start as isize || tag_close(page, head_start + 5) != head_open_end as isize {
        return None;
    }
    let head_close = find_from(page, head_open_end, "</head><body")?;
    let head = &page[head_open_end..head_close];
    let (viewport_tag, style) = head_metas(head)?;
    if find_ci(style, 0, "</style").is_some() {
        return None;
    }
    let mut at = head_open_end;
    for tag in ["<meta", "<meta", "<style"] {
        let close = find_from(page, at + tag.len(), ">")? + 1;
        if !page[at..].starts_with(tag) || tag_close(page, at + tag.len()) != close as isize {
            return None;
        }
        at = close;
    }
    let body_open = head_close + 12;
    let body_close = tag_close(page, body_open);
    if body_close < 0 {
        return None;
    }
    let body_close = body_close as usize;
    let attrs = &page[body_open..body_close - 1];
    if !(attrs.is_empty() || (html_space(attrs.as_bytes()[0]) && !attrs.contains('>'))) {
        return None;
    }
    let mut start = body_close;
    if byte_at(page, start) == Some(b'\n') {
        start += 1;
    }
    let (mut end, _) = body_end(page, start)?;
    if end > start && byte_at(page, end - 1) == Some(b'\n') {
        end -= 1;
    }
    static LANG_ATTR: LazyLock<Regex> = LazyLock::new(|| Regex::new(r#"[\t\n\x0c\r ]lang="([^"]*)""#).unwrap());
    let lang = LANG_ATTR.captures(group).map(|caps| caps[1].to_string()).filter(|lang| valid_lang(lang));
    let viewport_attrs = tag_attrs(viewport_tag, 5, viewport_tag.len());
    Some(Unwrapped { body: page[start..end].to_string(), lang, cover: fit_cover(viewport_attrs.get("content").map_or("", String::as_str)) })
}

fn head_metas(head: &str) -> Option<(&str, &str)> {
    let meta = |at: usize, attr: &str, value: &str| -> Option<usize> {
        if !head[at..].starts_with("<meta") {
            return None;
        }
        let mut cursor = at + 5;
        let spaces = head.as_bytes()[cursor..].iter().take_while(|&&b| html_space(b)).count();
        if spaces == 0 {
            return None;
        }
        cursor += spaces;
        if !head[cursor..].starts_with(attr) {
            return None;
        }
        cursor += attr.len();
        if byte_at(head, cursor) == Some(b'"') {
            cursor += 1;
        }
        if !head[cursor..].starts_with(value) {
            return None;
        }
        cursor += value.len();
        if !byte_at(head, cursor).is_some_and(|b| html_space(b) || b == b'>' || b == b'"') {
            return None;
        }
        find_from(head, cursor, ">").map(|close| close + 1)
    };
    let charset_end = meta(0, "charset=", "utf8")?;
    let viewport_end = meta(charset_end, "name=", "viewport")?;
    let rest = &head[viewport_end..];
    if !rest.starts_with("<style") {
        return None;
    }
    let style_open = match byte_at(rest, 6) {
        Some(b'>') => 7,
        Some(b) if html_space(b) => find_from(rest, 6, ">")? + 1,
        _ => return None,
    };
    if !rest.ends_with("</style>") || rest.len() < style_open + 8 {
        return None;
    }
    Some((&head[charset_end..viewport_end], &rest[style_open..rest.len() - 8]))
}

fn served_skeleton(page: &str) -> Option<Unwrapped> {
    if !skeleton_start(page) {
        return None;
    }
    let mut at = SKELETON_OPEN.len();
    let mut lang = None;
    if page[at..].starts_with(" lang=\"") {
        at += 7;
        let close = find_from(page, at, "\"")?;
        if !valid_lang(&page[at..close]) {
            return None;
        }
        lang = Some(page[at..close].to_string());
        at = close + 1;
    }
    let head_open = format!("><head>{FRAME_BEGIN}");
    if !page[at..].starts_with(&head_open) {
        return None;
    }
    at += head_open.len();
    let span_start = at;
    let mut scripts = 0;
    while scripts < 2 && page[at..].starts_with("<script>") {
        at += 8;
        let close = find_from(page, at, "</script>")?;
        if utf16_len(&page[span_start..close]) > FRAME_RUNTIME_SPAN {
            return None;
        }
        let script = &page[at..close];
        if script.is_empty() || script.contains("<!--") || find_ci(script, 0, "</script").is_some() {
            return None;
        }
        at = close + 9;
        scripts += 1;
    }
    if scripts == 0 || !page[at..].starts_with(FRAME_END) {
        return None;
    }
    at += FRAME_END.len();
    let cover = page[at..].starts_with(META_COVER);
    if cover {
        at += META_COVER.len();
    } else if page[at..].starts_with(META_PLAIN) {
        at += META_PLAIN.len();
    } else {
        return None;
    }
    if !page[at..].starts_with("<style>") {
        return None;
    }
    at += 7;
    let style_close = find_from(page, at, "</style>")?;
    if page[at..style_close].contains('<') {
        return None;
    }
    at = style_close + 8;
    if !page[at..].starts_with(HEAD_CLOSE) {
        return None;
    }
    at += HEAD_CLOSE.len();
    if page.len() - at < BODY_CLOSE.len() || !page.ends_with(BODY_CLOSE) {
        return None;
    }
    Some(Unwrapped { body: page[at..page.len() - BODY_CLOSE.len()].to_string(), lang, cover })
}

fn served_runtime_left(page: &str) -> bool {
    skeleton_start(page) && page.find(FRAME_BEGIN).is_some_and(|at| utf16_len(&page[..at]) < FRAME_RUNTIME_SCAN)
}

fn author_pass(text: &str) -> String {
    strip_chart_blocks(&strip_serve_pass(text))
}

struct Prepared {
    body: String,
    lang: Option<String>,
    cover: Option<bool>,
}

fn unwrap_markers(page: &str) -> Result<Prepared, String> {
    let mut budget = Budget { spent: 0, cap: 96, kind: Unsettled::Author };
    let body = settle(page.to_string(), &author_pass, &mut budget)?;
    let Some(own) = own_skeleton(&body) else {
        return Ok(Prepared { body, lang: None, cover: None });
    };
    let (mut text, mut lang, mut cover) = (own.body, own.lang, own.cover);
    let mut levels = 0;
    loop {
        budget.spend()?;
        if let Some(served) = served_skeleton(&text) {
            if levels == UNWRAP_LEVELS {
                return Err(unsettled_message(Unsettled::Levels));
            }
            text = served.body;
            lang = served.lang.or(lang);
            cover = served.cover;
            levels += 1;
            continue;
        }
        let next = settle(text.clone(), &author_pass, &mut budget)?;
        if next == text {
            break;
        }
        text = next;
    }
    Ok(Prepared { body: text, lang, cover: Some(cover) })
}

pub(super) fn unwrap_page(page: &str) -> Result<String, String> {
    unwrap_markers(page).map(|prepared| prepared.body)
}

pub(super) fn round_tripped(page: &str) -> bool {
    let Ok(stripped) = strip_served_markers(page) else {
        return false;
    };
    own_skeleton(&stripped).is_some_and(|own| served_runtime_left(&own.body))
}

fn uses_highlight(page: &str) -> bool {
    static LANGUAGE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"language-([A-Za-z0-9_.+#-]+)").unwrap());
    let lower = page.to_lowercase();
    let mut at = 0;
    loop {
        let Some(found) = find_from(&lower, at, "<code") else {
            return false;
        };
        let Some(next) = byte_at(&lower, found + 5) else {
            return false;
        };
        if !tag_end(next) {
            at = found + 5;
            continue;
        }
        let limit = window_end(&lower, found, 4096);
        let close = find_from(&lower[..limit], found + 5, ">").unwrap_or(limit);
        if LANGUAGE.captures_iter(&lower[found + 5..close]).any(|caps| HLJS_LANGUAGES.contains(&caps[1])) {
            return true;
        }
        at = close;
    }
}

fn uses_mermaid(page: &str) -> bool {
    let lower = page.to_lowercase();
    let mut at = 0;
    loop {
        let Some(found) = find_from(&lower, at, "<pre") else {
            return false;
        };
        let Some(next) = byte_at(&lower, found + 4) else {
            return false;
        };
        if !tag_end(next) {
            at = found + 4;
            continue;
        }
        let limit = window_end(&lower, found, 4096);
        let (close, closed) = match find_from(&lower[..limit], found + 4, ">") {
            Some(close) => (close, true),
            None => (limit, false),
        };
        if mermaid_class(&lower[found + 4..close]) {
            return true;
        }
        at = if closed { close + 1 } else { close };
    }
}

fn mermaid_class(attrs: &str) -> bool {
    let bytes = attrs.as_bytes();
    let mut at = 0;
    while at < bytes.len() {
        let Some(found) = find_from(attrs, at, "class") else {
            return false;
        };
        if !(found > 0 && html_space(bytes[found - 1])) {
            at = found + 5;
            continue;
        }
        let skip = |from: usize| from + attrs[from..].len() - attrs[from..].trim_start_matches(js_space).len();
        let mut cursor = skip(found + 5);
        if byte_at(attrs, cursor) != Some(b'=') {
            at = found + 5;
            continue;
        }
        cursor = skip(cursor + 1);
        let value = match byte_at(attrs, cursor) {
            Some(quote @ (b'"' | b'\'')) => match find_from(attrs, cursor + 1, if quote == b'"' { "\"" } else { "'" }) {
                Some(close) => &attrs[cursor + 1..close],
                None => return false,
            },
            _ => {
                let rest = &attrs[cursor..];
                let end = rest.find(|ch: char| js_space(ch) || ch == '>').unwrap_or(rest.len());
                &rest[..end]
            }
        };
        if value.split(js_space).any(|class| class == "mermaid") {
            return true;
        }
        at = found + 5;
    }
    false
}

fn chart_runtime_on() -> bool {
    crate::config::growthbook_feature("tengu_pewter_canteen") != Some(serde_json::Value::Bool(true))
}

fn chart_block() -> Option<String> {
    let chart_bundle = CHART_BUNDLE.text();
    if bundle_unsafe(chart_bundle).is_some() || bundle_unsafe(CHART_INIT).is_some() {
        return None;
    }
    let scripts = format!("\n<script>{chart_bundle}</script>\n<script>{CHART_INIT}</script>\n");
    (script_run(&scripts) >= 0).then(|| format!("{CHART_BEGIN}{scripts}{CHART_END}"))
}

fn mermaid_block() -> Option<String> {
    if bundle_unsafe(MERMAID_INIT).is_some() {
        return None;
    }
    let block = format!("\n{MERMAID_STYLE}\n{MERMAID_LOADER}</script>\n<script>{MERMAID_INIT}</script>\n");
    mermaid_block_valid(&block, 0).then(|| format!("\n{MERMAID_BEGIN}{}-->{block}{MERMAID_END}\n", utf16_len(&block)))
}

fn hljs_block() -> Option<&'static str> {
    static BLOCK: LazyLock<Option<String>> = LazyLock::new(|| {
        let hljs_bundle = HLJS_BUNDLE.decode();
        if bundle_unsafe(&hljs_bundle).is_some() || bundle_unsafe(HLJS_INIT).is_some() {
            return None;
        }
        let block = format!("\n<script>{hljs_bundle}</script>\n<script>{HLJS_INIT}</script>\n");
        let length = utf16_len(&block);
        if length >= HLJS_SHAPE.max_span || !hljs_block_valid(&block, 0) {
            return None;
        }
        Some(format!("\n{HLJS_BEGIN}{length}-->{block}{HLJS_END}\n"))
    });
    BLOCK.as_deref()
}

struct InsertionScan {
    found: Option<usize>,
    next_state: Option<State>,
    work: usize,
    over: bool,
}

fn raw_text_state(name: &str) -> Option<State> {
    match name {
        "script" => Some(State::ScriptData),
        "style" | "xmp" | "iframe" | "noembed" | "noframes" | "noscript" => Some(State::Rawtext),
        "title" | "textarea" => Some(State::Rcdata),
        "plaintext" => Some(State::Plaintext),
        _ => None,
    }
}

impl Sink for InsertionScan {
    fn token(&mut self, token: Token) {
        match token {
            Token::StartTag(tag) => {
                if let Some(state) = raw_text_state(&tag.name) {
                    self.next_state = Some(state);
                }
                if tag.name != "html" {
                    self.found = None;
                }
            }
            Token::EndTag(tag) => {
                if tag.name != "body" && tag.name != "html" {
                    self.found = None;
                } else if self.found.is_none() {
                    self.found = Some(tag.start);
                }
            }
            Token::Chars(super::html5::tokenizer::CharKind::Whitespace, _) | Token::Comment(..) | Token::Doctype(_) | Token::Eof(_) => {}
            Token::Chars(..) => self.found = None,
        }
    }

    fn next_state(&mut self) -> Option<State> {
        self.next_state.take()
    }

    fn attr_cost(&mut self, cost: usize) -> bool {
        self.work += cost;
        if self.work > 50_000_000 {
            self.over = true;
            return false;
        }
        true
    }
}

fn runtime_insertion_index(page: &str) -> Option<usize> {
    let mut from = 0;
    let closes = loop {
        match find_ci(page, from, "</") {
            Some(found) if starts_with_ci(page, found + 2, "body") && byte_at(page, found + 6).is_some_and(tag_end) => break true,
            Some(found) if starts_with_ci(page, found + 2, "html") && byte_at(page, found + 6).is_some_and(tag_end) => break true,
            Some(found) => from = found + 1,
            None => break false,
        }
    };
    if !closes {
        return Some(page.len());
    }
    let chars: Vec<char> = page.chars().collect();
    let mut scan = InsertionScan { found: None, next_state: None, work: 0, over: false };
    Tokenizer::new(&chars).run(&mut scan);
    if scan.over {
        return None;
    }
    Some(scan.found.map_or(page.len(), |at| html5::char_to_byte(page, at)))
}

struct NestingScan<'a> {
    source: &'a [char],
    open: Vec<String>,
    integration: Vec<bool>,
    foreign: Vec<bool>,
    roots: Vec<String>,
    modes: Vec<u8>,
    selects: usize,
    framesets: usize,
    total_opens: usize,
    foreign_depth: usize,
    integration_depth: usize,
    work: usize,
    root_attrs: HashSet<String>,
    tokens: usize,
    formatting: usize,
    formatting_counts: HashMap<String, usize>,
    exceeded: bool,
    next_state: Option<State>,
}

const NEST_DEPTH: usize = 4096;
const NEST_TOTAL_OPENS: usize = 200_000;
const NEST_WORK: usize = 50_000_000;
const NEST_TOKENS: usize = 200_000;
const NEST_FORMATTING: usize = 1024;
const NEST_LOOKBACK: usize = 64;
const VOID: &[&str] = &["area", "base", "br", "col", "embed", "hr", "img", "input", "link", "meta", "source", "track", "wbr"];
const SVG_INTEGRATION: &[&str] = &["foreignobject", "desc", "title"];
const MATHML_TEXT: &[&str] = &["mi", "mo", "mn", "ms", "mtext"];
const SCOPE: &[&str] = &["applet", "caption", "html", "table", "td", "th", "marquee", "object", "template", "svg", "math", "foreignobject", "desc", "title", "mi", "mo", "mn", "ms", "mtext", "annotation-xml"];
const SPECIAL: &[&str] = &[
    "address", "applet", "area", "article", "aside", "base", "basefont", "bgsound", "blockquote", "body", "br", "button", "caption", "center", "col", "colgroup", "dd", "details", "dir", "div", "dl",
    "dt", "embed", "fieldset", "figcaption", "figure", "footer", "form", "frame", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hgroup", "hr", "html", "iframe", "img", "input",
    "keygen", "li", "link", "listing", "main", "marquee", "menu", "meta", "nav", "noembed", "noframes", "noscript", "object", "ol", "p", "param", "plaintext", "pre", "script", "search", "section",
    "select", "source", "style", "summary", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "title", "tr", "track", "ul", "wbr", "xmp", "foreignobject", "desc", "mi", "mo", "mn",
    "ms", "mtext", "annotation-xml",
];
const BREAKS_FOREIGN: &[&str] = &[
    "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl", "dt", "em", "embed", "font", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i", "img", "li", "listing", "menu",
    "meta", "nobr", "ol", "p", "pre", "ruby", "s", "small", "span", "strong", "strike", "sub", "sup", "table", "tt", "u", "ul", "var",
];
const FORMATTING: &[&str] = &["a", "b", "big", "code", "em", "font", "i", "nobr", "s", "small", "strike", "strong", "tt", "u"];
const CLOSE_LOCAL: &[&str] = &["caption", "col", "colgroup", "frame", "frameset", "head", "tbody", "td", "tfoot", "th", "thead", "tr", "title"];

impl NestingScan<'_> {
    fn stop(&mut self) {
        self.exceeded = true;
    }

    fn break_out(&mut self) {
        while !self.open.is_empty() && self.modes.last() == Some(&b'f') {
            let name = self.open.pop().unwrap_or_default();
            self.foreign.pop();
            if self.integration.pop() == Some(true) && self.integration_depth > 0 {
                self.integration_depth -= 1;
                if self.modes.last() == Some(&b'i') {
                    self.modes.pop();
                }
            }
            if name == "svg" || name == "math" {
                self.foreign_depth = self.foreign_depth.saturating_sub(1);
                self.roots.pop();
                if self.modes.last() == Some(&b'f') {
                    self.modes.pop();
                }
            } else if name == "select" && self.selects > 0 {
                self.selects -= 1;
            } else if name == "frameset" && self.framesets > 0 {
                self.framesets -= 1;
            }
        }
    }

    fn start_tag(&mut self, tag: &super::html5::tokenizer::Tag) {
        self.work += self.open.len() + 1 + self.formatting;
        self.tokens += 1;
        if self.work > NEST_WORK || self.tokens > NEST_TOKENS {
            return self.stop();
        }
        let name = tag.name.as_str();
        let breaks = BREAKS_FOREIGN.contains(&name) && (name != "font" || tag.attrs.iter().any(|attr| matches!(attr.name.to_lowercase().as_str(), "color" | "face" | "size")));
        if self.modes.last() == Some(&b'f') && breaks {
            self.break_out();
        }
        let html = self.modes.is_empty() || self.modes.last() == Some(&b'i');
        if html && (name == "html" || name == "body") {
            let nested = !(self.open.len() <= 2 && self.open.iter().all(|open| open == "html" || open == "head"));
            for attr in &tag.attrs {
                self.root_attrs.insert(format!("{}{}", if name == "html" { "h:" } else { "b:" }, attr.name));
            }
            if nested {
                self.work += 8 * self.root_attrs.len();
                if self.work > NEST_WORK {
                    self.stop();
                }
                return;
            }
        }
        if (self.foreign_depth > 0 && (name == "mglyph" || name == "malignmark"))
            || (!html && self.selects > 0 && (name == "script" || name == "textarea"))
            || (self.modes.last() == Some(&b'f') && (name == "svg" || name == "math") && self.roots.last().map(String::as_str) != Some(name))
        {
            return self.stop();
        }
        let raw = if html { raw_text_state(name) } else { None };
        if raw.is_some() && (self.framesets > 0 || (self.selects > 0 && name != "script")) {
            return self.stop();
        }
        if raw.is_some() {
            self.next_state = raw;
        }
        if VOID.contains(&name) && html {
            return;
        }
        self.total_opens += 1;
        if (name == "svg" || name == "math") && tag.self_closing {
            return;
        }
        if !(tag.self_closing && !html) {
            if FORMATTING.contains(&name) {
                *self.formatting_counts.entry(name.to_string()).or_default() += 1;
                self.formatting += 1;
                if self.formatting > NEST_FORMATTING {
                    return self.stop();
                }
            }
            self.open.push(name.to_string());
            let mut integration = false;
            let in_foreign = self.modes.last() == Some(&b'f');
            if name == "svg" || name == "math" {
                self.foreign_depth += 1;
                self.roots.push(name.to_string());
                self.modes.push(b'f');
            } else if name == "select" {
                self.selects += 1;
            } else if name == "frameset" {
                self.framesets += 1;
            } else if in_foreign {
                match self.roots.last().map(String::as_str) {
                    Some("svg") => integration = SVG_INTEGRATION.contains(&name),
                    Some("math") => {
                        integration = MATHML_TEXT.contains(&name)
                            || (name == "annotation-xml"
                                && tag.attrs.iter().any(|attr| attr.name.to_lowercase() == "encoding" && ["text/html", "application/xhtml+xml"].contains(&attr.value.to_lowercase().as_str())))
                    }
                    _ => {}
                }
                if integration {
                    self.integration_depth += 1;
                    self.modes.push(b'i');
                }
            }
            self.integration.push(integration);
            self.foreign.push(name == "svg" || name == "math" || (in_foreign && !integration));
        }
        if self.open.len() > NEST_DEPTH || self.total_opens > NEST_TOTAL_OPENS {
            self.stop();
        }
    }

    fn end_tag(&mut self, name: &str) {
        self.work += self.open.len() + 1 + self.formatting;
        self.tokens += 1;
        if self.work > NEST_WORK || self.tokens > NEST_TOKENS {
            return self.stop();
        }
        if self.modes.last() == Some(&b'i') && name != "p" && name != "br" && !(self.open.last().map(String::as_str) == Some(name) && self.integration.last() == Some(&true)) {
            for index in (0..self.open.len()).rev() {
                if (self.foreign[index] || self.integration[index]) && self.open[index] == name {
                    return self.stop();
                }
            }
        }
        if name == "body" || name == "html" {
            if name == "html" && self.foreign_depth > 0 {
                for index in (0..self.open.len()).rev() {
                    if self.foreign[index] && self.open[index] == "html" {
                        return self.stop();
                    }
                }
            }
            return;
        }
        if self.selects > 0 && self.modes.last() == Some(&b'f') && (name == "p" || name == "br") {
            return self.stop();
        }
        if self.selects > 0
            && !(self.open.last().map(String::as_str) == Some(name) && (self.foreign.last() == Some(&true) || self.integration.last() == Some(&true)))
            && !matches!(name, "select" | "option" | "optgroup" | "template" | "script")
        {
            return;
        }
        if self.modes.last() == Some(&b'f') && (name == "p" || name == "br") {
            self.break_out();
        }
        let special = SPECIAL.contains(&name);
        let scope: &[&str] = match name {
            "li" => &["ul", "ol"],
            "p" => &["button"],
            _ => &[],
        };
        let floor = if CLOSE_LOCAL.contains(&name) { self.open.len().saturating_sub(1) } else { self.open.len().saturating_sub(NEST_LOOKBACK) };
        for index in (floor..self.open.len()).rev() {
            let open = self.open[index].clone();
            if open == name {
                if FORMATTING.contains(&name) {
                    let count = self.formatting_counts.get(name).copied().unwrap_or(0);
                    if count > 0 {
                        self.formatting_counts.insert(name.to_string(), count - 1);
                        self.formatting = self.formatting.saturating_sub(1);
                    }
                }
                if name == "form" {
                    self.open.remove(index);
                    self.integration.remove(index);
                    self.foreign.remove(index);
                    return;
                }
                for inner in (index..self.open.len()).rev() {
                    let element = self.open[inner].clone();
                    if self.integration[inner] && self.integration_depth > 0 {
                        self.integration_depth -= 1;
                        if self.modes.last() == Some(&b'i') {
                            self.modes.pop();
                        }
                    }
                    if element == "svg" || element == "math" {
                        self.foreign_depth = self.foreign_depth.saturating_sub(1);
                        self.roots.pop();
                        if self.modes.last() == Some(&b'f') {
                            self.modes.pop();
                        }
                    } else if element == "select" && self.selects > 0 {
                        self.selects -= 1;
                    } else if element == "frameset" && self.framesets > 0 {
                        self.framesets -= 1;
                    }
                }
                self.open.truncate(index);
                self.integration.truncate(index);
                self.foreign.truncate(index);
                return;
            }
            if SCOPE.contains(&open.as_str()) || scope.contains(&open.as_str()) {
                return;
            }
            if !special && SPECIAL.contains(&open.as_str()) {
                return;
            }
        }
    }

    fn comment(&mut self, data: &str, at: usize) {
        if self.foreign_depth == 0 || !data.starts_with("[CDATA[") || data.ends_with("]]") {
            return;
        }
        let start = (at + 1).min(self.source.len());
        let rest: String = self.source[start..].iter().collect();
        let inner = rest.find("]]>").map_or(rest.as_str(), |end| &rest[..end]);
        let bytes = inner.as_bytes();
        if bytes.windows(2).any(|pair| pair[0] == b'<' && (pair[1].is_ascii_alphabetic() || matches!(pair[1], b'!' | b'/' | b'?'))) {
            self.stop();
        }
    }
}

impl Sink for NestingScan<'_> {
    fn token(&mut self, token: Token) {
        if self.exceeded {
            return;
        }
        match token {
            Token::StartTag(tag) => self.start_tag(&tag),
            Token::EndTag(tag) => self.end_tag(&tag.name),
            Token::Comment(data, at) => self.comment(&data, at),
            _ => {}
        }
    }

    fn next_state(&mut self) -> Option<State> {
        self.next_state.take()
    }

    fn attr_cost(&mut self, cost: usize) -> bool {
        self.work += cost;
        if self.work > NEST_WORK {
            self.stop();
            return false;
        }
        true
    }

    fn stop_requested(&self) -> bool {
        self.exceeded
    }
}

fn nesting_budget_exceeded(page: &str) -> bool {
    let chars: Vec<char> = page.chars().collect();
    let mut scan = NestingScan {
        source: &chars,
        open: Vec::new(),
        integration: Vec::new(),
        foreign: Vec::new(),
        roots: Vec::new(),
        modes: Vec::new(),
        selects: 0,
        framesets: 0,
        total_opens: 0,
        foreign_depth: 0,
        integration_depth: 0,
        work: 0,
        root_attrs: HashSet::new(),
        tokens: 0,
        formatting: 0,
        formatting_counts: HashMap::new(),
        exceeded: false,
        next_state: None,
    };
    Tokenizer::new(&chars).run(&mut scan);
    scan.exceeded
}

const BLOCKS: &[&str] = &[
    "P", "H1", "H2", "H3", "H4", "H5", "H6", "LI", "UL", "OL", "BLOCKQUOTE", "ASIDE", "SECTION", "DIV", "TABLE", "TR", "TD", "TH", "DL", "DT", "DD", "FIGURE", "FIGCAPTION", "CAPTION", "PRE", "HEADER",
    "FOOTER", "NAV", "SUMMARY", "DETAILS", "ADDRESS", "HGROUP", "HR",
];
const HASH_BUDGET: usize = 33_554_432;

fn fnv36(text: &str) -> String {
    let mut hash: u32 = 2_166_136_261;
    for unit in text.encode_utf16() {
        hash = (hash ^ unit as u32).wrapping_mul(16_777_619);
    }
    let mut digits = Vec::new();
    let mut value = hash;
    loop {
        digits.push(b"0123456789abcdefghijklmnopqrstuvwxyz"[(value % 36) as usize]);
        value /= 36;
        if value == 0 {
            break;
        }
    }
    digits.reverse();
    String::from_utf8(digits).unwrap_or_default()
}

fn block_id_shape(id: &str) -> bool {
    static SHAPE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^b-[0-9a-z]{1,7}(-[0-9]+)?$").unwrap());
    SHAPE.is_match(id)
}

fn block_id(tag: &str, text: &str, taken: &HashSet<String>, suffixes: &mut HashMap<String, usize>) -> String {
    let id = format!("b-{}", fnv36(&format!("{tag}\n{text}")));
    if !taken.contains(&id) {
        return id;
    }
    let mut n = suffixes.get(&id).copied().filter(|&n| n != 0).unwrap_or(2);
    while taken.contains(&format!("{id}-{n}")) {
        n += 1;
    }
    suffixes.insert(id.clone(), n + 1);
    format!("{id}-{n}")
}

fn elements_under(dom: &Dom, root: usize) -> Vec<usize> {
    let mut out = Vec::new();
    let mut stack: Vec<usize> = dom.nodes[root].children.iter().rev().copied().collect();
    while let Some(node) = stack.pop() {
        if !dom.is_element(node) {
            continue;
        }
        out.push(node);
        stack.extend(dom.nodes[node].children.iter().rev().copied());
    }
    out
}

fn text_contents(dom: &Dom, root: usize) -> HashMap<usize, String> {
    let mut texts: HashMap<usize, String> = HashMap::new();
    let mut stack = vec![(root, false)];
    while let Some((node, exit)) = stack.pop() {
        if !exit {
            stack.push((node, true));
            for &child in dom.nodes[node].children.iter().rev() {
                if dom.is_element(child) {
                    stack.push((child, false));
                }
            }
            continue;
        }
        let mut text = String::new();
        for &child in &dom.nodes[node].children {
            match &dom.nodes[child].kind {
                Kind::Text(value) => text.push_str(value),
                Kind::Element { .. } => {
                    if let Some(inner) = texts.get(&child) {
                        text.push_str(inner);
                    }
                }
                _ => {}
            }
        }
        texts.insert(node, text);
    }
    texts
}

fn start_of(dom: &Dom, node: usize) -> Option<usize> {
    dom.nodes[node].loc.as_ref().map(|loc| loc.start)
}

fn has_class(dom: &Dom, node: usize, class: &str) -> bool {
    dom.attr(node, "class").unwrap_or("").split(['\t', '\n', '\x0c', '\r', ' ']).any(|name| name == class)
}

fn script_type(dom: &Dom, node: usize) -> String {
    trim_html(dom.attr(node, "type").unwrap_or("")).to_lowercase()
}

fn anchors_script(dom: &Dom, node: usize) -> bool {
    dom.name(node) == "script"
        && dom.ns(node) == Some(Ns::Html)
        && dom.attr(node, "src").is_none()
        && dom.attr(node, "nomodule").is_none()
        && ["", "text/javascript", "application/javascript", "module"].contains(&script_type(dom, node).as_str())
        && dom.nodes[node].children.iter().any(|&child| matches!(&dom.nodes[child].kind, Kind::Text(value) if value.contains(DOC_ANCHORS)))
}

fn is_ancestor(dom: &Dom, ancestor: usize, node: usize) -> bool {
    let mut parent = dom.nodes[node].parent;
    while let Some(current) = parent {
        if current == ancestor {
            return true;
        }
        parent = dom.nodes[current].parent;
    }
    false
}

fn load_point(dom: &Dom, elements: &[usize]) -> Option<(usize, Option<usize>)> {
    let start = |node: usize| start_of(dom, node).map_or(f64::INFINITY, |at| at as f64);
    let pages: Vec<usize> = elements.iter().copied().filter(|&node| has_class(dom, node, "page")).collect();
    let first_page = pages.iter().map(|&node| start(node)).fold(f64::INFINITY, f64::min);
    let unplaced_page = pages.iter().any(|&node| start(node).is_infinite());
    let mut scripts: Vec<usize> = elements.iter().copied().filter(|&node| anchors_script(dom, node)).collect();
    scripts.sort_by(|&a, &b| start(a).partial_cmp(&start(b)).unwrap_or(std::cmp::Ordering::Equal));
    let mut module = false;
    for script in scripts {
        let Some(loc) = dom.nodes[script].loc.as_ref() else {
            continue;
        };
        if !loc.end_tag {
            continue;
        }
        if script_type(dom, script) == "module" {
            if dom.attr(script, "async").is_some() {
                return None;
            }
            module = true;
            continue;
        }
        let at = start(script);
        if !(first_page < at) {
            if unplaced_page {
                return None;
            }
            continue;
        }
        let index = pages.iter().position(|&page| start(page) < at)?;
        let page = pages[index];
        if pages[..index].iter().any(|&page| start(page).is_infinite()) || is_ancestor(dom, page, script) {
            return None;
        }
        return Some((page, Some(loc.end)));
    }
    (module && !pages.is_empty()).then(|| (pages[0], None))
}

struct Edit {
    start: usize,
    end: usize,
    text: String,
}

fn id_attr_span(chars: &[char], span: Option<&(String, usize, usize)>) -> Option<(usize, usize)> {
    let &(_, start, end) = span?;
    let at = |i: usize| chars.get(i).copied();
    let mut cursor = start;
    let name_start = cursor;
    while at(cursor).is_some_and(|ch| !matches!(ch, '\t' | '\n' | '\x0c' | '\r' | ' ' | '/' | '=' | '>')) {
        cursor += 1;
    }
    if cursor == name_start {
        return None;
    }
    let name: String = chars[name_start..cursor].iter().collect();
    let space = |ch: char| matches!(ch, '\t' | '\n' | '\x0c' | '\r' | ' ');
    let mut value_cursor = cursor;
    while at(value_cursor).is_some_and(space) {
        value_cursor += 1;
    }
    if at(value_cursor) == Some('=') {
        value_cursor += 1;
        while at(value_cursor).is_some_and(space) {
            value_cursor += 1;
        }
        match at(value_cursor) {
            Some(quote @ ('"' | '\'')) => {
                if let Some(close) = chars[value_cursor + 1..].iter().position(|&ch| ch == quote) {
                    cursor = value_cursor + 1 + close + 1;
                } else {
                    while at(value_cursor).is_some_and(|ch| !space(ch) && ch != '>') {
                        value_cursor += 1;
                    }
                    cursor = value_cursor;
                }
            }
            _ => {
                while at(value_cursor).is_some_and(|ch| !space(ch) && ch != '>') {
                    value_cursor += 1;
                }
                cursor = value_cursor;
            }
        }
    }
    if name.to_lowercase() != "id" {
        return None;
    }
    (cursor >= end).then_some((start, cursor))
}

fn block_id_edits(chars: &[char], dom: &Dom) -> Option<Vec<Edit>> {
    let elements = elements_under(dom, 0);
    let Some((page, seen)) = load_point(dom, &elements) else {
        return Some(Vec::new());
    };
    let inside = elements_under(dom, page);
    let mut first_with_id: HashMap<String, usize> = HashMap::new();
    for &node in &inside {
        if let Some(id) = dom.attr(node, "id") {
            first_with_id.entry(id.to_string()).or_insert(node);
        }
    }
    let mut taken: HashSet<String> = HashSet::new();
    let mut late: Vec<String> = Vec::new();
    for &node in &elements {
        let Some(id) = dom.attr(node, "id") else {
            continue;
        };
        let written = dom.nodes[node].loc.as_ref().and_then(|loc| loc.attrs.iter().find(|(name, ..)| name == "id")).map(|(_, start, _)| *start);
        let before = match written {
            None => seen.is_none(),
            Some(at) => seen.is_none_or(|seen| at < seen),
        };
        if before {
            taken.insert(id.to_string());
        } else if written.is_none() {
            late.push(id.to_string());
        }
    }
    if late.iter().any(|id| !taken.contains(id) && block_id_shape(id)) {
        return Some(Vec::new());
    }
    let texts = text_contents(dom, page);
    let mut suffixes: HashMap<String, usize> = HashMap::new();
    let mut edits = Vec::new();
    let mut hashed = 0;
    for &node in &inside {
        let name = dom.name(node);
        let upper = name.to_uppercase();
        let block = dom.ns(node) == Some(Ns::Html) && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) && BLOCKS.contains(&upper.as_str());
        let id = dom.attr(node, "id");
        let owns_id = id.is_some_and(|id| first_with_id.get(id) == Some(&node));
        if !block || (owns_id && id != Some("")) {
            continue;
        }
        let text = texts.get(&node).map_or("", String::as_str);
        hashed += utf16_len(text);
        if hashed > HASH_BUDGET {
            return None;
        }
        let fresh = block_id(&upper, text, &taken, &mut suffixes);
        taken.insert(fresh.clone());
        let Some(loc) = dom.nodes[node].loc.as_ref() else {
            continue;
        };
        if !block_id_shape(&fresh) {
            continue;
        }
        let span = id_attr_span(chars, loc.attrs.iter().find(|(name, ..)| name == "id"));
        match (id, span) {
            (Some(_), Some((start, end))) => edits.push(Edit { start, end, text: format!("id=\"{fresh}\"") }),
            (None, _) => {
                let at = loc.start_tag.0 + 1 + name.chars().count();
                edits.push(Edit { start: at, end: at, text: format!(" id=\"{fresh}\"") });
            }
            _ => {}
        }
    }
    Some(edits)
}

fn apply_edits(chars: &[char], mut edits: Vec<Edit>) -> String {
    edits.sort_by_key(|edit| edit.start);
    let mut out = String::with_capacity(chars.len() + edits.len() * 16);
    let mut at = 0;
    for edit in edits {
        if edit.start < at {
            continue;
        }
        out.extend(&chars[at..edit.start]);
        out.push_str(&edit.text);
        at = edit.end;
    }
    out.extend(&chars[at..]);
    out
}

fn add_block_ids(page: &str) -> String {
    if !page.contains(DOC_ANCHORS) || nesting_budget_exceeded(page) {
        return page.to_string();
    }
    let source = format!("{DOCTYPE}{page}");
    let dom = html5::parse(&source);
    let chars: Vec<char> = source.chars().collect();
    match block_id_edits(&chars, &dom) {
        None => page.to_string(),
        Some(edits) => apply_edits(&chars, edits)[DOCTYPE.len()..].to_string(),
    }
}

pub(super) fn doc_anchor_ids(page: &str) -> String {
    if !page.contains(DOC_ANCHORS) || page.len() > MAX_PAGE_BYTES {
        return page.to_string();
    }
    add_block_ids(page)
}

pub(super) struct PagePrep {
    pub body: String,
    pub hljs_injected: bool,
    pub lang: Option<String>,
    pub cover: Option<bool>,
    pub block_id_bytes: usize,
}

pub(super) fn prepare(page: &str, highlight: bool, block_ids: bool) -> Result<PagePrep, String> {
    let unwrapped = unwrap_markers(page)?;
    let mut body = unwrapped.body;
    let mut block_id_bytes = 0;
    if block_ids {
        let with_ids = doc_anchor_ids(&body);
        if with_ids != body {
            block_id_bytes = with_ids.len().saturating_sub(body.len());
            body = with_ids;
        }
    }
    let chart = body.contains("data-chart-runtime") && chart_runtime_on();
    let mermaid = uses_mermaid(&body);
    let hljs = highlight && uses_highlight(&body);
    let mut blocks = String::new();
    if chart {
        if let Some(block) = chart_block() {
            blocks.push_str(&block);
        }
    }
    if mermaid {
        if let Some(block) = mermaid_block() {
            blocks.push_str(&block);
        }
    }
    let mut hljs_injected = false;
    if hljs {
        if let Some(block) = hljs_block() {
            blocks.push_str(block);
            hljs_injected = true;
        }
    }
    if !blocks.is_empty() {
        match runtime_insertion_index(&body) {
            None => hljs_injected = false,
            Some(at) => body.insert_str(at, &blocks),
        }
    }
    Ok(PagePrep { body, hljs_injected, lang: unwrapped.lang, cover: unwrapped.cover, block_id_bytes })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_parser_keeps_head_noscript_contents_as_raw_text() {
        let dom = html5::parse("<head><noscript><link href='hidden'></noscript><meta charset='utf-8'></head>");
        let names: Vec<_> = (0..dom.nodes.len()).map(|i| dom.name(i)).collect();
        assert!(names.contains(&"noscript"));
        assert!(!names.contains(&"link"));
        assert!(names.contains(&"meta"));
    }

    #[test]
    fn artifact_parser_preserves_unicode_offsets_and_decodes_entities() {
        let source = "🦀<div title='a&amp;b'>text</div>";
        let dom = html5::parse(source);
        let div = (0..dom.nodes.len()).find(|&i| dom.name(i) == "div").unwrap();
        assert_eq!(dom.attr(div, "title"), Some("a&b"));
        let start = html5::char_to_byte(source, dom.nodes[div].loc.as_ref().unwrap().start);
        assert_eq!(start, "🦀".len());
    }

    #[test]
    fn skeleton_keeps_cover_unless_the_page_declares_another_viewport() {
        assert!(skeleton("<p>x</p>", None, None).contains("viewport-fit=cover"));
        let plain = skeleton(r#"<meta name="viewport" content="width=device-width, initial-scale=1"><p>x</p>"#, Some("en"), None);
        assert!(plain.starts_with("<!doctype html><html lang=\"en\"><head><meta charset=utf8><meta name=viewport content=\"width=device-width,initial-scale=1\"><style>:root{color-scheme:light}body{"));
        assert!(plain.ends_with("<p>x</p>\n</body></html>"));
    }

    #[test]
    fn a_published_page_unwraps_to_its_body() {
        assert_eq!(unwrap_page(&skeleton("<p>x</p>", None, None)).unwrap(), "<p>x</p>");
        let prepared = prepare(&skeleton("<p>x</p>", Some("fr"), Some(false)), true, true).unwrap();
        assert_eq!(prepared.body, "<p>x</p>");
        assert_eq!(prepared.lang.as_deref(), Some("fr"));
        assert_eq!(prepared.cover, Some(false));
    }

    #[test]
    fn anchors_pages_get_block_ids() {
        let page = "<div class=\"page\"><p>Hello</p></div><script>// DOC:anchors:begin\n</script>";
        let expected = format!("<div class=\"page\"><p id=\"b-{}\">Hello</p></div><script>// DOC:anchors:begin\n</script>", fnv36("P\nHello"));
        assert_eq!(doc_anchor_ids(page), expected);
        assert_eq!(doc_anchor_ids("<p>no marker</p>"), "<p>no marker</p>");
    }

    #[test]
    fn runtimes_go_before_the_closing_body() {
        let prepared = prepare("<pre class=\"mermaid\">graph TD;A--&gt;B</pre>\n</body>", true, true).unwrap();
        let block = prepared.body.find(MERMAID_BEGIN).unwrap();
        assert!(block < prepared.body.find("</body>").unwrap());
        assert!(!prepared.hljs_injected);
        let code = prepare("<pre><code class=\"language-rust\">fn main() {}</code></pre>", true, true).unwrap();
        assert!(code.hljs_injected && code.body.contains(HLJS_END));
        assert_eq!(strip_sized_blocks(&code.body, &HLJS_SHAPE), "<pre><code class=\"language-rust\">fn main() {}</code></pre>");
    }
}
