use std::sync::LazyLock;

static DECODE_TREE: LazyLock<Vec<u16>> = LazyLock::new(|| {
    include_bytes!("../../../assets/artifact/html-decode-tree.bin")
        .chunks_exact(2)
        .map(|pair| u16::from_le_bytes([pair[0], pair[1]]))
        .collect()
});

const VALUE_LENGTH: u16 = 49152;
const BRANCH_LENGTH: u16 = 16256;
const JUMP_TABLE: u16 = 127;
const EOF: u32 = u32::MAX;
const REPLACEMENT: char = '\u{FFFD}';

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum State {
    Data,
    Rcdata,
    Rawtext,
    ScriptData,
    Plaintext,
    TagOpen,
    EndTagOpen,
    TagName,
    RcdataLessThanSign,
    RcdataEndTagOpen,
    RcdataEndTagName,
    RawtextLessThanSign,
    RawtextEndTagOpen,
    RawtextEndTagName,
    ScriptDataLessThanSign,
    ScriptDataEndTagOpen,
    ScriptDataEndTagName,
    ScriptDataEscapeStart,
    ScriptDataEscapeStartDash,
    ScriptDataEscaped,
    ScriptDataEscapedDash,
    ScriptDataEscapedDashDash,
    ScriptDataEscapedLessThanSign,
    ScriptDataEscapedEndTagOpen,
    ScriptDataEscapedEndTagName,
    ScriptDataDoubleEscapeStart,
    ScriptDataDoubleEscaped,
    ScriptDataDoubleEscapedDash,
    ScriptDataDoubleEscapedDashDash,
    ScriptDataDoubleEscapedLessThanSign,
    ScriptDataDoubleEscapeEnd,
    BeforeAttributeName,
    AttributeName,
    AfterAttributeName,
    BeforeAttributeValue,
    AttributeValueDoubleQuoted,
    AttributeValueSingleQuoted,
    AttributeValueUnquoted,
    AfterAttributeValueQuoted,
    SelfClosingStartTag,
    BogusComment,
    MarkupDeclarationOpen,
    CommentStart,
    CommentStartDash,
    Comment,
    CommentLessThanSign,
    CommentLessThanSignBang,
    CommentLessThanSignBangDash,
    CommentLessThanSignBangDashDash,
    CommentEndDash,
    CommentEnd,
    CommentEndBang,
    Doctype,
    BeforeDoctypeName,
    DoctypeName,
    AfterDoctypeName,
    AfterDoctypePublicKeyword,
    BeforeDoctypePublicIdentifier,
    DoctypePublicIdentifierDoubleQuoted,
    DoctypePublicIdentifierSingleQuoted,
    AfterDoctypePublicIdentifier,
    BetweenDoctypePublicAndSystemIdentifiers,
    AfterDoctypeSystemKeyword,
    BeforeDoctypeSystemIdentifier,
    DoctypeSystemIdentifierDoubleQuoted,
    DoctypeSystemIdentifierSingleQuoted,
    AfterDoctypeSystemIdentifier,
    BogusDoctype,
    CdataSection,
    CdataSectionBracket,
    CdataSectionEnd,
    CharacterReference,
    AmbiguousAmpersand,
}

#[derive(Clone, Debug)]
pub struct Attr {
    pub name: String,
    pub value: String,
}

#[derive(Clone, Debug)]
pub struct Tag {
    pub name: String,
    pub self_closing: bool,
    pub attrs: Vec<Attr>,
    pub start: usize,
    pub end: usize,
    pub attr_spans: Vec<(String, usize, usize)>,
}

impl Tag {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().rev().find(|attr| attr.name == name).map(|attr| attr.value.as_str())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum CharKind {
    Character,
    Null,
    Whitespace,
}

#[derive(Clone, Debug)]
pub struct Doctype {
    pub name: Option<String>,
    pub force_quirks: bool,
    pub public_id: Option<String>,
    pub system_id: Option<String>,
}

#[derive(Clone, Debug)]
pub enum Token {
    Chars(CharKind, String),
    StartTag(Tag),
    EndTag(Tag),
    Comment(String, usize),
    Doctype(Doctype),
    Eof(usize),
}

pub trait Sink {
    fn token(&mut self, token: Token);
    fn next_state(&mut self) -> Option<State> {
        None
    }
    fn in_foreign_node(&self) -> bool {
        false
    }
    fn attr_cost(&mut self, _cost: usize) -> bool {
        true
    }
    fn stop_requested(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, PartialEq)]
enum DecState {
    EntityStart,
    NumericStart,
    NumericDecimal,
    NumericHex,
    NamedEntity,
}

struct EntityDecoder {
    state: DecState,
    consumed: usize,
    result: u64,
    tree_index: i64,
    excess: usize,
    attribute: bool,
}

fn replace_code_point(code: u64) -> u32 {
    if (0xD800..=0xDFFF).contains(&code) || code > 0x10FFFF {
        return 0xFFFD;
    }
    match code {
        0 => 65533,
        128 => 8364,
        130 => 8218,
        131 => 402,
        132 => 8222,
        133 => 8230,
        134 => 8224,
        135 => 8225,
        136 => 710,
        137 => 8240,
        138 => 352,
        139 => 8249,
        140 => 338,
        142 => 381,
        145 => 8216,
        146 => 8217,
        147 => 8220,
        148 => 8221,
        149 => 8226,
        150 => 8211,
        151 => 8212,
        152 => 732,
        153 => 8482,
        154 => 353,
        155 => 8250,
        156 => 339,
        158 => 382,
        159 => 376,
        other => other as u32,
    }
}

fn determine_branch(tree: &[u16], current: u16, node_index: i64, ch: u32) -> i64 {
    let branch_count = ((current & BRANCH_LENGTH) >> 7) as i64;
    let jump_offset = (current & JUMP_TABLE) as u32;
    if branch_count == 0 {
        return if jump_offset != 0 && ch == jump_offset { node_index } else { -1 };
    }
    if jump_offset != 0 {
        let value = ch as i64 - jump_offset as i64;
        return if value < 0 || value >= branch_count { -1 } else { tree[(node_index + value) as usize] as i64 - 1 };
    }
    let (mut lo, mut hi) = (node_index, node_index + branch_count - 1);
    while lo <= hi {
        let mid = (lo + hi) >> 1;
        let mid_val = tree[mid as usize] as u32;
        if mid_val < ch {
            lo = mid + 1;
        } else if mid_val > ch {
            hi = mid - 1;
        } else {
            return tree[(mid + branch_count) as usize] as i64;
        }
    }
    -1
}

fn is_hex(ch: u32) -> bool {
    matches!(ch, 0x30..=0x39 | 0x41..=0x46 | 0x61..=0x66)
}

fn is_alnum(ch: u32) -> bool {
    matches!(ch, 0x30..=0x39 | 0x41..=0x5A | 0x61..=0x7A)
}

impl EntityDecoder {
    fn new() -> Self {
        Self { state: DecState::EntityStart, consumed: 1, result: 0, tree_index: 0, excess: 1, attribute: false }
    }

    fn start(&mut self, attribute: bool) {
        self.attribute = attribute;
        self.state = DecState::EntityStart;
        self.result = 0;
        self.tree_index = 0;
        self.excess = 1;
        self.consumed = 1;
    }

    fn write(&mut self, input: &[char], offset: usize, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        match self.state {
            DecState::EntityStart => {
                if input.get(offset) == Some(&'#') {
                    self.state = DecState::NumericStart;
                    self.consumed += 1;
                    return self.numeric_start(input, offset + 1, emit);
                }
                self.state = DecState::NamedEntity;
                self.named_entity(input, offset, emit)
            }
            DecState::NumericStart => self.numeric_start(input, offset, emit),
            DecState::NumericDecimal => self.numeric(input, offset, 10, emit),
            DecState::NumericHex => self.numeric(input, offset, 16, emit),
            DecState::NamedEntity => self.named_entity(input, offset, emit),
        }
    }

    fn numeric_start(&mut self, input: &[char], offset: usize, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        let Some(&ch) = input.get(offset) else {
            return -1;
        };
        if (ch as u32 | 32) == 'x' as u32 {
            self.state = DecState::NumericHex;
            self.consumed += 1;
            return self.numeric(input, offset + 1, 16, emit);
        }
        self.state = DecState::NumericDecimal;
        self.numeric(input, offset, 10, emit)
    }

    fn add_digits(&mut self, input: &[char], start: usize, end: usize, base: u32) {
        for &ch in &input[start..end] {
            let digit = ch.to_digit(base).unwrap_or(0) as u64;
            self.result = self.result.saturating_mul(base as u64).saturating_add(digit);
        }
        self.consumed += end - start;
    }

    fn numeric(&mut self, input: &[char], mut offset: usize, base: u32, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        let start = offset;
        while offset < input.len() {
            let ch = input[offset] as u32;
            let digit = if base == 16 { is_hex(ch) } else { (0x30..=0x39).contains(&ch) };
            if digit {
                offset += 1;
            } else {
                self.add_digits(input, start, offset, base);
                return self.emit_numeric(ch, if base == 16 { 3 } else { 2 }, emit);
            }
        }
        self.add_digits(input, start, offset, base);
        -1
    }

    fn emit_numeric(&mut self, last: u32, expected: usize, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        if self.consumed <= expected {
            return 0;
        }
        if last == ';' as u32 {
            self.consumed += 1;
        }
        emit(replace_code_point(self.result), self.consumed);
        self.consumed as i64
    }

    fn named_entity(&mut self, input: &[char], mut offset: usize, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        let tree = &*DECODE_TREE;
        let mut current = tree[self.tree_index as usize];
        let mut value_length = (current & VALUE_LENGTH) >> 14;
        while offset < input.len() {
            let ch = input[offset] as u32;
            self.tree_index = determine_branch(tree, current, self.tree_index + (value_length.max(1) as i64), ch);
            if self.tree_index < 0 {
                return if self.result == 0 || (self.attribute && (value_length == 0 || ch == '=' as u32 || is_alnum(ch))) {
                    0
                } else {
                    self.emit_not_terminated(emit)
                };
            }
            current = tree[self.tree_index as usize];
            value_length = (current & VALUE_LENGTH) >> 14;
            if value_length != 0 {
                if ch == ';' as u32 {
                    return self.emit_named(self.tree_index as usize, value_length, self.consumed + self.excess, emit);
                }
                self.result = self.tree_index as u64;
                self.consumed += self.excess;
                self.excess = 0;
            }
            offset += 1;
            self.excess += 1;
        }
        -1
    }

    fn emit_not_terminated(&mut self, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        let tree = &*DECODE_TREE;
        let index = self.result as usize;
        let value_length = (tree[index] & VALUE_LENGTH) >> 14;
        self.emit_named(index, value_length, self.consumed, emit);
        self.consumed as i64
    }

    fn emit_named(&mut self, index: usize, value_length: u16, consumed: usize, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        let tree = &*DECODE_TREE;
        if value_length == 1 {
            emit((tree[index] & !VALUE_LENGTH) as u32, consumed);
        } else {
            let first = tree[index + 1] as u32;
            if value_length == 3 {
                let second = tree[index + 2] as u32;
                if (0xD800..0xDC00).contains(&first) && (0xDC00..0xE000).contains(&second) {
                    emit((first - 0xD800) * 1024 + 9216 + second, consumed);
                } else {
                    emit(first, consumed);
                    emit(second, consumed);
                }
            } else {
                emit(first, consumed);
            }
        }
        consumed as i64
    }

    fn end(&mut self, emit: &mut dyn FnMut(u32, usize)) -> i64 {
        match self.state {
            DecState::NamedEntity => {
                if self.result != 0 && (!self.attribute || self.result as i64 == self.tree_index) {
                    self.emit_not_terminated(emit)
                } else {
                    0
                }
            }
            DecState::NumericDecimal => self.emit_numeric(0, 2, emit),
            DecState::NumericHex => self.emit_numeric(0, 3, emit),
            DecState::NumericStart | DecState::EntityStart => 0,
        }
    }
}

enum Current {
    None,
    Start(Tag),
    End(Tag),
    Comment(String),
    Doctype(Doctype),
}

fn is_whitespace(cp: u32) -> bool {
    matches!(cp, 0x20 | 0x0A | 0x09 | 0x0C)
}

fn is_upper(cp: u32) -> bool {
    (0x41..=0x5A).contains(&cp)
}

fn is_letter(cp: u32) -> bool {
    is_upper(cp) || (0x61..=0x7A).contains(&cp)
}

fn lower(cp: u32) -> char {
    char::from_u32(if is_upper(cp) { cp + 32 } else { cp }).unwrap_or(REPLACEMENT)
}

fn ch(cp: u32) -> char {
    char::from_u32(cp).unwrap_or(REPLACEMENT)
}

pub struct Tokenizer<'a> {
    html: &'a [char],
    pos: isize,
    skip_next_new_line: bool,
    pub state: State,
    return_state: State,
    pub last_start_tag_name: String,
    paused: bool,
    active: bool,
    entity_start: usize,
    decoder: EntityDecoder,
    pending: Option<(CharKind, String)>,
    current: Current,
    attr: Attr,
    attr_start: usize,
    attr_span: Option<usize>,
}

impl<'a> Tokenizer<'a> {
    pub fn new(html: &'a [char]) -> Self {
        Self {
            html,
            pos: -1,
            skip_next_new_line: false,
            state: State::Data,
            return_state: State::Data,
            last_start_tag_name: String::new(),
            paused: false,
            active: false,
            entity_start: 0,
            decoder: EntityDecoder::new(),
            pending: None,
            current: Current::None,
            attr: Attr { name: String::new(), value: String::new() },
            attr_start: 0,
            attr_span: None,
        }
    }

    pub fn run(&mut self, sink: &mut dyn Sink) {
        self.active = true;
        while self.active && !self.paused && !sink.stop_requested() {
            let cp = self.advance();
            self.call_state(cp, sink);
        }
    }

    fn offset(&self) -> usize {
        self.pos.max(0) as usize
    }

    fn advance(&mut self) -> u32 {
        self.pos += 1;
        if self.pos as usize >= self.html.len() {
            return EOF;
        }
        let cp = self.html[self.pos as usize] as u32;
        if cp == 0x0D {
            self.skip_next_new_line = true;
            return 0x0A;
        }
        if cp == 0x0A && self.skip_next_new_line {
            self.skip_next_new_line = false;
            return self.advance();
        }
        self.skip_next_new_line = false;
        cp
    }

    fn peek(&self, offset: usize) -> u32 {
        let pos = (self.pos + offset as isize) as usize;
        match self.html.get(pos) {
            None => EOF,
            Some('\r') => 0x0A,
            Some(&c) => c as u32,
        }
    }

    fn starts_with(&self, pattern: &str, case_sensitive: bool) -> bool {
        let start = self.pos as usize;
        let count = pattern.chars().count();
        if start + count > self.html.len() {
            return false;
        }
        pattern.chars().enumerate().all(|(i, p)| {
            let c = self.html[start + i] as u32;
            if case_sensitive { c == p as u32 } else { (c | 0x20) == p as u32 }
        })
    }

    fn consume_sequence(&mut self, pattern: &str, case_sensitive: bool) -> bool {
        if self.starts_with(pattern, case_sensitive) {
            for _ in 0..pattern.chars().count() - 1 {
                self.advance();
            }
            return true;
        }
        false
    }

    fn create_start_tag(&mut self) {
        self.attr_span = None;
        self.current = Current::Start(Tag { name: String::new(), self_closing: false, attrs: Vec::new(), start: self.offset() - 1, end: 0, attr_spans: Vec::new() });
    }

    fn create_end_tag(&mut self) {
        self.attr_span = None;
        self.current = Current::End(Tag { name: String::new(), self_closing: false, attrs: Vec::new(), start: self.offset().saturating_sub(2), end: 0, attr_spans: Vec::new() });
    }

    fn tag(&mut self) -> &mut Tag {
        match &mut self.current {
            Current::Start(tag) | Current::End(tag) => tag,
            _ => unreachable!("tag state without a tag token"),
        }
    }

    fn comment(&mut self) -> &mut String {
        match &mut self.current {
            Current::Comment(data) => data,
            _ => unreachable!("comment state without a comment token"),
        }
    }

    fn doctype(&mut self) -> &mut Doctype {
        match &mut self.current {
            Current::Doctype(doctype) => doctype,
            _ => unreachable!("doctype state without a doctype token"),
        }
    }

    fn create_attr(&mut self, first: &str) {
        self.sync_attr_value();
        self.attr = Attr { name: first.to_string(), value: String::new() };
        self.attr_start = self.offset();
        self.attr_span = None;
    }

    fn leave_attr_name(&mut self, sink: &mut dyn Sink) {
        let cost = self.tag().attrs.len() * (1 + (self.attr.name.encode_utf16().count() >> 6));
        if !sink.attr_cost(cost) {
            self.paused = true;
            return;
        }
        let (start, offset) = (self.attr_start, self.offset());
        let attr = self.attr.clone();
        let tag = self.tag();
        if tag.attrs.iter().all(|existing| existing.name != attr.name) {
            tag.attr_spans.push((attr.name.clone(), start, offset));
            tag.attrs.push(attr);
            self.attr_span = Some(self.tag().attrs.len() - 1);
        }
    }

    fn leave_attr_value(&mut self) {
        let offset = self.offset();
        if let Some(index) = self.attr_span {
            self.tag().attr_spans[index].2 = offset;
        }
    }

    fn sync_attr_value(&mut self) {
        if let Some(index) = self.attr_span {
            let value = self.attr.value.clone();
            self.tag().attrs[index].value = value;
        }
    }

    fn emit_pending(&mut self, sink: &mut dyn Sink) {
        if let Some((kind, chars)) = self.pending.take() {
            sink.token(Token::Chars(kind, chars));
            if let Some(state) = sink.next_state() {
                self.state = state;
            }
        }
    }

    fn emit_current_tag(&mut self, sink: &mut dyn Sink) {
        self.sync_attr_value();
        self.emit_pending(sink);
        let end = self.offset() + 1;
        match std::mem::replace(&mut self.current, Current::None) {
            Current::Start(mut tag) => {
                tag.end = end;
                self.last_start_tag_name = tag.name.clone();
                sink.token(Token::StartTag(tag));
            }
            Current::End(mut tag) => {
                tag.end = end;
                sink.token(Token::EndTag(tag));
            }
            _ => unreachable!("tag emit without a tag token"),
        }
        if let Some(state) = sink.next_state() {
            self.state = state;
        }
    }

    fn emit_comment(&mut self, sink: &mut dyn Sink) {
        self.emit_pending(sink);
        if let Current::Comment(data) = std::mem::replace(&mut self.current, Current::None) {
            let at = self.offset();
            sink.token(Token::Comment(data, at));
            if let Some(state) = sink.next_state() {
                self.state = state;
            }
        }
    }

    fn emit_doctype(&mut self, sink: &mut dyn Sink) {
        self.emit_pending(sink);
        if let Current::Doctype(doctype) = std::mem::replace(&mut self.current, Current::None) {
            sink.token(Token::Doctype(doctype));
            if let Some(state) = sink.next_state() {
                self.state = state;
            }
        }
    }

    fn emit_eof(&mut self, sink: &mut dyn Sink) {
        let at = self.offset();
        self.emit_pending(sink);
        sink.token(Token::Eof(at));
        self.active = false;
    }

    fn append_char(&mut self, kind: CharKind, text: &str, sink: &mut dyn Sink) {
        if let Some((pending, chars)) = &mut self.pending {
            if *pending == kind {
                chars.push_str(text);
                return;
            }
            self.emit_pending(sink);
        }
        self.pending = Some((kind, text.to_string()));
    }

    fn emit_code_point(&mut self, cp: u32, sink: &mut dyn Sink) {
        let kind = if is_whitespace(cp) {
            CharKind::Whitespace
        } else if cp == 0 {
            CharKind::Null
        } else {
            CharKind::Character
        };
        let mut buf = [0u8; 4];
        self.append_char(kind, ch(cp).encode_utf8(&mut buf), sink);
    }

    fn emit_chars(&mut self, text: &str, sink: &mut dyn Sink) {
        self.append_char(CharKind::Character, text, sink);
    }

    fn in_attribute(&self) -> bool {
        matches!(self.return_state, State::AttributeValueDoubleQuoted | State::AttributeValueSingleQuoted | State::AttributeValueUnquoted)
    }

    fn start_character_reference(&mut self) {
        self.return_state = self.state;
        self.state = State::CharacterReference;
        self.entity_start = self.offset();
        let attribute = self.in_attribute();
        self.decoder.start(attribute);
    }

    fn flush_reference_code_point(&mut self, cp: u32, sink: &mut dyn Sink) {
        if self.in_attribute() {
            self.attr.value.push(ch(cp));
        } else {
            self.emit_code_point(cp, sink);
        }
    }

    fn state_character_reference(&mut self, sink: &mut dyn Sink) {
        let mut emitted: Vec<(u32, usize)> = Vec::new();
        let html = self.html;
        let at = self.offset();
        let mut length = self.decoder.write(html, at, &mut |cp, consumed| emitted.push((cp, consumed)));
        if length < 0 {
            length = self.decoder.end(&mut |cp, consumed| emitted.push((cp, consumed)));
        }
        for (cp, consumed) in emitted {
            self.pos = (self.entity_start + consumed - 1) as isize;
            self.flush_reference_code_point(cp, sink);
        }
        if length == 0 {
            self.pos = self.entity_start as isize;
            self.flush_reference_code_point('&' as u32, sink);
            self.state = if !self.in_attribute() && is_alnum(self.peek(1)) { State::AmbiguousAmpersand } else { self.return_state };
        } else {
            self.state = self.return_state;
        }
    }

    fn handle_special_end_tag(&mut self, sink: &mut dyn Sink) -> bool {
        let name = self.last_start_tag_name.clone();
        if !self.starts_with(&name, false) {
            return true;
        }
        self.create_end_tag();
        self.tag().name = name.clone();
        let count = name.chars().count();
        match self.peek(count) {
            0x20 | 0x0A | 0x09 | 0x0C => {
                for _ in 0..count {
                    self.advance();
                }
                self.state = State::BeforeAttributeName;
                false
            }
            0x2F => {
                for _ in 0..count {
                    self.advance();
                }
                self.state = State::SelfClosingStartTag;
                false
            }
            0x3E => {
                for _ in 0..count {
                    self.advance();
                }
                self.emit_current_tag(sink);
                self.state = State::Data;
                false
            }
            _ => true,
        }
    }

    fn call_state(&mut self, cp: u32, sink: &mut dyn Sink) {
        use State as S;
        match self.state {
            S::Data => match cp {
                0x3C => self.state = S::TagOpen,
                0x26 => self.start_character_reference(),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::Rcdata => match cp {
                0x26 => self.start_character_reference(),
                0x3C => self.state = S::RcdataLessThanSign,
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::Rawtext => match cp {
                0x3C => self.state = S::RawtextLessThanSign,
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::ScriptData => match cp {
                0x3C => self.state = S::ScriptDataLessThanSign,
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::Plaintext => match cp {
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::TagOpen => {
                if is_letter(cp) {
                    self.create_start_tag();
                    self.state = S::TagName;
                    self.call_state(cp, sink);
                } else {
                    match cp {
                        0x21 => self.state = S::MarkupDeclarationOpen,
                        0x2F => self.state = S::EndTagOpen,
                        0x3F => {
                            self.current = Current::Comment(String::new());
                            self.state = S::BogusComment;
                            self.call_state(cp, sink);
                        }
                        EOF => {
                            self.emit_chars("<", sink);
                            self.emit_eof(sink);
                        }
                        _ => {
                            self.emit_chars("<", sink);
                            self.state = S::Data;
                            self.call_state(cp, sink);
                        }
                    }
                }
            }
            S::EndTagOpen => {
                if is_letter(cp) {
                    self.create_end_tag();
                    self.state = S::TagName;
                    self.call_state(cp, sink);
                } else {
                    match cp {
                        0x3E => self.state = S::Data,
                        EOF => {
                            self.emit_chars("</", sink);
                            self.emit_eof(sink);
                        }
                        _ => {
                            self.current = Current::Comment(String::new());
                            self.state = S::BogusComment;
                            self.call_state(cp, sink);
                        }
                    }
                }
            }
            S::TagName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => self.state = S::BeforeAttributeName,
                0x2F => self.state = S::SelfClosingStartTag,
                0x3E => {
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                0 => self.tag().name.push(REPLACEMENT),
                EOF => self.emit_eof(sink),
                _ => self.tag().name.push(lower(cp)),
            },
            S::RcdataLessThanSign => {
                if cp == 0x2F {
                    self.state = S::RcdataEndTagOpen;
                } else {
                    self.emit_chars("<", sink);
                    self.state = S::Rcdata;
                    self.call_state(cp, sink);
                }
            }
            S::RcdataEndTagOpen => {
                if is_letter(cp) {
                    self.state = S::RcdataEndTagName;
                    self.call_state(cp, sink);
                } else {
                    self.emit_chars("</", sink);
                    self.state = S::Rcdata;
                    self.call_state(cp, sink);
                }
            }
            S::RcdataEndTagName => {
                if self.handle_special_end_tag(sink) {
                    self.emit_chars("</", sink);
                    self.state = S::Rcdata;
                    self.call_state(cp, sink);
                }
            }
            S::RawtextLessThanSign => {
                if cp == 0x2F {
                    self.state = S::RawtextEndTagOpen;
                } else {
                    self.emit_chars("<", sink);
                    self.state = S::Rawtext;
                    self.call_state(cp, sink);
                }
            }
            S::RawtextEndTagOpen => {
                if is_letter(cp) {
                    self.state = S::RawtextEndTagName;
                    self.call_state(cp, sink);
                } else {
                    self.emit_chars("</", sink);
                    self.state = S::Rawtext;
                    self.call_state(cp, sink);
                }
            }
            S::RawtextEndTagName => {
                if self.handle_special_end_tag(sink) {
                    self.emit_chars("</", sink);
                    self.state = S::Rawtext;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataLessThanSign => match cp {
                0x2F => self.state = S::ScriptDataEndTagOpen,
                0x21 => {
                    self.state = S::ScriptDataEscapeStart;
                    self.emit_chars("<!", sink);
                }
                _ => {
                    self.emit_chars("<", sink);
                    self.state = S::ScriptData;
                    self.call_state(cp, sink);
                }
            },
            S::ScriptDataEndTagOpen => {
                if is_letter(cp) {
                    self.state = S::ScriptDataEndTagName;
                    self.call_state(cp, sink);
                } else {
                    self.emit_chars("</", sink);
                    self.state = S::ScriptData;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEndTagName => {
                if self.handle_special_end_tag(sink) {
                    self.emit_chars("</", sink);
                    self.state = S::ScriptData;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEscapeStart => {
                if cp == 0x2D {
                    self.state = S::ScriptDataEscapeStartDash;
                    self.emit_chars("-", sink);
                } else {
                    self.state = S::ScriptData;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEscapeStartDash => {
                if cp == 0x2D {
                    self.state = S::ScriptDataEscapedDashDash;
                    self.emit_chars("-", sink);
                } else {
                    self.state = S::ScriptData;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEscaped => match cp {
                0x2D => {
                    self.state = S::ScriptDataEscapedDash;
                    self.emit_chars("-", sink);
                }
                0x3C => self.state = S::ScriptDataEscapedLessThanSign,
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::ScriptDataEscapedDash => match cp {
                0x2D => {
                    self.state = S::ScriptDataEscapedDashDash;
                    self.emit_chars("-", sink);
                }
                0x3C => self.state = S::ScriptDataEscapedLessThanSign,
                0 => {
                    self.state = S::ScriptDataEscaped;
                    self.emit_chars("\u{FFFD}", sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::ScriptDataEscaped;
                    self.emit_code_point(cp, sink);
                }
            },
            S::ScriptDataEscapedDashDash => match cp {
                0x2D => self.emit_chars("-", sink),
                0x3C => self.state = S::ScriptDataEscapedLessThanSign,
                0x3E => {
                    self.state = S::ScriptData;
                    self.emit_chars(">", sink);
                }
                0 => {
                    self.state = S::ScriptDataEscaped;
                    self.emit_chars("\u{FFFD}", sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::ScriptDataEscaped;
                    self.emit_code_point(cp, sink);
                }
            },
            S::ScriptDataEscapedLessThanSign => {
                if cp == 0x2F {
                    self.state = S::ScriptDataEscapedEndTagOpen;
                } else if is_letter(cp) {
                    self.emit_chars("<", sink);
                    self.state = S::ScriptDataDoubleEscapeStart;
                    self.call_state(cp, sink);
                } else {
                    self.emit_chars("<", sink);
                    self.state = S::ScriptDataEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEscapedEndTagOpen => {
                if is_letter(cp) {
                    self.state = S::ScriptDataEscapedEndTagName;
                    self.call_state(cp, sink);
                } else {
                    self.emit_chars("</", sink);
                    self.state = S::ScriptDataEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataEscapedEndTagName => {
                if self.handle_special_end_tag(sink) {
                    self.emit_chars("</", sink);
                    self.state = S::ScriptDataEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataDoubleEscapeStart => {
                if self.starts_with("script", false) && matches!(self.peek(6), 0x20 | 0x0A | 0x09 | 0x0C | 0x2F | 0x3E) {
                    self.emit_code_point(cp, sink);
                    for _ in 0..6 {
                        let next = self.advance();
                        self.emit_code_point(next, sink);
                    }
                    self.state = S::ScriptDataDoubleEscaped;
                } else {
                    self.state = S::ScriptDataEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataDoubleEscaped => match cp {
                0x2D => {
                    self.state = S::ScriptDataDoubleEscapedDash;
                    self.emit_chars("-", sink);
                }
                0x3C => {
                    self.state = S::ScriptDataDoubleEscapedLessThanSign;
                    self.emit_chars("<", sink);
                }
                0 => self.emit_chars("\u{FFFD}", sink),
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::ScriptDataDoubleEscapedDash => match cp {
                0x2D => {
                    self.state = S::ScriptDataDoubleEscapedDashDash;
                    self.emit_chars("-", sink);
                }
                0x3C => {
                    self.state = S::ScriptDataDoubleEscapedLessThanSign;
                    self.emit_chars("<", sink);
                }
                0 => {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.emit_chars("\u{FFFD}", sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.emit_code_point(cp, sink);
                }
            },
            S::ScriptDataDoubleEscapedDashDash => match cp {
                0x2D => self.emit_chars("-", sink),
                0x3C => {
                    self.state = S::ScriptDataDoubleEscapedLessThanSign;
                    self.emit_chars("<", sink);
                }
                0x3E => {
                    self.state = S::ScriptData;
                    self.emit_chars(">", sink);
                }
                0 => {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.emit_chars("\u{FFFD}", sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.emit_code_point(cp, sink);
                }
            },
            S::ScriptDataDoubleEscapedLessThanSign => {
                if cp == 0x2F {
                    self.state = S::ScriptDataDoubleEscapeEnd;
                    self.emit_chars("/", sink);
                } else {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::ScriptDataDoubleEscapeEnd => {
                if self.starts_with("script", false) && matches!(self.peek(6), 0x20 | 0x0A | 0x09 | 0x0C | 0x2F | 0x3E) {
                    self.emit_code_point(cp, sink);
                    for _ in 0..6 {
                        let next = self.advance();
                        self.emit_code_point(next, sink);
                    }
                    self.state = S::ScriptDataEscaped;
                } else {
                    self.state = S::ScriptDataDoubleEscaped;
                    self.call_state(cp, sink);
                }
            }
            S::BeforeAttributeName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {}
                0x2F | 0x3E | EOF => {
                    self.state = S::AfterAttributeName;
                    self.call_state(cp, sink);
                }
                0x3D => {
                    self.create_attr("=");
                    self.state = S::AttributeName;
                }
                _ => {
                    self.create_attr("");
                    self.state = S::AttributeName;
                    self.call_state(cp, sink);
                }
            },
            S::AttributeName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C | 0x2F | 0x3E | EOF => {
                    self.leave_attr_name(sink);
                    if self.paused {
                        return;
                    }
                    self.leave_attr_value();
                    self.state = S::AfterAttributeName;
                    self.call_state(cp, sink);
                }
                0x3D => {
                    self.leave_attr_name(sink);
                    if self.paused {
                        return;
                    }
                    self.leave_attr_value();
                    self.state = S::BeforeAttributeValue;
                }
                0 => self.attr.name.push(REPLACEMENT),
                _ => self.attr.name.push(lower(cp)),
            },
            S::AfterAttributeName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {}
                0x2F => self.state = S::SelfClosingStartTag,
                0x3D => self.state = S::BeforeAttributeValue,
                0x3E => {
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.create_attr("");
                    self.state = S::AttributeName;
                    self.call_state(cp, sink);
                }
            },
            S::BeforeAttributeValue => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {}
                0x22 => self.state = S::AttributeValueDoubleQuoted,
                0x27 => self.state = S::AttributeValueSingleQuoted,
                0x3E => {
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                _ => {
                    self.state = S::AttributeValueUnquoted;
                    self.call_state(cp, sink);
                }
            },
            S::AttributeValueDoubleQuoted | S::AttributeValueSingleQuoted => {
                let quote = if self.state == S::AttributeValueDoubleQuoted { 0x22 } else { 0x27 };
                match cp {
                    c if c == quote => self.state = S::AfterAttributeValueQuoted,
                    0x26 => self.start_character_reference(),
                    0 => self.attr.value.push(REPLACEMENT),
                    EOF => self.emit_eof(sink),
                    _ => self.attr.value.push(ch(cp)),
                }
            }
            S::AttributeValueUnquoted => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {
                    self.leave_attr_value();
                    self.state = S::BeforeAttributeName;
                }
                0x26 => self.start_character_reference(),
                0x3E => {
                    self.leave_attr_value();
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                0 => self.attr.value.push(REPLACEMENT),
                EOF => self.emit_eof(sink),
                _ => self.attr.value.push(ch(cp)),
            },
            S::AfterAttributeValueQuoted => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {
                    self.leave_attr_value();
                    self.state = S::BeforeAttributeName;
                }
                0x2F => {
                    self.leave_attr_value();
                    self.state = S::SelfClosingStartTag;
                }
                0x3E => {
                    self.leave_attr_value();
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::BeforeAttributeName;
                    self.call_state(cp, sink);
                }
            },
            S::SelfClosingStartTag => match cp {
                0x3E => {
                    self.tag().self_closing = true;
                    self.state = S::Data;
                    self.emit_current_tag(sink);
                }
                EOF => self.emit_eof(sink),
                _ => {
                    self.state = S::BeforeAttributeName;
                    self.call_state(cp, sink);
                }
            },
            S::BogusComment => match cp {
                0x3E => {
                    self.state = S::Data;
                    self.emit_comment(sink);
                }
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                0 => self.comment().push(REPLACEMENT),
                _ => self.comment().push(ch(cp)),
            },
            S::MarkupDeclarationOpen => {
                if self.consume_sequence("--", true) {
                    self.current = Current::Comment(String::new());
                    self.state = S::CommentStart;
                } else if self.consume_sequence("doctype", false) {
                    self.state = S::Doctype;
                } else if self.consume_sequence("[CDATA[", true) {
                    if sink.in_foreign_node() {
                        self.state = S::CdataSection;
                    } else {
                        self.current = Current::Comment("[CDATA[".into());
                        self.state = S::BogusComment;
                    }
                } else {
                    self.current = Current::Comment(String::new());
                    self.state = S::BogusComment;
                    self.call_state(cp, sink);
                }
            }
            S::CommentStart => match cp {
                0x2D => self.state = S::CommentStartDash,
                0x3E => {
                    self.state = S::Data;
                    self.emit_comment(sink);
                }
                _ => {
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::CommentStartDash => match cp {
                0x2D => self.state = S::CommentEnd,
                0x3E => {
                    self.state = S::Data;
                    self.emit_comment(sink);
                }
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.comment().push('-');
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::Comment => match cp {
                0x2D => self.state = S::CommentEndDash,
                0x3C => {
                    self.comment().push('<');
                    self.state = S::CommentLessThanSign;
                }
                0 => self.comment().push(REPLACEMENT),
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                _ => self.comment().push(ch(cp)),
            },
            S::CommentLessThanSign => match cp {
                0x21 => {
                    self.comment().push('!');
                    self.state = S::CommentLessThanSignBang;
                }
                0x3C => self.comment().push('<'),
                _ => {
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::CommentLessThanSignBang => {
                if cp == 0x2D {
                    self.state = S::CommentLessThanSignBangDash;
                } else {
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            }
            S::CommentLessThanSignBangDash => {
                if cp == 0x2D {
                    self.state = S::CommentLessThanSignBangDashDash;
                } else {
                    self.state = S::CommentEndDash;
                    self.call_state(cp, sink);
                }
            }
            S::CommentLessThanSignBangDashDash => {
                self.state = S::CommentEnd;
                self.call_state(cp, sink);
            }
            S::CommentEndDash => match cp {
                0x2D => self.state = S::CommentEnd,
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.comment().push('-');
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::CommentEnd => match cp {
                0x3E => {
                    self.state = S::Data;
                    self.emit_comment(sink);
                }
                0x21 => self.state = S::CommentEndBang,
                0x2D => self.comment().push('-'),
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.comment().push_str("--");
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::CommentEndBang => match cp {
                0x2D => {
                    self.comment().push_str("--!");
                    self.state = S::CommentEndDash;
                }
                0x3E => {
                    self.state = S::Data;
                    self.emit_comment(sink);
                }
                EOF => {
                    self.emit_comment(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.comment().push_str("--!");
                    self.state = S::Comment;
                    self.call_state(cp, sink);
                }
            },
            S::Doctype => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => self.state = S::BeforeDoctypeName,
                0x3E => {
                    self.state = S::BeforeDoctypeName;
                    self.call_state(cp, sink);
                }
                EOF => {
                    self.current = Current::Doctype(Doctype { name: None, force_quirks: true, public_id: None, system_id: None });
                    self.emit_doctype(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.state = S::BeforeDoctypeName;
                    self.call_state(cp, sink);
                }
            },
            S::BeforeDoctypeName => {
                let new = |name: Option<String>, force_quirks: bool| Current::Doctype(Doctype { name, force_quirks, public_id: None, system_id: None });
                if is_upper(cp) {
                    self.current = new(Some(lower(cp).to_string()), false);
                    self.state = S::DoctypeName;
                } else {
                    match cp {
                        0x20 | 0x0A | 0x09 | 0x0C => {}
                        0 => {
                            self.current = new(Some(REPLACEMENT.to_string()), false);
                            self.state = S::DoctypeName;
                        }
                        0x3E => {
                            self.current = new(None, true);
                            self.emit_doctype(sink);
                            self.state = S::Data;
                        }
                        EOF => {
                            self.current = new(None, true);
                            self.emit_doctype(sink);
                            self.emit_eof(sink);
                        }
                        _ => {
                            self.current = new(Some(ch(cp).to_string()), false);
                            self.state = S::DoctypeName;
                        }
                    }
                }
            }
            S::DoctypeName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => self.state = S::AfterDoctypeName,
                0x3E => {
                    self.state = S::Data;
                    self.emit_doctype(sink);
                }
                0 => self.doctype().name.get_or_insert_with(String::new).push(REPLACEMENT),
                EOF => {
                    self.doctype().force_quirks = true;
                    self.emit_doctype(sink);
                    self.emit_eof(sink);
                }
                _ => self.doctype().name.get_or_insert_with(String::new).push(lower(cp)),
            },
            S::AfterDoctypeName => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {}
                0x3E => {
                    self.state = S::Data;
                    self.emit_doctype(sink);
                }
                EOF => {
                    self.doctype().force_quirks = true;
                    self.emit_doctype(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    if self.consume_sequence("public", false) {
                        self.state = S::AfterDoctypePublicKeyword;
                    } else if self.consume_sequence("system", false) {
                        self.state = S::AfterDoctypeSystemKeyword;
                    } else {
                        self.doctype().force_quirks = true;
                        self.state = S::BogusDoctype;
                        self.call_state(cp, sink);
                    }
                }
            },
            S::AfterDoctypePublicKeyword | S::BeforeDoctypePublicIdentifier | S::AfterDoctypeSystemKeyword | S::BeforeDoctypeSystemIdentifier => {
                let public = matches!(self.state, S::AfterDoctypePublicKeyword | S::BeforeDoctypePublicIdentifier);
                let keyword = matches!(self.state, S::AfterDoctypePublicKeyword | S::AfterDoctypeSystemKeyword);
                match cp {
                    0x20 | 0x0A | 0x09 | 0x0C => {
                        if keyword {
                            self.state = if public { S::BeforeDoctypePublicIdentifier } else { S::BeforeDoctypeSystemIdentifier };
                        }
                    }
                    0x22 | 0x27 => {
                        let double = cp == 0x22;
                        if public {
                            self.doctype().public_id = Some(String::new());
                            self.state = if double { S::DoctypePublicIdentifierDoubleQuoted } else { S::DoctypePublicIdentifierSingleQuoted };
                        } else {
                            self.doctype().system_id = Some(String::new());
                            self.state = if double { S::DoctypeSystemIdentifierDoubleQuoted } else { S::DoctypeSystemIdentifierSingleQuoted };
                        }
                    }
                    0x3E => {
                        self.doctype().force_quirks = true;
                        self.state = S::Data;
                        self.emit_doctype(sink);
                    }
                    EOF => {
                        self.doctype().force_quirks = true;
                        self.emit_doctype(sink);
                        self.emit_eof(sink);
                    }
                    _ => {
                        self.doctype().force_quirks = true;
                        self.state = S::BogusDoctype;
                        self.call_state(cp, sink);
                    }
                }
            }
            S::DoctypePublicIdentifierDoubleQuoted
            | S::DoctypePublicIdentifierSingleQuoted
            | S::DoctypeSystemIdentifierDoubleQuoted
            | S::DoctypeSystemIdentifierSingleQuoted => {
                let public = matches!(self.state, S::DoctypePublicIdentifierDoubleQuoted | S::DoctypePublicIdentifierSingleQuoted);
                let quote = if matches!(self.state, S::DoctypePublicIdentifierDoubleQuoted | S::DoctypeSystemIdentifierDoubleQuoted) { 0x22 } else { 0x27 };
                let push = |this: &mut Self, c: char| {
                    let doctype = this.doctype();
                    let id = if public { &mut doctype.public_id } else { &mut doctype.system_id };
                    id.get_or_insert_with(String::new).push(c);
                };
                match cp {
                    c if c == quote => self.state = if public { S::AfterDoctypePublicIdentifier } else { S::AfterDoctypeSystemIdentifier },
                    0 => push(self, REPLACEMENT),
                    0x3E => {
                        self.doctype().force_quirks = true;
                        self.emit_doctype(sink);
                        self.state = S::Data;
                    }
                    EOF => {
                        self.doctype().force_quirks = true;
                        self.emit_doctype(sink);
                        self.emit_eof(sink);
                    }
                    _ => push(self, ch(cp)),
                }
            }
            S::AfterDoctypePublicIdentifier | S::BetweenDoctypePublicAndSystemIdentifiers => {
                let after = self.state == S::AfterDoctypePublicIdentifier;
                match cp {
                    0x20 | 0x0A | 0x09 | 0x0C => {
                        if after {
                            self.state = S::BetweenDoctypePublicAndSystemIdentifiers;
                        }
                    }
                    0x3E => {
                        self.state = S::Data;
                        self.emit_doctype(sink);
                    }
                    0x22 | 0x27 => {
                        self.doctype().system_id = Some(String::new());
                        self.state = if cp == 0x22 { S::DoctypeSystemIdentifierDoubleQuoted } else { S::DoctypeSystemIdentifierSingleQuoted };
                    }
                    EOF => {
                        self.doctype().force_quirks = true;
                        self.emit_doctype(sink);
                        self.emit_eof(sink);
                    }
                    _ => {
                        self.doctype().force_quirks = true;
                        self.state = S::BogusDoctype;
                        self.call_state(cp, sink);
                    }
                }
            }
            S::AfterDoctypeSystemIdentifier => match cp {
                0x20 | 0x0A | 0x09 | 0x0C => {}
                0x3E => {
                    self.emit_doctype(sink);
                    self.state = S::Data;
                }
                EOF => {
                    self.doctype().force_quirks = true;
                    self.emit_doctype(sink);
                    self.emit_eof(sink);
                }
                _ => {
                    self.state = S::BogusDoctype;
                    self.call_state(cp, sink);
                }
            },
            S::BogusDoctype => match cp {
                0x3E => {
                    self.emit_doctype(sink);
                    self.state = S::Data;
                }
                EOF => {
                    self.emit_doctype(sink);
                    self.emit_eof(sink);
                }
                _ => {}
            },
            S::CdataSection => match cp {
                0x5D => self.state = S::CdataSectionBracket,
                EOF => self.emit_eof(sink),
                _ => self.emit_code_point(cp, sink),
            },
            S::CdataSectionBracket => {
                if cp == 0x5D {
                    self.state = S::CdataSectionEnd;
                } else {
                    self.emit_chars("]", sink);
                    self.state = S::CdataSection;
                    self.call_state(cp, sink);
                }
            }
            S::CdataSectionEnd => match cp {
                0x3E => self.state = S::Data,
                0x5D => self.emit_chars("]", sink),
                _ => {
                    self.emit_chars("]]", sink);
                    self.state = S::CdataSection;
                    self.call_state(cp, sink);
                }
            },
            S::CharacterReference => self.state_character_reference(sink),
            S::AmbiguousAmpersand => {
                if is_alnum(cp) {
                    self.flush_reference_code_point(cp, sink);
                } else {
                    self.state = self.return_state;
                    self.call_state(cp, sink);
                }
            }
        }
    }
}
