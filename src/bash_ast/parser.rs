use super::jsre::{lre, Re};
use super::{Node, N};
use std::cell::RefCell;
use std::collections::{HashMap, HashSet};
use std::rc::Rc;

pub struct Abort;
type R<T> = Result<T, Abort>;

const EMPTY: char = '\0';

pub const SW_SE: u32 = 1;
pub const SW_IE: u32 = 2;
pub const SW_OE: u32 = 4;
pub const SW_AE: u32 = 8;
pub const SW_CE: u32 = 16;
pub const SW_PE: u32 = 32;
pub const SW_HE: u32 = 512;
pub const SW_XE: u32 = 64;
pub const SW_J: u32 = 1024;
pub const SW_LE: u32 = 65536;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Ctx {
    pub se_xe_off: bool,
    pub no_ce: bool,
    pub no_ae: bool,
    pub pe_ctx: bool,
    pub no_misreading: bool,
}

thread_local! {
    pub static CTX: RefCell<Ctx> = RefCell::new(Ctx::default());
    static PARSED: RefCell<std::collections::VecDeque<Parsed>> = const { RefCell::new(std::collections::VecDeque::new()) };
}

struct Parsed {
    src: String,
    ctx: Ctx,
    root: Option<N>,
    asked: u32,
    answers: u32,
}

const PARSES_KEPT: usize = 32;
const PARSE_KEPT_MAX_BYTES: usize = 16 * 1024;

pub fn with_ctx<T>(change: impl FnOnce(&mut Ctx), run: impl FnOnce() -> T) -> T {
    let old = CTX.with(|c| *c.borrow());
    CTX.with(|c| change(&mut c.borrow_mut()));
    let out = run();
    CTX.with(|c| *c.borrow_mut() = old);
    out
}

fn read_switches(asked: u32, src: &str) -> u32 {
    let ctx = CTX.with(|c| *c.borrow());
    let mut r = 0;
    if asked & SW_SE != 0 && !ctx.se_xe_off {
        r |= SW_SE;
    }
    if asked & SW_IE != 0 {
        r |= SW_IE;
    }
    if asked & SW_OE != 0 {
        r |= SW_OE;
    }
    if asked & SW_AE != 0 && !ctx.no_ae && dollar_dollar_open().is_match(src) {
        r |= SW_AE;
    }
    if asked & SW_CE != 0 && !ctx.no_ce {
        r |= SW_CE;
    }
    if asked & SW_PE != 0 && ctx.pe_ctx && !ctx.no_ce {
        r |= SW_PE;
    }
    if asked & SW_HE != 0 {
        r |= SW_HE;
    }
    if asked & SW_XE != 0 && !ctx.se_xe_off {
        r |= SW_XE;
    }
    if asked & SW_J != 0 {
        r |= SW_J;
    }
    if asked & SW_LE != 0 {
        r |= SW_LE;
    }
    r
}

lre!(pub dollar_dollar_open, r"\$\$[({[]", "");
lre!(pub re_numeric, r"^-?\d+$", "");
lre!(pub re_digits, r"^\d+$", "");

pub fn misreading_text(key: &str) -> &'static str {
    match key {
        "words_after_test" => "Text after a closing ] in this command can't be checked before it runs",
        "words_after_redirect" => "Words after a redirect in this command can't be checked before it runs",
        "reserved_word_after_prefix" => "A shell keyword or opening brace in this command can't be checked before it runs",
        "cat_heredoc_may_be_empty" => "Part of this command comes from a $(cat <<\u{2026}) here-document and would be missing if cat failed, so the command can't be checked before it runs. Write that text into a file first, or use a quoted-delimiter here-document without $(...).",
        "equals_in_test" => "Text right after an = inside [[ ]] in this command can't be checked before it runs",
        "hash_in_test" => "Text after a # inside [ ] or [[ ]] in this command can't be checked before it runs",
        "hash_in_for_list" => "Text after a # in a for or select list in this command can't be checked before it runs",
        "digits_before_redirect" => "Your shell may read the digits just before a redirect in this command differently from Claude Code, so it can't be checked before it runs. To pass the digits as an argument, put a space before the redirect.",
        "dollar_quote_string" => "A $'\u{2026}' string in this command may hide code that can't be checked before it runs",
        "brace_text_read_again" => "Text in or next to a brace pattern in this command can't be checked before it runs",
        "pattern_flag" => "A $ followed by ~ in this command may make zsh read a value as a pattern, which may run code that can't be checked before it runs",
        "quoted_code_in_subscript" => "Quoted text in square brackets in this command may run as code that can't be checked before it runs",
        "bracket_word" => "A bracket word or a ( ) list in this command can't be checked before it runs: your shell may read it as going on past where Claude Code ended it",
        _ => "",
    }
}

#[derive(Clone)]
pub struct Tok {
    pub ty: &'static str,
    pub value: String,
    pub start: usize,
    pub end: usize,
}

#[derive(Clone)]
struct Heredoc {
    delim: String,
    strip_tabs: bool,
    quoted: bool,
    body_start: usize,
    body_end: usize,
    end_start: usize,
    end_end: usize,
}

pub struct P {
    pub src: String,
    chars: Vec<char>,
    byte_of: Vec<usize>,
    len: usize,
    i: usize,
    heredocs: Vec<Heredoc>,
    zsh_cond_paren_diff: bool,
    dollar_ends: HashMap<usize, usize>,
    dollar_starts: Vec<usize>,
    src_bytes: usize,
    node_count: usize,
    in_backtick: i32,
    in_dquote: i32,
    stop_token: Option<&'static str>,
    saw_if_or_loop: bool,
    misreading: Option<&'static str>,
    dollar_quotes: Option<Vec<usize>>,
    quoted_code: Option<Vec<usize>>,
    plain_quoted_code: Option<Vec<usize>>,
    bracket_offsets: Option<Vec<usize>>,
    quote_offsets: Option<Vec<usize>>,
    quote_or_backslash_offsets: Option<Vec<usize>>,
    operands_read: HashSet<usize>,
    subscript_read: i64,
    zsh_brace_diff: bool,
    dollar_operand_diff: bool,
    keyword_desync: bool,
    pub asked: u32,
    pub answers: u32,
    zsh_math_closes_alike: bool,
    zsh_math_diff: bool,
    in_for_head: bool,
}

pub struct ParseOut {
    pub root: Option<N>,
    pub asked: u32,
    pub answers: u32,
}

pub fn parse(src: &str) -> ParseOut {
    let ctx = CTX.with(|c| *c.borrow());
    let kept = src.len() <= PARSE_KEPT_MAX_BYTES;
    if kept {
        let hit = PARSED.with(|cache| {
            let mut cache = cache.borrow_mut();
            let at = cache.iter().position(|entry| entry.ctx == ctx && entry.src == src)?;
            let entry = cache.remove(at)?;
            let out = ParseOut { root: entry.root.clone(), asked: entry.asked, answers: entry.answers };
            cache.push_front(entry);
            Some(out)
        });
        if let Some(out) = hit {
            return out;
        }
    }
    let out = parse_uncached(src);
    if kept {
        PARSED.with(|cache| {
            let mut cache = cache.borrow_mut();
            if cache.len() >= PARSES_KEPT {
                cache.pop_back();
            }
            cache.push_front(Parsed { src: src.to_string(), ctx, root: out.root.clone(), asked: out.asked, answers: out.answers });
        });
    }
    out
}

fn parse_uncached(src: &str) -> ParseOut {
    let src_bytes = src.len();
    if src_bytes >= 67_108_864 {
        return ParseOut { root: None, asked: 0, answers: 0 };
    }
    let chars: Vec<char> = src.chars().collect();
    let mut byte_of = Vec::with_capacity(chars.len() + 1);
    let mut b = 0;
    for c in &chars {
        byte_of.push(b);
        b += c.len_utf8();
    }
    byte_of.push(b);
    let mut p = P {
        src: src.to_string(),
        len: chars.len(),
        chars,
        byte_of,
        i: 0,
        heredocs: Vec::new(),
        zsh_cond_paren_diff: false,
        dollar_ends: HashMap::new(),
        dollar_starts: Vec::new(),
        src_bytes,
        node_count: 0,
        in_backtick: 0,
        in_dquote: 0,
        stop_token: None,
        saw_if_or_loop: false,
        misreading: None,
        dollar_quotes: None,
        quoted_code: None,
        plain_quoted_code: None,
        bracket_offsets: None,
        quote_offsets: None,
        quote_or_backslash_offsets: None,
        operands_read: HashSet::new(),
        subscript_read: 0,
        zsh_brace_diff: src.contains("$\\\n"),
        dollar_operand_diff: false,
        keyword_desync: false,
        asked: 0,
        answers: 0,
        zsh_math_closes_alike: false,
        zsh_math_diff: false,
        in_for_head: false,
    };
    let root = p.dn().ok().flatten();
    ParseOut { root, asked: p.asked, answers: p.answers }
}

fn word_char(c: char) -> bool {
    c.is_ascii_alphanumeric()
        || matches!(c, '_' | '/' | '.' | '-' | '+' | ':' | '@' | '%' | ',' | '~' | '^' | '?' | '*' | '!' | '=' | '[' | ']')
        || (c as u32) >= 0x80
}
fn word_start_char(c: char) -> bool {
    word_char(c) || c == '\\'
}
fn delim_char(c: char) -> bool {
    matches!(c, EMPTY | ' ' | '\t' | '\n' | '\r' | ';' | '&' | '|' | '(' | ')' | '<' | '>')
}
fn delim_not_paren(c: char) -> bool {
    delim_char(c) && c != '('
}
fn is_alpha_(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_'
}
fn is_word(c: char) -> bool {
    is_alpha_(c) || c.is_ascii_digit()
}
fn is_digit(c: char) -> bool {
    c.is_ascii_digit()
}
fn is_hex(c: char) -> bool {
    c.is_ascii_hexdigit()
}
fn is_base_digit(c: char) -> bool {
    is_word(c) || c == '@'
}
fn heredoc_delim_char(c: char) -> bool {
    !matches!(c, EMPTY | ' ' | '\t' | '\n' | '<' | '>' | '|' | '&' | ';' | '(' | ')' | '\'' | '"' | '`' | '\\')
}
fn high(c: char) -> bool {
    c != EMPTY && (c as u32) >= 0x80
}
fn special_param(c: char) -> bool {
    matches!(c, '?' | '$' | '@' | '*' | '#' | '-' | '!' | '_')
}
fn dollar_flag(c: char) -> bool {
    matches!(c, '#' | '^' | '=' | '~' | '+')
}

const SFS: [&str; 15] = ["if", "then", "elif", "else", "fi", "while", "until", "for", "in", "do", "done", "case", "esac", "function", "select"];
fn is_sfs(s: &str) -> bool {
    SFS.contains(&s)
}
fn is_kt(s: &str) -> bool {
    is_sfs(s) || matches!(s, "{" | "}" | "!" | "[[" | "]]" | "time" | "coproc")
}
fn is_decl(s: &str) -> bool {
    matches!(s, "export" | "declare" | "typeset" | "readonly" | "local")
}

fn ml(v: &[N]) -> R<&N> {
    v.last().ok_or(Abort)
}

impl P {
    fn b(&self) -> usize {
        self.byte_of[self.i]
    }
    fn c(&self) -> char {
        if self.i < self.len { self.chars[self.i] } else { EMPTY }
    }
    fn cn(&self, n: usize) -> char {
        if self.i + n < self.len { self.chars[self.i + n] } else { EMPTY }
    }
    fn at(&self, i: usize) -> char {
        if i < self.len { self.chars[i] } else { EMPTY }
    }
    fn adv(&mut self) {
        if self.i < self.len {
            self.i += 1;
        } else {
            self.i += 1;
        }
    }
    fn slice(&self, a: usize, b: usize) -> String {
        let b = b.min(self.len);
        if a >= b { String::new() } else { self.chars[a..b].iter().collect() }
    }
    fn starts_with_at(&self, s: &str, at: usize) -> bool {
        let mut k = at;
        for ch in s.chars() {
            if self.at(k) != ch || k >= self.len {
                return false;
            }
            k += 1;
        }
        true
    }
    fn char_of_byte(&self, byte: usize) -> usize {
        match self.byte_of.binary_search(&byte) {
            Ok(i) => i,
            Err(i) => i,
        }
    }

    fn mark(&self) -> usize {
        self.i
    }
    fn reset(&mut self, m: usize) {
        self.i = m;
        self.forget_dollar_ends();
    }
    fn forget_dollar_ends(&mut self) {
        while let Some(&top) = self.dollar_starts.last() {
            if top >= self.i {
                self.dollar_ends.remove(&top);
                self.dollar_starts.pop();
            } else {
                break;
            }
        }
    }
    fn set_dollar_end(&mut self, start: usize, end: usize) {
        self.dollar_ends.insert(start, end);
        self.dollar_starts.push(start);
    }

    fn skip_ws(&mut self) {
        while self.i < self.len {
            let n = self.chars[self.i];
            if n == ' ' || n == '\t' || n == '\r' {
                self.adv();
            } else if n == '\\' {
                if self.at(self.i + 1) == '\n' {
                    self.adv();
                    self.adv();
                } else {
                    break;
                }
            } else {
                break;
            }
        }
    }
    fn skip_blanks(&mut self) {
        while self.i < self.len {
            let n = self.chars[self.i];
            if n == ' ' || n == '\t' {
                self.adv();
            } else if n == '\\' && self.at(self.i + 1) == '\n' {
                self.adv();
                self.adv();
            } else {
                break;
            }
        }
    }

    fn tk(&self, ty: &'static str, value: &str, start: usize) -> Tok {
        Tok { ty, value: value.to_string(), start, end: self.b() }
    }

    fn tok(&mut self, mode: &str) -> Tok {
        self.skip_ws();
        let r = self.b();
        if self.i >= self.len {
            return Tok { ty: "EOF", value: String::new(), start: r, end: r };
        }
        let t = self.c();
        let s = self.cn(1);
        let i = self.cn(2);
        if t == '\n' {
            self.adv();
            return self.tk("NEWLINE", "\n", r);
        }
        if t == '#' {
            let a = if self.i > 0 { self.chars[self.i - 1] } else { EMPTY };
            if a == EMPTY || " \t\n;&|<>()`".contains(a) {
                let l = self.i;
                while self.i < self.len && self.chars[self.i] != '\n' {
                    self.adv();
                }
                let v = self.slice(l, self.i);
                return Tok { ty: "COMMENT", value: v, start: r, end: self.b() };
            }
        }
        macro_rules! op {
            ($n:expr, $v:expr) => {{
                for _ in 0..$n {
                    self.adv();
                }
                return self.tk("OP", $v, r);
            }};
        }
        if t == '&' && s == '&' { op!(2, "&&") }
        if t == '|' && s == '|' { op!(2, "||") }
        if t == '|' && s == '&' { op!(2, "|&") }
        if t == ';' && s == ';' && i == '&' { op!(3, ";;&") }
        if t == ';' && s == ';' { op!(2, ";;") }
        if t == ';' && s == '&' { op!(2, ";&") }
        if t == '>' && s == '>' { op!(2, ">>") }
        if t == '>' && s == '&' && i == '-' { op!(3, ">&-") }
        if t == '>' && s == '&' { op!(2, ">&") }
        if t == '>' && s == '|' { op!(2, ">|") }
        if t == '&' && s == '>' && i == '>' { op!(3, "&>>") }
        if t == '&' && s == '>' { op!(2, "&>") }
        if t == '<' && s == '<' && i == '<' { op!(3, "<<<") }
        if t == '<' && s == '<' && i == '-' { op!(3, "<<-") }
        if t == '<' && s == '<' { op!(2, "<<") }
        if t == '<' && s == '&' && i == '-' { op!(3, "<&-") }
        if t == '<' && s == '&' { op!(2, "<&") }
        if t == '<' && s == '(' {
            self.adv();
            self.adv();
            return self.tk("LT_PAREN", "<(", r);
        }
        if t == '>' && s == '(' {
            self.adv();
            self.adv();
            return self.tk("GT_PAREN", ">(", r);
        }
        if t == '(' && s == '(' { op!(2, "((") }
        if t == ')' && s == ')' { op!(2, "))") }
        if matches!(t, '|' | '&' | ';' | '>' | '<') {
            self.adv();
            let v = t.to_string();
            return self.tk("OP", &v, r);
        }
        if t == '(' || t == ')' {
            self.adv();
            let v = t.to_string();
            return self.tk("OP", &v, r);
        }
        if mode == "cmd" {
            if t == '[' {
                let mut a = false;
                let skip = |p: &P, mut d: usize, a: &mut bool| -> usize {
                    while p.at(d) == '\\' {
                        if p.at(d + 1) == '\n' {
                            d += 2;
                            *a = true;
                        } else if p.at(d + 1) == '\r' && p.at(d + 2) == '\n' {
                            d += 3;
                            *a = true;
                        } else {
                            break;
                        }
                    }
                    d
                };
                let f = skip(self, self.i + 1, &mut a);
                if self.at(f) == '[' {
                    let d = skip(self, f + 1, &mut a);
                    if a && self.at(d) == '(' {
                        self.zsh_cond_paren_diff = true;
                    }
                }
            }
            if t == '[' && s == '[' && (i == ' ' || i == '\t' || i == '\n' || i == EMPTY || i == '(') {
                if i == '(' {
                    self.zsh_cond_paren_diff = true;
                }
                op!(2, "[[")
            }
            if t == '[' { op!(1, "[") }
            if t == '{' && (s == ' ' || s == '\t' || s == '\n') { op!(1, "{") }
            if t == '}' { op!(1, "}") }
            if t == '!' && (s == ' ' || s == '\t') { op!(1, "!") }
        }
        if t == '"' {
            self.adv();
            return self.tk("DQUOTE", "\"", r);
        }
        if t == '\'' {
            let a = self.i;
            self.adv();
            while self.i < self.len && self.chars[self.i] != '\'' {
                self.adv();
            }
            if self.i < self.len {
                self.adv();
            }
            let v = self.slice(a, self.i);
            return Tok { ty: "SQUOTE", value: v, start: r, end: self.b() };
        }
        if t == '$' {
            if s == '(' && i == '(' {
                self.adv();
                self.adv();
                self.adv();
                return self.tk("DOLLAR_DPAREN", "$((", r);
            }
            if s == '(' {
                self.adv();
                self.adv();
                return self.tk("DOLLAR_PAREN", "$(", r);
            }
            if s == '{' {
                self.adv();
                self.adv();
                return self.tk("DOLLAR_BRACE", "${", r);
            }
            if s == '\'' {
                let a = self.i;
                self.adv();
                self.adv();
                while self.i < self.len && self.chars[self.i] != '\'' {
                    if self.chars[self.i] == '\\' && self.i + 1 < self.len {
                        self.adv();
                    }
                    self.adv();
                }
                if self.i < self.len {
                    self.adv();
                }
                let v = self.slice(a, self.i);
                return Tok { ty: "ANSI_C", value: v, start: r, end: self.b() };
            }
            self.adv();
            return self.tk("DOLLAR", "$", r);
        }
        if t == '`' {
            self.adv();
            return self.tk("BACKTICK", "`", r);
        }
        if is_digit(t) {
            let mut a = self.i;
            while a < self.len && is_digit(self.chars[a]) {
                a += 1;
            }
            let l = if a < self.len { self.chars[a] } else { EMPTY };
            if l == '>' || l == '<' {
                let f = self.i;
                while self.i < a {
                    self.adv();
                }
                let v = self.slice(f, self.i);
                return Tok { ty: "WORD", value: v, start: r, end: self.b() };
            }
        }
        if word_start_char(t) || t == '{' || t == '}' {
            let a = self.i;
            while self.i < self.len {
                let l = self.chars[self.i];
                if l == '\\' {
                    if self.i + 1 >= self.len {
                        break;
                    }
                    self.adv();
                    self.adv();
                    continue;
                }
                if !word_char(l) && l != '{' && l != '}' && l != '#' {
                    break;
                }
                self.adv();
            }
            if self.i > a {
                let l = self.slice(a, self.i);
                if re_numeric().is_match(&l) {
                    return Tok { ty: "NUMBER", value: l, start: r, end: self.b() };
                }
                return Tok { ty: "WORD", value: l, start: r, end: self.b() };
            }
        }
        self.adv();
        let v = t.to_string();
        self.tk("WORD", &v, r)
    }

    fn budget(&mut self) -> R<()> {
        self.node_count += 1;
        if self.node_count > 50_000 {
            return Err(Abort);
        }
        Ok(())
    }

    fn u(&mut self, ty: &str, start: usize, end: usize, children: Vec<N>) -> R<N> {
        self.budget()?;
        let text = self.src.get(start..end).unwrap_or("").to_string();
        Ok(Rc::new(Node { ty: ty.to_string(), text, start, end, children, misreading: None, keyword_after_prefix: false }))
    }
    fn g(&mut self, ty: &str, t: &Tok) -> R<N> {
        self.u(ty, t.start, t.end, Vec::new())
    }
    fn z(&self, a: usize, b: usize) -> String {
        self.src.get(a..b).unwrap_or("").to_string()
    }
    fn sw(&mut self, n: u32) -> bool {
        if self.asked & n == 0 {
            self.asked |= n;
            self.answers |= read_switches(n, &self.src);
        }
        self.answers & n != 0
    }
    fn set_misreading(&mut self, m: &'static str) {
        if self.misreading.is_none() {
            self.misreading = Some(m);
        }
    }
}

lre!(pub re_cat_a, r#"^"\w+="#, "");
lre!(pub re_msg_flag, r"^(-a?m|--(message|body|title))$", "");
lre!(pub re_dash_flag, r"^--?\w", "");
lre!(pub re_echo_printf, r"^(echo|printf)$", "");
lre!(pub re_pipe_quoted, r#"^"(\w+=)?\|"$"#, "");
lre!(pub re_dash_nonspace, r"^-\S.*\n*$", "");
lre!(pub re_two_words, r"\S\s+\S", "");
lre!(pub re_quoted_heredoc_start, r#"^(?:'[^'\\\s()]+'|"[^"$`\\\s()]+")$"#, "");
lre!(pub re_assign_head, r"^[A-Za-z_\u0080-\uffff][A-Za-z0-9_\u0080-\uffff]*(?:\[.*\])?\+?=", "s");
lre!(pub re_redirect_type, r"^[<>&|]+-?$", "");
lre!(pub re_close_redirect, r"^[<>]&-$", "");
lre!(pub re_arg_type, r"^(?:word|number|concatenation|string|raw_string)$", "");

fn with_misreading(n: &N, m: &'static str) -> N {
    Rc::new(Node {
        ty: n.ty.clone(),
        text: n.text.clone(),
        start: n.start,
        end: n.end,
        children: n.children.clone(),
        misreading: Some(m),
        keyword_after_prefix: n.keyword_after_prefix,
    })
}

fn is_redirect_type(ty: &str) -> bool {
    ty.ends_with("_redirect")
}

impl P {
    fn dn(&mut self) -> R<Option<N>> {
        let r = self.program()?;
        if self.node_count > 50_000 {
            return Ok(None);
        }
        let n = self.src.clone();
        if !self.zsh_math_diff {
            // for (const s of n.matchAll(/(\$+)(\[|\((?:\\\n)*\()?/g))
            let matcher = re_dollar_run();
            let spans = matcher.captures_all(&n);
            let mut t: Vec<usize> = Vec::new();
            for caps in spans {
                let (m0, _) = caps[0].unwrap();
                let (g1s, g1e) = caps[1].unwrap();
                let idx = self.char_of_byte(m0);
                let i = n[g1s..g1e].chars().count();
                let mut a = 0;
                while idx >= a + 1 && self.at(idx - a - 1) == '\\' {
                    a += 1;
                }
                let l = idx + i - 1;
                let f = caps[2].map(|(s2, e2)| n[s2..e2].contains('\n'));
                let has2 = caps[2].is_some();
                if has2 && (i as i64 - (a % 2) as i64).rem_euclid(2) == 1 && (f.unwrap_or(false) || !self.dollar_ends.contains_key(&l)) {
                    t.push(self.byte_of[l]);
                }
            }
            if !t.is_empty() {
                let mut s: Vec<N> = Vec::new();
                let mut stack: Vec<N> = vec![r.clone()];
                while let Some(a) = stack.pop() {
                    if matches!(a.ty.as_str(), "raw_string" | "ansi_c_string" | "comment" | "subscript") {
                        s.push(a);
                    } else {
                        for ch in &a.children {
                            stack.push(ch.clone());
                        }
                        if a.ty == "heredoc_redirect" {
                            if let Some(l) = self.quoted_heredoc_body(&a) {
                                s.push(l);
                            }
                        }
                    }
                }
                let uncovered = t.iter().any(|&a| !s.iter().any(|l| l.start <= a && a < l.end));
                self.zsh_math_diff = uncovered && self.sw(SW_CE);
            }
        }
        if dollar_dollar_open().is_match(&n) && self.sw(SW_AE) {
            self.dollar_operand_diff = true;
        }
        if n.contains("<<") && self.cat_heredoc_may_be_empty(&r) {
            self.set_misreading("cat_heredoc_may_be_empty");
        }
        if self.zsh_brace_diff || self.zsh_cond_paren_diff || self.dollar_operand_diff || self.zsh_math_diff || self.keyword_desync {
            let t = self.u("ERROR", r.start, r.end, vec![r.clone()])?;
            let s = match self.misreading {
                None => t,
                Some(m) => with_misreading(&t, m),
            };
            if self.keyword_desync {
                let mut out = Node {
                    ty: s.ty.clone(),
                    text: s.text.clone(),
                    start: s.start,
                    end: s.end,
                    children: s.children.clone(),
                    misreading: s.misreading,
                    keyword_after_prefix: true,
                };
                out.keyword_after_prefix = true;
                return Ok(Some(Rc::new(out)));
            }
            return Ok(Some(s));
        }
        Ok(Some(match self.misreading {
            None => r,
            Some(m) => with_misreading(&r, m),
        }))
    }

    fn cat_heredoc_may_be_empty(&self, e: &N) -> bool {
        for (r, n) in e.children.iter().enumerate() {
            let t = if r > 0 { e.children.get(r - 1) } else { None };
            let s = t.is_some_and(|t| t.end == n.start);
            let i = e.children.get(r + 1).is_some_and(|nx| nx.start == n.end) || (s && !t.unwrap().text.ends_with('='));
            let a = s || re_cat_a().is_match(&n.text) || re_msg_flag().is_match(t.map(|t| t.text.as_str()).unwrap_or(""));
            let l = re_dash_flag().is_match(t.map(|t| t.text.as_str()).unwrap_or("")) || re_echo_printf().is_match(&e.children[0].text);
            let hit = n.ty == "string"
                && n.children.iter().any(|f| {
                    let d: Vec<&N> = f.children.iter().filter(|x| x.ty == "redirected_statement").flat_map(|x| x.children.iter()).collect();
                    d.iter().any(|x| x.text == "cat")
                        && d.iter().flat_map(|x| x.children.iter()).any(|x| {
                            x.ty == "heredoc_body"
                                && (i
                                    || !re_pipe_quoted().is_match(&n.text.replacen(&f.text, "|", 1))
                                    || re_dash_nonspace().is_match(&x.text)
                                    || (!a && !x.text.trim().contains('\n') && !(l && re_two_words().is_match(&x.text))))
                        })
                });
            if hit || self.cat_heredoc_may_be_empty(n) {
                return true;
            }
        }
        false
    }

    fn quoted_heredoc_body(&self, e: &N) -> Option<N> {
        let n = e.children.first()?;
        let r = e.children.get(1)?;
        let t = e.children.get(e.children.len().checked_sub(2)?)?;
        let s = e.children.last()?;
        if r.ty == "heredoc_start"
            && re_quoted_heredoc_start().is_match(&r.text)
            && t.ty == "heredoc_body"
            && t.children.is_empty()
            && s.ty == "heredoc_end"
            && s.text == strip_ends(&r.text)
            && !e.children.iter().any(|c| c.ty == "ERROR")
            && e.text.get(e.text.find('\n').map(|k| k + 1).unwrap_or(0)..).unwrap_or("") == format!("{}{}", t.text, s.text)
            && heredoc_terminator_ok(&n.ty, &t.text, &s.text)
        {
            return Some(t.clone());
        }
        None
    }

    fn program(&mut self) -> R<N> {
        let mut n: Vec<N> = Vec::new();
        self.skip_ws();
        loop {
            let s = self.mark();
            if self.tok("cmd").ty == "NEWLINE" {
                self.skip_ws();
                continue;
            }
            self.reset(s);
            break;
        }
        let r = self.b();
        while self.i < self.len {
            let s = self.mark();
            let i = self.tok("cmd");
            if i.ty == "EOF" {
                break;
            }
            if i.ty == "NEWLINE" {
                continue;
            }
            if i.ty == "COMMENT" {
                n.push(self.g("comment", &i)?);
                continue;
            }
            self.reset(s);
            let a = self.stmt_list(None)?;
            let empty = a.is_empty();
            n.extend(a);
            if empty {
                let l = self.tok("cmd");
                if l.ty == "EOF" {
                    break;
                }
                if l.ty == "OP" && l.value == ";;" && !n.is_empty() {
                    continue;
                }
                n.push(self.u("ERROR", l.start, l.end, vec![])?);
            }
        }
        let t = if !n.is_empty() { self.src_bytes } else { r };
        self.u("program", r, t, n)
    }

    fn stmt_list(&mut self, stop: Option<&str>) -> R<Vec<N>> {
        let mut r: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            let t = self.mark();
            let s = self.tok("cmd");
            if s.ty == "EOF" {
                self.reset(t);
                break;
            }
            if s.ty == "NEWLINE" {
                if !self.heredocs.is_empty() {
                    self.read_heredoc_bodies()?;
                }
                continue;
            }
            if s.ty == "COMMENT" {
                r.push(self.g("comment", &s)?);
                continue;
            }
            if let Some(n) = stop {
                if s.ty == "OP" && s.value == n {
                    self.reset(t);
                    break;
                }
            }
            if s.ty == "OP" && matches!(s.value.as_str(), ")" | "}" | ";;" | ";&" | ";;&" | "))" | "]]" | "]") {
                self.reset(t);
                break;
            }
            if s.ty == "BACKTICK" && self.in_backtick > 0 {
                self.reset(t);
                break;
            }
            if s.ty == "WORD" && matches!(s.value.as_str(), "then" | "elif" | "else" | "fi" | "do" | "done" | "esac") {
                self.reset(t);
                break;
            }
            self.reset(t);
            let Some(i) = self.and_or()? else { break };
            r.push(i);
            self.skip_ws();
            let a = self.mark();
            let l = self.tok("cmd");
            if l.ty == "OP" && (l.value == ";" || l.value == "&") {
                let f = self.mark();
                let d = self.tok("cmd");
                self.reset(f);
                r.push(self.g(&l.value, &l)?);
                if d.ty == "EOF"
                    || (d.ty == "OP" && matches!(d.value.as_str(), ")" | "}" | ";;" | ";&" | ";;&"))
                    || (d.ty == "WORD" && matches!(d.value.as_str(), "then" | "elif" | "else" | "fi" | "do" | "done" | "esac"))
                {
                    continue;
                }
            } else if l.ty == "NEWLINE" {
                if !self.heredocs.is_empty() {
                    self.read_heredoc_bodies()?;
                }
                continue;
            } else {
                self.reset(a);
            }
        }
        Ok(r)
    }

    fn and_or(&mut self) -> R<Option<N>> {
        let Some(mut n) = self.pipeline()? else { return Ok(None) };
        loop {
            let r = self.mark();
            let t = self.tok("cmd");
            if t.ty == "OP" && (t.value == "&&" || t.value == "||") {
                let s = self.g(&t.value, &t)?;
                self.skip_newlines();
                let Some(i) = self.pipeline()? else {
                    n = self.u("ERROR", n.start, s.end, vec![n.clone(), s.clone()])?;
                    break;
                };
                if i.ty == "redirected_statement" && i.children.len() >= 2 {
                    let a = i.children[0].clone();
                    let l: Vec<N> = i.children[1..].to_vec();
                    let f = self.u("list", n.start, a.end, vec![n.clone(), s, a])?;
                    let d = ml(&l)?.clone();
                    let mut kids = vec![f.clone()];
                    kids.extend(l);
                    n = self.u("redirected_statement", f.start, d.end, kids)?;
                } else {
                    n = self.u("list", n.start, i.end, vec![n.clone(), s, i.clone()])?;
                }
            } else {
                self.reset(r);
                break;
            }
        }
        Ok(Some(n))
    }

    fn skip_newlines(&mut self) {
        loop {
            let n = self.mark();
            if self.tok("cmd").ty != "NEWLINE" {
                self.reset(n);
                break;
            }
        }
    }

    fn pipeline(&mut self) -> R<Option<N>> {
        let Some(n0) = self.stmt()? else { return Ok(None) };
        let mut r: Vec<N> = vec![n0];
        loop {
            let s = self.mark();
            let i = self.tok("cmd");
            if i.ty == "OP" && (i.value == "|" || i.value == "|&") {
                let a = self.g(&i.value, &i)?;
                self.skip_newlines();
                let Some(l) = self.stmt()? else {
                    r.push(a);
                    break;
                };
                if l.ty == "redirected_statement" && l.children.len() >= 2 && !r.is_empty() {
                    let f = l.children[0].clone();
                    let d: Vec<N> = l.children[1..].to_vec();
                    let mut ls = r.clone();
                    ls.push(a);
                    ls.push(f.clone());
                    let b = self.u("pipeline", ls[0].start, f.end, ls)?;
                    let h = ml(&d)?.clone();
                    let mut kids = vec![b.clone()];
                    kids.extend(d);
                    let p = self.u("redirected_statement", b.start, h.end, kids)?;
                    r.clear();
                    r.push(p);
                    continue;
                }
                r.push(a);
                r.push(l);
            } else {
                self.reset(s);
                break;
            }
        }
        if r.len() == 1 {
            return Ok(Some(r.remove(0)));
        }
        let t = ml(&r)?.clone();
        let s0 = r[0].start;
        Ok(Some(self.u("pipeline", s0, t.end, r)?))
    }

    fn stmt(&mut self) -> R<Option<N>> {
        self.skip_ws();
        let n = self.mark();
        let r = self.tok("cmd");
        if r.ty == "EOF" {
            self.reset(n);
            return Ok(None);
        }
        if r.ty == "OP" && r.value == "!" {
            let t = self.g("!", &r)?;
            let Some(s) = self.stmt()? else {
                return Ok(Some(self.u("negated_command", t.start, t.end, vec![t.clone()])?));
            };
            if s.ty == "redirected_statement" && s.children.len() >= 2 {
                let i = s.children[0].clone();
                let a: Vec<N> = s.children[1..].to_vec();
                let l = self.u("negated_command", t.start, i.end, vec![t, i])?;
                let f = ml(&a)?.clone();
                let mut kids = vec![l.clone()];
                kids.extend(a);
                return Ok(Some(self.u("redirected_statement", l.start, f.end, kids)?));
            }
            return Ok(Some(self.u("negated_command", t.start, s.end, vec![t, s.clone()])?));
        }
        if r.ty == "OP" && r.value == "(" {
            let t = self.g("(", &r)?;
            let s = self.stmt_list(Some(")"))?;
            let i = self.tok("cmd");
            let a = if i.ty == "OP" && i.value == ")" { self.g(")", &i)? } else { self.u(")", t.end, t.end, vec![])? };
            let mut kids = vec![t.clone()];
            kids.extend(s);
            kids.push(a.clone());
            let l = self.u("subshell", t.start, a.end, kids)?;
            return Ok(Some(self.redirects_after(l, false)?));
        }
        if r.ty == "OP" && r.value == "((" {
            let t = self.g("((", &r)?;
            let s = self.i;
            let i = self.arith_list("))", "var")?;
            self.skip_ws();
            let a = self.arith_close(s, ')', true)?;
            let mut l = vec![t.clone()];
            l.extend(i);
            if (self.c() != ')' || self.cn(1) != ')') && self.arith_resync(a, true) {
                l.push(self.u("))", t.end, t.end, vec![])?);
            }
            let f = self.tok("cmd");
            let d = if f.value == "))" { self.g("))", &f)? } else { self.u("))", t.end, t.end, vec![])? };
            l.push(d.clone());
            return Ok(Some(self.u("compound_statement", t.start, d.end, l)?));
        }
        if r.ty == "OP" && r.value == "{" {
            let t = self.g("{", &r)?;
            let s = self.stmt_list(Some("}"))?;
            let i = self.tok("cmd");
            let a = if i.ty == "OP" && i.value == "}" { self.g("}", &i)? } else { self.u("}", t.end, t.end, vec![])? };
            let mut kids = vec![t.clone()];
            kids.extend(s);
            kids.push(a.clone());
            let l = self.u("compound_statement", t.start, a.end, kids)?;
            return Ok(Some(self.redirects_after(l, false)?));
        }
        if r.ty == "OP" && (r.value == "[" || r.value == "[[") {
            let t = self.g(&r.value, &r)?;
            let s: &'static str = if r.value == "[" { "]" } else { "]]" };
            let i = self.mark();
            let mut a = self.test_expr(s)?;
            self.skip_ws();
            if r.value == "[" && self.c() != ']' {
                self.reset(i);
                let h = self.stop_token;
                self.stop_token = Some("]");
                let p = self.stmt()?;
                self.stop_token = h;
                match p {
                    Some(p) if p.ty == "redirected_statement" => a = Some(p),
                    _ => {
                        self.reset(i);
                        a = self.test_expr(s)?;
                    }
                }
                self.skip_ws();
            }
            let l = self.mark();
            let f = self.tok("arg");
            let d = if f.value == s && delim_not_paren(self.c()) {
                self.g(s, &f)?
            } else {
                self.reset(l);
                self.u(s, t.end, t.end, vec![])?
            };
            let kids = match &a {
                Some(a) => vec![t.clone(), a.clone(), d.clone()],
                None => vec![t.clone(), d.clone()],
            };
            let tc = self.u("test_command", t.start, d.end, kids)?;
            let b = self.redirects_after(tc, false)?;
            if d.text == "]" && self.word_follows() {
                self.set_misreading("words_after_test");
            }
            return Ok(Some(b));
        }
        if r.ty == "WORD" && delim_char(self.c()) {
            match r.value.as_str() {
                "if" => {
                    let n = self.if_stmt(&r)?;
                    return Ok(Some(self.redirects_after(n, true)?));
                }
                "while" | "until" => {
                    let n = self.while_stmt(&r)?;
                    return Ok(Some(self.redirects_after(n, true)?));
                }
                "for" | "select" => {
                    let n = self.for_stmt(&r)?;
                    return Ok(Some(self.redirects_after(n, true)?));
                }
                "case" => {
                    let n = self.case_stmt(&r)?;
                    return Ok(Some(self.redirects_after(n, true)?));
                }
                "function" => return Ok(Some(self.function_kw(&r)?)),
                v if is_decl(v) => {
                    let n = self.declaration(&r)?;
                    return Ok(Some(self.redirects_after(n, false)?));
                }
                "unset" | "unsetenv" => {
                    let t = self.mark();
                    self.skip_ws();
                    let mut s = false;
                    if self.c() == '(' {
                        self.tok("cmd");
                        self.skip_ws();
                        s = self.c() == ')';
                    }
                    self.reset(t);
                    if !s {
                        let n = self.unset_stmt(&r)?;
                        return Ok(Some(self.redirects_after(n, false)?));
                    }
                }
                _ => {}
            }
        }
        self.reset(n);
        self.simple_command()
    }

    fn redirects_after(&mut self, n: N, herestring_ok: bool) -> R<N> {
        let mut t: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            let i = self.mark();
            let Some(a) = self.redirect(false)? else { break };
            if a.ty == "herestring_redirect" && !herestring_ok {
                self.reset(i);
                break;
            }
            t.push(a);
        }
        if t.is_empty() {
            return Ok(n);
        }
        let s = ml(&t)?.clone();
        let mut kids = vec![n.clone()];
        kids.extend(t);
        self.u("redirected_statement", n.start, s.end, kids)
    }

    fn word_follows(&mut self) -> bool {
        let n = self.mark();
        let r = self.tok("arg");
        self.reset(n);
        (!matches!(r.ty, "EOF" | "NEWLINE" | "COMMENT" | "OP") || r.value == "<<<") && !(r.ty == "BACKTICK" && self.in_backtick > 0)
    }

    fn hash_in_test(&mut self) {
        self.skip_ws();
        if self.c() == '#' {
            self.set_misreading("hash_in_test");
        }
    }
}

fn strip_ends(s: &str) -> String {
    let mut c = s.chars();
    c.next();
    c.next_back();
    c.as_str().to_string()
}

fn heredoc_terminator_ok(op: &str, body: &str, delim: &str) -> bool {
    let t = format!("{body}{delim}");
    let joined = t.replace("\\\n", "");
    [t, joined].iter().all(|s| {
        let lines: Vec<&str> = s.split('\n').collect();
        let found = lines.iter().position(|l| {
            let f = if op == "<<-" { l.trim_start_matches('\t') } else { l };
            f == delim || f.starts_with(&format!("{delim})"))
        });
        found == Some(lines.len() - 1)
    })
}

lre!(pub re_dollar_run, r"(\$+)(\[|\((?:\\\n)*\()?", "");

lre!(pub re_scan_me, r#"\\[\s\S]|\$'(?:\\[\s\S]|[^'\\])*'?|'[^']*'?|"(?:\\[\s\S]|[^"\\])*"?|\$\{|[}[\];\n]"#, "");
lre!(pub re_scan_gt, r#"^(?:[#`]|<<|\$'$|".*(?:`|\$[([]|\$\{(?!\w*\})))"#, "s");
lre!(pub re_quote_code_sq, r"^'.*(?:`|\$\()", "s");
lre!(pub re_dollar_quote_marker, r"\$(?='(?!(?:\\[nrt]| )+'))", "");
lre!(pub re_quoted_code, r"'[^'`]*?(?:`|\$\()", "");
lre!(pub re_single_quote, r"'", "");
lre!(pub re_open_bracket, r"\[", "");
lre!(pub re_quote_or_backslash, r"['\\]", "");
lre!(pub re_xe_var, r"^\$\{#?[A-Za-z_][A-Za-z0-9_]*(?:\[[A-Za-z0-9_@*]+\])?\}", "");
lre!(pub re_xe_arith, r"^\$\(\([A-Za-z0-9_+\-*/% ]*\)\)", "");
lre!(pub re_ut_bad, r#"[{}"'`$\\]"#, "");
lre!(pub re_un_dq_bad, r#"[\[\]\n\\`]|\$[({['"]"#, "");
lre!(pub re_un_raw_bad, r"[\[\]\n]", "");
lre!(pub re_un_brace_ok, r"^[A-Za-z0-9_!@*?-]", "");

const HT: &str = "[](){}\"'`\\;|&<>#$\n";

fn has_ht(s: &str) -> bool {
    s.chars().any(|c| HT.contains(c))
}

fn xe_len(text: &str, at: usize) -> usize {
    let chars: Vec<char> = text.chars().collect();
    xe_len_chars(&chars, at)
}

fn xe_len_chars(chars: &[char], at: usize) -> usize {
    let end = (at + 80).min(chars.len());
    let r: String = if at < end { chars[at..end].iter().collect() } else { String::new() };
    if let Some(c) = re_xe_var().captures(&r) {
        return c.get(0).map(|m| m.as_str().chars().count()).unwrap_or(0);
    }
    if let Some(c) = re_xe_arith().captures(&r) {
        return c.get(0).map(|m| m.as_str().chars().count()).unwrap_or(0);
    }
    0
}

fn is_single_word(e: &Node, n: &str) -> bool {
    e.ty == "word" && e.end - e.start == 1 && e.text == n
}

fn plain_word(e: &Node) -> bool {
    (e.ty == "word" || (e.ty == "number" && e.children.is_empty())) && !re_ut_bad().is_match(&e.text)
}

fn quiet_operand(e: &Node) -> bool {
    if plain_word(e) {
        return true;
    }
    match e.ty.as_str() {
        "raw_string" => !re_un_raw_bad().is_match(&e.text),
        "string" => {
            if !e.text.starts_with('"') {
                return false;
            }
            let chars: Vec<char> = e.text.chars().collect();
            let mut n: Vec<char> = if chars.len() >= 2 { chars[1..chars.len() - 1].to_vec() } else { Vec::new() };
            let mut from = 0;
            while let Some(at) = n.iter().skip(from).position(|&c| c == '$').map(|k| k + from) {
                let s: String = n.iter().collect();
                let t = xe_len(&s, at);
                if t > 0 {
                    n.drain(at..at + t);
                    from = at;
                } else {
                    from = at + 1;
                }
            }
            let s: String = n.iter().collect();
            !re_un_dq_bad().is_match(&s)
        }
        "simple_expansion" => true,
        "expansion" => {
            if xe_len(&e.text, 0) == e.text.chars().count() {
                return true;
            }
            let chars: Vec<char> = e.text.chars().collect();
            let inner: String = if chars.len() >= 3 { chars[2..chars.len() - 1].iter().collect() } else { String::new() };
            e.text.starts_with("${") && e.text.ends_with('}') && re_un_brace_ok().is_match(&inner) && !inner.contains([' ', '\t']) && !has_ht(&inner)
        }
        "arithmetic_expansion" => {
            let chars: Vec<char> = e.text.chars().collect();
            let inner: String = if chars.len() >= 5 { chars[3..chars.len() - 2].iter().collect() } else { String::new() };
            e.text.starts_with("$((") && e.text.ends_with("))") && !has_ht(&inner)
        }
        _ => false,
    }
}

fn bracket_unclosed(e: &N, strict: bool) -> bool {
    let parts: Vec<&N> = if e.ty == "concatenation" { e.children.iter().collect() } else { vec![e] };
    let mut t: i64 = 0;
    for s in parts {
        if is_single_word(s, "[") {
            t += 1;
        } else if is_single_word(s, "]") {
            t = (t - 1).max(0);
        } else if t > 0 && !(if strict { quiet_operand(s) } else { plain_word(s) }) {
            return true;
        }
    }
    t > 0
}

fn name_shaped(e: &str) -> bool {
    let mut chars = e.chars();
    let Some(first) = chars.next() else { return false };
    if !is_alpha_(first) && !high(first) {
        return false;
    }
    chars.all(|c| is_word(c) || high(c))
}

fn reserved_text(e: &Node) -> bool {
    is_kt(&e.text) || e.text.starts_with('{')
}

fn bracket_word(e: &N) -> bool {
    e.ty == "concatenation"
        && e.children.first().is_some_and(|c| c.ty == "word" && name_shaped(&c.text))
        && e.children.iter().any(|n| is_single_word(n, "["))
        && bracket_unclosed(e, false)
}

fn wrapped_words(e: &N, n: &[N], r: &[N], t: &Option<N>) -> Vec<N> {
    if e.text != "time" && e.text != "coproc" && !re_assign_head().is_match(&e.text) {
        return Vec::new();
    }
    let mut s: Vec<N> = Vec::new();
    let mut i: Vec<N> = n.to_vec();
    i.extend(r.iter().cloned());
    if let Some(t) = t {
        i.push(t.clone());
    }
    i.sort_by_key(|x| x.start);
    for d in i {
        if !is_redirect_type(&d.ty) {
            s.push(d);
            continue;
        }
        if let Some(l) = d.children.iter().position(|b| re_redirect_type().is_match(&b.ty)) {
            let b = re_close_redirect().is_match(&d.children[l].ty);
            let from = if b { l + 1 } else { l + 2 };
            s.extend(d.children.iter().skip(from).cloned());
        }
    }
    let mut a: i64 = if e.text == "coproc" { 2 } else { 1 };
    let mut l: i64 = if e.text == "time" { 2 } else { 0 };
    let mut f: Vec<N> = Vec::new();
    for d in s {
        if a == 0 {
            break;
        }
        f.push(d.clone());
        if l == 2 && d.text == "-p" {
            l = 1;
            continue;
        } else if l > 0 && d.text == "--" {
            l = 0;
            continue;
        } else if is_kt(&d.text) {
            a = 1 << 40;
        } else if re_assign_head().is_match(&d.text) || !re_arg_type().is_match(&d.ty) {
        } else {
            a -= 1;
        }
        l = 0;
    }
    f
}

impl P {
    fn simple_command(&mut self) -> R<Option<N>> {
        let n = self.b();
        let mut r: Vec<N> = Vec::new();
        let mut t: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            if let Some(a) = self.assignment()? {
                r.push(a);
                continue;
            }
            if let Some(a) = self.redirect(false)? {
                t.push(a);
                continue;
            }
            break;
        }
        self.skip_ws();
        let s = self.mark();
        let i = self.tok("cmd");
        let stop = i.ty == "EOF"
            || i.ty == "NEWLINE"
            || i.ty == "COMMENT"
            || i.ty == "BACKTICK"
            || (i.ty == "OP" && i.value != "{" && i.value != "[" && i.value != "[[")
            || (i.ty == "WORD" && is_sfs(&i.value) && i.value != "in");
        if stop {
            self.reset(s);
            if (!r.is_empty() || !t.is_empty()) && i.ty == "WORD" && is_sfs(&i.value) && i.value != "in" && self.sw(SW_SE) {
                let mut all: Vec<N> = r.iter().chain(t.iter()).cloned().collect();
                all.sort_by_key(|x| x.start);
                self.keyword_desync = true;
                let last_end = ml(&all)?.end;
                return Ok(Some(self.u("ERROR", n, last_end, all)?));
            }
            if r.len() == 1 && t.is_empty() {
                return Ok(Some(r.remove(0)));
            }
            if !t.is_empty() && r.is_empty() {
                let end = ml(&t)?.end;
                let st = t[0].start;
                return Ok(Some(self.u("redirected_statement", st, end, t)?));
            }
            if r.len() > 1 && t.is_empty() {
                let end = ml(&r)?.end;
                let st = r[0].start;
                return Ok(Some(self.u("variable_assignments", st, end, r)?));
            }
            if !r.is_empty() || !t.is_empty() {
                let mut all = r.clone();
                all.extend(t.iter().cloned());
                let end = ml(&all)?.end;
                return Ok(Some(self.u("command", n, end, all)?));
            }
            return Ok(None);
        }
        self.reset(s);
        let a = self.mark();
        let l = self.word("cmd", false)?;
        if let Some(l) = &l {
            if l.ty == "word" {
                self.skip_ws();
                let mut paren = false;
                if self.c() == '(' {
                    let nn = self.mark();
                    self.tok("cmd");
                    self.skip_ws();
                    paren = self.c() == ')';
                    self.reset(nn);
                }
                if paren {
                    let nt = self.tok("cmd");
                    self.skip_ws();
                    let k = self.tok("cmd");
                    let d = self.g("(", &nt)?;
                    let u_ = self.g(")", &k)?;
                    self.skip_ws();
                    self.skip_newlines();
                    if let Some(g_) = self.stmt()? {
                        let mut be: Vec<N> = vec![g_.clone()];
                        if g_.ty == "redirected_statement" && g_.children.len() >= 2 && g_.children[0].ty == "compound_statement" {
                            be = g_.children.clone();
                        }
                        let he = ml(&be)?.clone();
                        let mut kids = vec![l.clone(), d, u_];
                        kids.extend(be);
                        let ee = self.u("function_definition", l.start, he.end, kids)?;
                        let mut te: Vec<N> = r.iter().chain(t.iter()).cloned().collect();
                        te.sort_by_key(|x| x.start);
                        if te.is_empty() || !self.sw(SW_XE) {
                            return Ok(Some(ee));
                        }
                        self.keyword_desync = true;
                        let end = ee.end;
                        te.push(ee);
                        return Ok(Some(self.u("ERROR", n, end, te)?));
                    }
                }
            }
        }
        self.reset(a);
        let f = self.word("cmd", false)?;
        let Some(f) = f else {
            if r.len() == 1 {
                return Ok(Some(r.remove(0)));
            }
            return Ok(None);
        };
        let d = self.u("command_name", f.start, f.end, vec![f.clone()])?;
        if (r.len() + t.len() > 0 && reserved_text(&f) && (f.text != "time" || self.saw_if_or_loop)) || f.text.starts_with('{') {
            self.set_misreading("reserved_word_after_prefix");
        }
        let mut b: Vec<N> = Vec::new();
        let mut h: Vec<N> = Vec::new();
        let mut p: Option<N> = None;
        loop {
            self.skip_ws();
            if let Some(tt) = self.redirect(true)? {
                if tt.ty == "heredoc_redirect" {
                    p = Some(tt);
                } else if tt.ty == "herestring_redirect" {
                    b.push(tt);
                } else {
                    h.push(tt);
                }
                continue;
            }
            if !h.is_empty() {
                if !(self.stop_token == Some("]") && self.c() == ']') && self.word_follows() {
                    self.set_misreading("words_after_redirect");
                }
                break;
            }
            if self.stop_token == Some("]") && self.c() == ']' {
                break;
            }
            let nn = self.mark();
            let k = self.tok("arg");
            if k.ty == "EOF"
                || k.ty == "NEWLINE"
                || k.ty == "COMMENT"
                || (k.ty == "OP" && matches!(k.value.as_str(), "|" | "|&" | "&&" | "||" | ";" | ";;" | ";&" | ";;&" | "&" | ")" | "}" | "))"))
            {
                self.reset(nn);
                break;
            }
            self.reset(nn);
            let dd = self.word("arg", false)?;
            let Some(dd) = dd else {
                if self.c() == '(' {
                    if self.cn(1) == '(' && self.arith_math() {
                        self.zsh_math_diff = true;
                    }
                    let uu = self.tok("cmd");
                    let gg = self.g("(", &uu)?;
                    let be = self.stmt_list(Some(")"))?;
                    let he = self.mark();
                    let ee = self.tok("cmd");
                    let te = if ee.ty == "OP" && ee.value == ")" {
                        self.g(")", &ee)?
                    } else {
                        self.reset(he);
                        self.u(")", gg.end, gg.end, vec![])?
                    };
                    let mut kids = vec![gg.clone()];
                    kids.extend(be);
                    kids.push(te.clone());
                    b.push(self.u("subshell", gg.start, te.end, kids)?);
                    continue;
                }
                break;
            };
            if dd.ty == "word" && dd.text == "=" {
                b.push(self.u("ERROR", dd.start, dd.end, vec![dd.clone()])?);
                continue;
            }
            if (dd.ty == "word" || dd.ty == "concatenation") && self.c() == '(' && self.b() == dd.end {
                b.push(self.u("ERROR", dd.start, dd.end, vec![dd.clone()])?);
                continue;
            }
            b.push(dd);
        }
        let s_words = wrapped_words(&f, &b, &h, &p);
        if (bracket_word(&f) || s_words.iter().any(bracket_word)) && self.sw(SW_J) {
            self.set_misreading("bracket_word");
        }
        let y: Option<&N> = if f.text == "time" && r.len() + t.len() == 0 && b.first().is_some_and(|x| x.text == "!") { b.first() } else { None };
        if s_words.iter().any(|tt| !y.is_some_and(|yy| Rc::ptr_eq(yy, tt)) && reserved_text(tt)) {
            self.set_misreading("reserved_word_after_prefix");
        }
        let mut v: Vec<N> = r.clone();
        v.extend(t.iter().cloned());
        v.push(d.clone());
        v.extend(b.iter().cloned());
        let ii = ml(&v)?.end;
        let w = v[0].start;
        let o = self.u("command", w, ii, v)?;
        if let Some(mut pp) = p {
            self.read_heredoc_bodies()?;
            let tt = if self.heredocs.is_empty() { None } else { Some(self.heredocs.remove(0)) };
            if let Some(tt) = tt {
                if pp.children.len() >= 2 {
                    let dd = {
                        let kids = if tt.quoted { vec![] } else { self.heredoc_expansions(tt.body_start, tt.body_end)? };
                        self.u("heredoc_body", tt.body_start, tt.body_end, kids)?
                    };
                    let uu = self.u("heredoc_end", tt.end_start, tt.end_end, vec![])?;
                    let mut kids = pp.children.clone();
                    kids.push(dd);
                    kids.push(uu);
                    pp = Rc::new(Node {
                        ty: pp.ty.clone(),
                        text: self.z(pp.start, tt.end_end),
                        start: pp.start,
                        end: tt.end_end,
                        children: kids,
                        misreading: None,
                        keyword_after_prefix: false,
                    });
                }
            }
            let mut nn: Vec<N> = t.clone();
            nn.push(pp.clone());
            nn.extend(h.iter().cloned());
            let k = if !t.is_empty() { o.start.min(t[0].start) } else { o.start };
            let mut kids = vec![o];
            kids.extend(nn);
            return Ok(Some(self.u("redirected_statement", k, pp.end, kids)?));
        }
        if !h.is_empty() {
            let tt = ml(&h)?.clone();
            let mut kids = vec![o.clone()];
            kids.extend(h);
            return Ok(Some(self.u("redirected_statement", o.start, tt.end, kids)?));
        }
        Ok(Some(o))
    }
}

lre!(pub re_var_ref, r"^\$([a-zA-Z_]\w*)$", "");

fn js_includes(set: &str, c: char) -> bool {
    set.contains(c)
}

impl P {
    fn subscript_is_odd(&self, n: usize, r: usize) -> bool {
        let mut t = String::new();
        let mut s = 0usize;
        let mut i = n;
        while i < r {
            let a = self.at(i);
            if s == 0 && a == '$' && (t.is_empty() || t == "\"") {
                s = xe_len_chars(&self.chars, i);
            }
            if s > 0 {
                s -= 1;
            } else if !t.is_empty() {
                if self.starts_with_at(&t, i) {
                    i += t.chars().count() - 1;
                    t.clear();
                } else {
                    let next = if i + 1 < self.len { self.at(i + 1) } else { ' ' };
                    let hit = if t == "'" {
                        "[]\n".contains(a)
                    } else if t == "\"" {
                        "[]\n\\`".contains(a) || (a == '$' && "({['\"".contains(next))
                    } else {
                        HT.contains(a) || (t == "}" && (a == ' ' || a == '\t'))
                    };
                    if hit {
                        return true;
                    }
                }
            } else if a == '[' {
                return true;
            } else if a == '"' || a == '\'' {
                t = a.to_string();
            } else if a == '$' && self.starts_with_at("((", i + 1) {
                t = "))".to_string();
                i += 2;
            } else if a == '$' && self.at(i + 1) == '{' {
                let c = if i + 2 < self.len { self.at(i + 2) } else { ' ' };
                if !re_un_brace_ok().is_match(&c.to_string()) {
                    return true;
                }
                t = "}".to_string();
                i += 1;
            } else if a == '$' && "('\"".contains(if i + 1 < self.len { self.at(i + 1) } else { ' ' }) {
                return true;
            } else if " \t\n;&|<>(){}`\\".contains(a) {
                return true;
            }
            i += 1;
        }
        !t.is_empty()
    }

    fn assignment(&mut self) -> R<Option<N>> {
        let n = self.mark();
        self.skip_ws();
        let r = self.b();
        if !is_alpha_(self.c()) {
            self.reset(n);
            return Ok(None);
        }
        while is_word(self.c()) {
            self.adv();
        }
        let t = self.b();
        let mut s = t;
        let i = self.i + 1;
        if self.c() == '[' {
            self.subscript_scan(0, true)?;
            self.adv();
            let mut depth = 1;
            while self.i < self.len && depth > 0 {
                let w = self.c();
                if w == '[' {
                    depth += 1;
                } else if w == ']' {
                    depth -= 1;
                }
                self.adv();
            }
            s = self.b();
        }
        let a = s > t && self.subscript_is_odd(i, self.i.saturating_sub(1));
        let l = self.c();
        let f = self.cn(1);
        let d: &'static str = if l == '=' && f != '=' {
            "="
        } else if l == '+' && f == '=' {
            "+="
        } else {
            self.reset(n);
            return Ok(None);
        };
        let name = self.u("variable_name", r, t, vec![])?;
        let mut b = name.clone();
        if s > t {
            self.note_brace(t)?;
            let i_ = self.u("[", t, t + 1, vec![])?;
            let w = self.subscript_index(t + 1, s - 1)?;
            let o_ = self.u("]", s - 1, s, vec![])?;
            b = self.u("subscript", r, s, vec![name.clone(), i_, w, o_])?;
            if a && self.sw(SW_J) {
                self.set_misreading("bracket_word");
            }
        }
        let h = self.b();
        self.adv();
        if d == "+=" {
            self.adv();
        }
        let p = self.b();
        let sop = self.u(d, h, p, vec![])?;
        let mut m: Option<N> = None;
        if self.c() == '(' {
            let i_ = self.tok("cmd");
            let w = self.g("(", &i_)?;
            let mut o: Vec<N> = vec![w.clone()];
            loop {
                self.skip_ws();
                if self.c() == ')' {
                    break;
                }
                let u_ = self.c() == '[';
                if u_ {
                    self.subscript_scan(0, true)?;
                }
                let Some(g_) = self.word("arg", u_)? else { break };
                o.push(g_);
            }
            let tt = self.tok("cmd");
            let nn = if tt.value == ")" { self.g(")", &tt)? } else { self.u(")", w.end, w.end, vec![])? };
            let k = self.c();
            let dd = tt.value == ")" && !(k == EMPTY || " \t\n;&|)".contains(k)) && !(k == '`' && self.in_backtick > 0);
            if (tt.value != ")" || dd || o.iter().any(|u_| u_.text.starts_with('#') || bracket_unclosed(u_, true))) && self.sw(SW_J) {
                self.set_misreading("bracket_word");
            }
            o.push(nn.clone());
            m = Some(self.u("array", w.start, nn.end, o)?);
        } else {
            let i_ = self.c();
            if i_ != EMPTY && !matches!(i_, ' ' | '\t' | '\n' | ';' | '&' | '|' | ')' | '}') {
                m = self.word("arg", false)?;
            }
        }
        let y = match &m {
            Some(m) => vec![b, sop.clone(), m.clone()],
            None => vec![b, sop.clone()],
        };
        let v = m.as_ref().map(|m| m.end).unwrap_or(p);
        Ok(Some(self.u("variable_assignment", r, v, y)?))
    }

    fn subscript_scan(&mut self, n: i64, r: bool) -> R<()> {
        if !self.quoted_or_dollar_quote_in(self.b(), self.src_bytes) {
            return Ok(());
        }
        if self.subscript_read > 20_000 {
            let b = self.b();
            self.note_quote_diff(b, self.src_bytes, r);
            return Ok(());
        }
        let mut t: i64 = n;
        let mut s: i64 = 0;
        let mut i = self.len;
        let mut a = false;
        let mut pos = self.b();
        let src = self.src.clone();
        let matcher = re_scan_me();
        loop {
            let Some((ms, me_)) = matcher.find_from(&src, pos) else { break };
            let text = &src[ms..me_];
            pos = me_;
            if re_scan_gt().is_match(text) {
                a = r && self.in_offsets_quote(self.b(), self.src_bytes);
                break;
            }
            a = a || (r && re_quote_code_sq().is_match(text));
            if text == "${" {
                s += 1;
            } else if text == "}" {
                s = (s - 1).max(0);
            } else if s > 0 {
                continue;
            } else if text == "[" {
                t += 1;
            } else if (text.starts_with('\'') || text.starts_with('"')) && text.contains('[') {
                t = 1 << 50;
            } else {
                let close = if text == "]" {
                    t -= 1;
                    t == 0 && src[me_..].chars().next() != Some('[')
                } else {
                    false
                };
                if text == ";" || text == "\n" || close {
                    i = self.char_of_byte(me_);
                    break;
                }
            }
        }
        self.subscript_read += i as i64 - self.i as i64;
        let to = self.byte_of[i.min(self.len)];
        let b = self.b();
        self.note_quote_diff(b, to, a);
        Ok(())
    }

    fn subscript_expr(&mut self) -> R<Option<N>> {
        self.skip_ws();
        let n = self.c();
        if (n == '@' || n == '*') && self.cn(1) == ']' {
            let r = self.b();
            self.adv();
            let b = self.b();
            return Ok(Some(self.u("word", r, b, vec![])?));
        }
        if n == '(' && self.cn(1) == '(' {
            let r = self.b();
            self.adv();
            self.adv();
            let b = self.b();
            let t = self.u("((", r, b, vec![])?;
            let s = self.arith_one("))", "var")?;
            self.skip_ws();
            let i;
            if self.c() == ')' && self.cn(1) == ')' {
                let l = self.b();
                self.adv();
                self.adv();
                let b = self.b();
                i = self.u("))", l, b, vec![])?;
            } else {
                let b = self.b();
                i = self.u("))", b, b, vec![])?;
            }
            let a = match s {
                Some(s) => vec![t.clone(), s, i.clone()],
                None => vec![t.clone(), i.clone()],
            };
            return Ok(Some(self.u("compound_statement", t.start, i.end, a)?));
        }
        self.arith_one("]", "word")
    }

    fn subscript_index(&mut self, n: usize, r: usize) -> R<N> {
        let t = self.z(n, r);
        if re_digits().is_match(&t) {
            return self.u("number", n, r, vec![]);
        }
        if re_var_ref().is_match(&t) {
            let i = self.u("$", n, n + 1, vec![])?;
            let a = self.u("variable_name", n + 1, r, vec![])?;
            return self.u("simple_expansion", n, r, vec![i, a]);
        }
        let tc: Vec<char> = t.chars().collect();
        if tc.len() == 2 && tc[0] == '$' && special_param(tc[1]) {
            let i = self.u("$", n, n + 1, vec![])?;
            let a = self.u("special_variable_name", n + 1, r, vec![])?;
            return self.u("simple_expansion", n, r, vec![i, a]);
        }
        self.u("word", n, r, vec![])
    }

    fn target_follows(&mut self) -> bool {
        let n = self.c();
        if n == EMPTY || n == '\n' {
            return false;
        }
        if matches!(n, '|' | '&' | ';' | '(' | ')') {
            return false;
        }
        if n == '<' || n == '>' {
            return self.cn(1) == '(';
        }
        if is_digit(n) && self.digits_scan().1 {
            return false;
        }
        if n == '}' {
            return false;
        }
        if self.stop_token == Some("]") && n == ']' {
            return false;
        }
        true
    }

    fn digits_scan(&mut self) -> (usize, bool) {
        let mut n = self.i;
        while n < self.len && is_digit(self.chars[n]) {
            n += 1;
        }
        let r = if n < self.len { self.chars[n] } else { EMPTY };
        let t = r == '>' || r == '<';
        let bad = if t { n - self.i > 1 && self.at(n + 1) != '(' } else { n - self.i == 1 && self.starts_with_at("&>", n) };
        if bad {
            self.set_misreading("digits_before_redirect");
        }
        (n, t)
    }
}

impl P {
    fn redirect(&mut self, multi: bool) -> R<Option<N>> {
        let r = self.mark();
        self.skip_ws();
        let mut t: Option<N> = None;
        if is_digit(self.c()) {
            let a = self.b();
            let (l, f) = self.digits_scan();
            if f {
                while self.i < l {
                    self.adv();
                }
                let b = self.b();
                t = Some(self.u("file_descriptor", a, b, vec![])?);
            }
        }
        if t.is_none() && self.c() == '{' {
            let mut a = self.i + 1;
            if a < self.len && (self.chars[a].is_ascii_alphabetic() || self.chars[a] == '_') {
                while a < self.len && (self.chars[a].is_ascii_alphanumeric() || self.chars[a] == '_') {
                    a += 1;
                }
                if self.at(a) == '[' {
                    let mut l = 0;
                    let mut f = false;
                    let mut d = false;
                    while a < self.len {
                        let ch = self.chars[a];
                        if f {
                            if ch == '\'' {
                                f = false;
                            }
                        } else if d {
                            if ch == '\\' && a + 1 < self.len {
                                a += 1;
                            } else if ch == '"' {
                                d = false;
                            }
                        } else if ch == '\\' && a + 1 < self.len {
                            a += 1;
                        } else if ch == '\'' {
                            f = true;
                        } else if ch == '"' {
                            d = true;
                        } else if ch == '[' {
                            l += 1;
                        } else if ch == ']' {
                            l -= 1;
                            if l == 0 {
                                a += 1;
                                break;
                            }
                        } else if ch == '\\' && self.at(a + 1) == '\n' {
                            a += 2;
                            continue;
                        } else if ch == '\n' {
                            break;
                        }
                        a += 1;
                    }
                }
                if self.at(a) == '}' {
                    let l = if a + 1 < self.len { self.chars[a + 1] } else { EMPTY };
                    if l == '>' || l == '<' {
                        let f = self.b();
                        while self.i <= a {
                            self.adv();
                        }
                        let b = self.b();
                        t = Some(self.u("variable_name", f, b, vec![])?);
                    }
                }
            }
        }
        let s = self.tok("arg");
        if s.ty != "OP" {
            self.reset(r);
            return Ok(None);
        }
        let i = s.value.clone();
        let tstart = |t: &Option<N>, a: &N| t.as_ref().map(|t| t.start).unwrap_or(a.start);
        if i == "<<<" {
            let a = self.g("<<<", &s)?;
            self.skip_ws();
            let l = self.word("arg", false)?;
            let f = l.as_ref().map(|l| l.end).unwrap_or(a.end);
            let mut d = vec![a.clone()];
            if let Some(l) = l {
                d.push(l);
            }
            let kids = match &t {
                Some(t) => {
                    let mut k = vec![t.clone()];
                    k.extend(d);
                    k
                }
                None => d,
            };
            return Ok(Some(self.u("herestring_redirect", tstart(&t, &a), f, kids)?));
        }
        if i == "<<" || i == "<<-" {
            let a = self.g(&i, &s)?;
            self.skip_blanks();
            let l = self.b();
            let mut f = false;
            let mut d = String::new();
            let ldel = self.c();
            if ldel == '\'' || ldel == '"' {
                f = true;
                self.adv();
                while self.i < self.len && self.c() != ldel {
                    d.push(self.c());
                    self.adv();
                }
                if self.i < self.len {
                    self.adv();
                }
            } else if ldel == '\\' {
                f = true;
                self.adv();
                if self.i < self.len && self.c() != '\n' {
                    d.push(self.c());
                    self.adv();
                }
                while self.i < self.len && is_word(self.c()) {
                    d.push(self.c());
                    self.adv();
                }
            } else {
                while self.i < self.len && heredoc_delim_char(self.c()) {
                    d.push(self.c());
                    self.adv();
                }
            }
            let b = self.b();
            if ldel == '"' && d.chars().any(|c| matches!(c, '`' | '$' | '\\' | '\n')) {
                return Err(Abort);
            }
            if self.i < self.len {
                let m = self.c();
                if !matches!(m, ' ' | '\t' | '\n' | '<' | '>' | '|' | '&' | ';' | '(' | ')') {
                    return Err(Abort);
                }
            }
            if d.chars().any(|c| (c as u32) > 0xFFFF) {
                return Err(Abort);
            }
            let h = self.u("heredoc_start", l, b, vec![])?;
            self.heredocs.push(Heredoc { delim: d, strip_tabs: i == "<<-", quoted: f, body_start: 0, body_end: 0, end_start: 0, end_end: 0 });
            let mut p: Vec<N> = match &t {
                Some(t) => vec![t.clone(), a.clone(), h],
                None => vec![a.clone(), h],
            };
            let sstart = tstart(&t, &a);
            loop {
                self.skip_ws();
                let m = self.c();
                if m == '\n' || m == EMPTY || self.i >= self.len {
                    break;
                }
                if m == '>' || m == '<' || is_digit(m) {
                    let ii = self.mark();
                    let w = self.redirect(false)?;
                    if let Some(w) = w {
                        if w.ty == "file_redirect" {
                            p.push(w);
                            continue;
                        }
                    }
                    self.reset(ii);
                }
                if m == '|' && self.cn(1) != '|' {
                    let ii = self.b();
                    self.adv();
                    self.skip_ws();
                    let mut w: Vec<N> = Vec::new();
                    loop {
                        let Some(o) = self.stmt()? else { break };
                        w.push(o);
                        self.skip_ws();
                        if self.c() == '|' && self.cn(1) != '|' {
                            let tt = self.b();
                            self.adv();
                            let bb = self.b();
                            w.push(self.u("|", tt, bb, vec![])?);
                            self.skip_ws();
                            continue;
                        }
                        break;
                    }
                    if !w.is_empty() {
                        let o = ml(&w)?.clone();
                        let st = w[0].start;
                        p.push(self.u("pipeline", st, o.end, w)?);
                    } else {
                        let bb = self.b();
                        p.push(self.u("ERROR", ii, bb, vec![])?);
                    }
                    continue;
                }
                if (m == '&' && self.cn(1) == '&') || (m == '|' && self.cn(1) == '|') {
                    let ii = self.b();
                    self.adv();
                    self.adv();
                    self.skip_ws();
                    let w = self.stmt()?;
                    match w {
                        Some(w) => p.push(w),
                        None => {
                            let bb = self.b();
                            p.push(self.u("ERROR", ii, bb, vec![])?);
                        }
                    }
                    continue;
                }
                if m == '&' || m == ';' || m == '(' || m == ')' {
                    let ii = self.b();
                    while self.i < self.len && self.c() != '\n' {
                        self.adv();
                    }
                    let bb = self.b();
                    p.push(self.u("ERROR", ii, bb, vec![])?);
                    break;
                }
                if let Some(y) = self.word("arg", false)? {
                    p.push(y);
                    continue;
                }
                let v = self.b();
                while self.i < self.len && self.c() != '\n' {
                    self.adv();
                }
                if self.b() > v {
                    let bb = self.b();
                    p.push(self.u("ERROR", v, bb, vec![])?);
                }
                break;
            }
            let bb = self.b();
            return Ok(Some(self.u("heredoc_redirect", sstart, bb, p)?));
        }
        if i == "<&-" || i == ">&-" {
            let a = self.g(&i, &s)?;
            let mut l: Vec<N> = Vec::new();
            if let Some(t) = &t {
                l.push(t.clone());
            }
            l.push(a.clone());
            self.skip_ws();
            let f = self.mark();
            let d = if self.target_follows() { self.word("arg", false)? } else { None };
            match &d {
                Some(d) => l.push(d.clone()),
                None => self.reset(f),
            }
            let st = tstart(&t, &a);
            let en = d.as_ref().map(|d| d.end).unwrap_or(a.end);
            return Ok(Some(self.u("file_redirect", st, en, l)?));
        }
        if matches!(i.as_str(), ">" | ">>" | ">&" | ">|" | "&>" | "&>>" | "<" | "<&") {
            let a = self.g(&i, &s)?;
            let mut l: Vec<N> = Vec::new();
            if let Some(t) = &t {
                l.push(t.clone());
            }
            l.push(a.clone());
            let mut f = a.end;
            let mut d = 0;
            loop {
                self.skip_ws();
                if !self.target_follows() {
                    break;
                }
                if !multi && d >= 1 {
                    break;
                }
                let b = self.c();
                let h = self.cn(1);
                let p = if (b == '<' || b == '>') && h == '(' { self.process_subst()? } else { self.word("arg", false)? };
                let Some(p) = p else { break };
                f = p.end;
                l.push(p);
                d += 1;
            }
            let st = tstart(&t, &a);
            return Ok(Some(self.u("file_redirect", st, f, l)?));
        }
        self.reset(r);
        Ok(None)
    }

    fn process_subst(&mut self) -> R<Option<N>> {
        let n = self.c();
        if (n != '<' && n != '>') || self.cn(1) != '(' {
            return Ok(None);
        }
        let r = self.b();
        self.adv();
        self.adv();
        let b = self.b();
        let t = self.u(&format!("{n}("), r, b, vec![])?;
        let s = self.stmt_list(Some(")"))?;
        self.skip_ws();
        let i;
        if self.c() == ')' {
            let a = self.b();
            self.adv();
            let b = self.b();
            i = self.u(")", a, b, vec![])?;
        } else {
            let b = self.b();
            i = self.u(")", b, b, vec![])?;
        }
        let mut kids = vec![t];
        kids.extend(s);
        kids.push(i.clone());
        Ok(Some(self.u("process_substitution", r, i.end, kids)?))
    }

    fn read_heredoc_bodies(&mut self) -> R<()> {
        while self.i < self.len && self.chars[self.i] != '\n' {
            self.adv();
        }
        if self.i < self.len {
            self.adv();
        }
        let mut n = 0;
        while n < self.heredocs.len() {
            let r = self.heredocs[n].clone();
            let t = self.b();
            let s = r.delim.chars().count();
            if r.strip_tabs && r.delim.starts_with('\t') {
                return Err(Abort);
            }
            let mut done = false;
            while self.i < self.len {
                let i = self.i;
                let a = self.b();
                let mut l = i;
                if r.strip_tabs {
                    while l < self.len && self.chars[l] == '\t' {
                        l += 1;
                    }
                }
                if self.starts_with_at(&r.delim, l) {
                    let f = l + s;
                    let d = if f < self.len { self.chars[f] } else { EMPTY };
                    if d == EMPTY || d == '\n' || d == '\r' {
                        while self.i < l {
                            self.adv();
                        }
                        let b = self.b();
                        for _ in 0..s {
                            self.adv();
                        }
                        self.heredocs[n] = Heredoc { body_start: t, body_end: a, end_start: b, end_end: self.b(), ..r.clone() };
                        if self.i < self.len && self.chars[self.i] == '\n' {
                            self.adv();
                        }
                        return Ok(());
                    }
                    let mut ll = f;
                    while ll < self.len {
                        let b = self.chars[ll];
                        if b == '\n' {
                            break;
                        }
                        if b == ')' || b == '`' || b == '}' {
                            return Err(Abort);
                        }
                        ll += 1;
                    }
                }
                while self.i < self.len && self.chars[self.i] != '\n' {
                    self.adv();
                }
                if self.i < self.len {
                    self.adv();
                }
            }
            if !done {
                let b = self.b();
                self.heredocs[n] = Heredoc { body_start: t, body_end: b, end_start: b, end_end: b, ..r.clone() };
            }
            done = true;
            let _ = done;
            n += 1;
        }
        Ok(())
    }

    fn heredoc_expansions(&mut self, n: usize, r: usize) -> R<Vec<N>> {
        let t = self.mark();
        self.seek_byte(n);
        let mut s: Vec<N> = Vec::new();
        let mut i = self.b();
        let mut a = false;
        while self.b() < r {
            let l = self.c();
            if l == '\\' {
                let f = self.cn(1);
                if f == '$' || f == '`' || f == '\\' {
                    self.adv();
                    self.adv();
                    continue;
                }
                self.adv();
                continue;
            }
            if l == '$' || l == '`' {
                if l == '$' && self.cn(1) == '\'' {
                    self.adv();
                    continue;
                }
                let f = self.b();
                self.in_dquote += 1;
                let d = self.dollar()?;
                self.in_dquote -= 1;
                if let Some(d) = d {
                    if matches!(d.ty.as_str(), "simple_expansion" | "expansion" | "command_substitution" | "arithmetic_expansion" | "ERROR") {
                        if a && f > i {
                            s.push(self.u("heredoc_content", i, f, vec![])?);
                        }
                        s.push(d);
                        i = self.b();
                        a = true;
                    }
                }
                continue;
            }
            self.adv();
        }
        if a {
            s.push(self.u("heredoc_content", i, r, vec![])?);
        }
        self.reset(t);
        Ok(s)
    }

    fn seek_byte(&mut self, n: usize) {
        self.i = self.char_of_byte(n);
        self.forget_dollar_ends();
    }
}

lre!(pub re_vn, r"\$\$?(?:\[[^,}]*)?[,}]", "");
lre!(pub re_jn, r"\$\[[^{]*\{", "");
lre!(pub re_pn, r"\$\{\w+(?:(?::?[-=+?]|%%?|##?)[\w./*-]*)?\}", "");
lre!(pub re_fn_scan, r#"#|<<|`|\$'|\\[\s\S]|"(?:\\[\s\S]|[^"\\])*"?|'[^']*'?"#, "");
lre!(pub re_jt, r"(?:^|\{)(?:[A-Z]\.\.[a-z]|[a-z]\.\.[A-Z])(?:\.\.[-+]?\d+)?$", "");
lre!(pub re_numeric_base, r"^-?(0x)?[0-9]+#$", "");
lre!(pub re_ws_state_a, r"\$[#^=~+]*\w+$", "");
lre!(pub re_ws_state_b, r"^\$#?$", "");
lre!(pub re_ws_state_c, r"^[\^=~+]*\w+$", "");
lre!(pub re_ws_state_d, r"\$\{\w*$", "");
lre!(pub re_ws_quote_start, r"^['\x22`<>]", "");
lre!(pub re_tr_a, r"^(?:`|\$\{)", "");
lre!(pub re_lookbehind_brace, r"(?<!\$)\{", "");
lre!(pub re_er_escape, r"\\[^]", "");
lre!(pub re_dollar_brace_open, r"\$\{(?!\w*\})", "");

pub struct Ws {
    brackets: i64,
    subscript_depth: i64,
    holds_dollar: bool,
    parts_seen: usize,
    after_expansion: bool,
    subscript_runs_quotes: bool,
}

impl P {
    fn match_offsets(&self, matcher: &Re) -> Vec<usize> {
        matcher.find_all(&self.src).into_iter().map(|(_, end)| end - 1).collect()
    }

    fn in_range(arr: &[usize], n: usize, r: usize) -> bool {
        let idx = arr.partition_point(|&x| x < n);
        idx < arr.len() && arr[idx] < r
    }

    fn dollar_quote_in(&mut self, n: usize, r: usize) -> bool {
        if self.misreading.is_some() {
            return false;
        }
        if self.dollar_quotes.is_none() {
            self.dollar_quotes = Some(self.match_offsets(re_dollar_quote_marker()));
        }
        Self::in_range(self.dollar_quotes.as_ref().unwrap(), n, r)
    }

    fn quoted_code_in(&mut self, n: usize, r: usize) -> bool {
        if self.misreading.is_some() {
            return false;
        }
        if self.quoted_code.is_none() {
            self.quoted_code = Some(self.match_offsets(re_quoted_code()));
        }
        Self::in_range(self.quoted_code.as_ref().unwrap(), n, r)
    }

    fn quoted_or_dollar_quote_in(&mut self, n: usize, r: usize) -> bool {
        self.dollar_quote_in(n, r) || self.quoted_code_in(n, r)
    }

    fn in_offsets_quote(&mut self, n: usize, r: usize) -> bool {
        if self.quote_offsets.is_none() {
            self.quote_offsets = Some(self.match_offsets(re_single_quote()));
        }
        Self::in_range(self.quote_offsets.as_ref().unwrap(), n, r)
    }

    fn note_quote_diff(&mut self, n: usize, r: usize, t: bool) {
        let s = if self.dollar_quote_in(n, r) {
            Some("dollar_quote_string")
        } else if t && self.quoted_code_in(n, r) {
            Some("quoted_code_in_subscript")
        } else {
            None
        };
        if let Some(s) = s {
            if self.sw(SW_HE) {
                self.misreading = Some(s);
            }
        }
    }

    fn note_quote_range(&mut self, n: usize, r: usize) {
        let mut t = self.quoted_code_in(n, r);
        if t {
            if self.bracket_offsets.is_none() {
                self.bracket_offsets = Some(self.match_offsets(re_open_bracket()));
            }
            t = Self::in_range(self.bracket_offsets.as_ref().unwrap(), n, r) && self.in_offsets_quote(n, r);
        }
        self.note_quote_diff(n, r, t);
    }

    fn note_brace(&mut self, n: usize) -> R<()> {
        let b = self.b();
        self.note_quote_range(n, b);
        let sb = self.src_bytes;
        let r = self.quoted_code_in(n, sb);
        if r && self.plain_quoted_code.is_none() {
            let mut t: Vec<usize> = Vec::new();
            let mut s = true;
            let src = self.src.clone();
            for (ms, me_) in re_fn_scan().find_all(&src) {
                let m = &src[ms..me_];
                if re_scan_gt().is_match(m) {
                    s = false;
                    break;
                }
                let a = if m.starts_with('\'') {
                    let tick = m.find('`');
                    let sub = m.find("$(");
                    match (tick, sub) {
                        (Some(x), Some(y)) => Some(x.min(y)),
                        (x, y) => x.or(y),
                    }
                } else {
                    None
                };
                if let Some(a) = a {
                    t.push(ms + a);
                }
            }
            self.plain_quoted_code = Some(if s { t } else { self.quoted_code.clone().unwrap_or_default() });
        }
        let b = self.b();
        let hit = self.dollar_quote_in(n, sb) || (r && Self::in_range(self.plain_quoted_code.as_ref().unwrap(), n, sb));
        if hit && re_dollar_brace_open().is_match(&self.z(n, b)) {
            self.note_quote_range(n, sb);
        }
        Ok(())
    }

    fn word_state(&mut self) -> Option<Ws> {
        let (b, sb) = (self.b(), self.src_bytes);
        if self.quoted_or_dollar_quote_in(b, sb) {
            Some(Ws { brackets: 0, subscript_depth: 0, holds_dollar: false, parts_seen: 0, after_expansion: false, subscript_runs_quotes: false })
        } else {
            None
        }
    }

    fn word_parts(&mut self, n: &[N], r: &mut Option<Ws>) {
        let Some(r) = r.as_mut() else { return };
        if r.brackets > 0 {
            if let Some(t) = n.last() {
                if r.subscript_depth > 0 || t.ty != "raw_string" {
                    let runs = r.subscript_runs_quotes && (t.ty == "raw_string" || (t.ty != "word" && self.in_offsets_quote(t.start, t.end)));
                    let (ts, te) = (t.start, t.end);
                    self.note_quote_diff(ts, te, runs);
                }
            }
        }
        while r.parts_seen < n.len() {
            let part = &n[r.parts_seen];
            let (s, i) = (part.text.as_str(), part.ty.as_str());
            let a = if r.parts_seen > 0 { n.get(r.parts_seen - 1) } else { None };
            if !r.holds_dollar {
                r.holds_dollar = !i.ends_with("_substitution") && s.contains('$');
            }
            r.after_expansion = i.ends_with("expansion")
                || i == "ansi_c_string"
                || i == "number"
                || s == "]"
                || (i == "word"
                    && (re_ws_state_a().is_match(s)
                        || (re_ws_state_b().is_match(a.map(|a| a.text.as_str()).unwrap_or("")) && re_ws_state_c().is_match(s))
                        || (s == "}" && a.is_some_and(|a| a.ty == "word" && re_ws_state_d().is_match(&a.text)))));
            if r.subscript_depth > 0 && re_ws_quote_start().is_match(s) && s.contains('[') {
                r.brackets = 1 << 50;
            }
            r.parts_seen += 1;
        }
    }

    fn word_bracket(e: &mut Option<Ws>, n: &str) {
        let Some(e) = e.as_mut() else { return };
        if n == "[" {
            if e.subscript_depth == 0 && e.holds_dollar {
                e.subscript_depth = e.brackets + 1;
            }
            e.subscript_runs_quotes = e.subscript_runs_quotes || e.after_expansion;
            e.brackets += 1;
        } else if n == "]" {
            e.after_expansion = true;
            e.brackets = (e.brackets - 1).max(0);
            if e.brackets < e.subscript_depth {
                e.subscript_depth = 0;
                e.subscript_runs_quotes = false;
            }
        }
    }

    fn sticky_here(&self, matcher: &Re) -> bool {
        matcher.sticky(&self.src, self.b()).is_some()
    }

    fn word(&mut self, _mode: &str, r: bool) -> R<Option<N>> {
        self.skip_ws();
        let mut t: Vec<N> = Vec::new();
        let mut s = self.word_state();
        let mut i = false;
        while self.i < self.len {
            self.word_parts(&t, &mut s);
            let f = self.c();
            if matches!(f, ' ' | '\t' | '\n' | '\r' | EMPTY | '|' | '&' | ';' | '(' | ')') {
                break;
            }
            if i && self.brace_pending() {
                self.set_misreading("brace_text_read_again");
            }
            if f == '<' || f == '>' {
                if self.cn(1) == '(' {
                    if let Some(l) = self.process_subst()? {
                        t.push(l);
                    }
                    continue;
                }
                break;
            }
            if f == '"' {
                t.push(self.dquote()?);
                continue;
            }
            if f == '\'' {
                let l = self.tok("arg");
                t.push(self.g("raw_string", &l)?);
                continue;
            }
            if f == '$' {
                if self.sticky_here(re_jn()) {
                    self.set_misreading("brace_text_read_again");
                }
                let l = self.cn(1);
                if l == '\'' {
                    let h = self.tok("arg");
                    t.push(self.g("ansi_c_string", &h)?);
                    continue;
                }
                if l == '"' {
                    let b = self.b();
                    let h = Tok { ty: "DOLLAR", value: "$".into(), start: b, end: b + 1 };
                    self.adv();
                    t.push(self.g("$", &h)?);
                    t.push(self.dquote()?);
                    continue;
                }
                if l == '`' {
                    let b = self.b();
                    let h = Tok { ty: "DOLLAR", value: "$".into(), start: b, end: b + 1 };
                    self.adv();
                    t.push(self.g("$", &h)?);
                    continue;
                }
                if let Some(b) = self.dollar()? {
                    t.push(b);
                }
                continue;
            }
            if f == '`' {
                if self.in_backtick > 0 {
                    break;
                }
                let l = self.backtick()?;
                t.push(l);
                continue;
            }
            if f == '{' {
                if let Some(l) = self.brace_expression()? {
                    t.push(l);
                    continue;
                }
                let b = self.cn(1);
                if matches!(b, ';' | '|' | '&' | '\n' | EMPTY | ')' | ' ' | '\t') {
                    let p = self.b();
                    self.adv();
                    let bb = self.b();
                    t.push(self.u("word", p, bb, vec![])?);
                    continue;
                }
                if let Some(h) = self.brace_words()? {
                    i = i || self.brace_leftover(&h);
                    for p in h {
                        Self::word_bracket(&mut s, &p.text);
                        t.push(p);
                        self.word_parts(&t, &mut s);
                    }
                    continue;
                }
            }
            if f == '}' {
                let l = self.b();
                self.adv();
                let bb = self.b();
                t.push(self.u("word", l, bb, vec![])?);
                continue;
            }
            if f == '[' || f == ']' {
                if !t.is_empty() || r {
                    Self::word_bracket(&mut s, &f.to_string());
                }
                let l = self.b();
                self.adv();
                let bb = self.b();
                t.push(self.u("word", l, bb, vec![])?);
                continue;
            }
            let Some(d) = self.bare_word()? else { break };
            if d.ty == "word" && re_numeric_base().is_match(&d.text) && self.c() == '$' && (self.cn(1) == '{' || self.cn(1) == '(') {
                if let Some(l) = self.dollar()? {
                    let kids = vec![l.clone()];
                    t.push(self.u("number", d.start, l.end, kids)?);
                    continue;
                }
            }
            t.push(d);
        }
        self.word_parts(&t, &mut s);
        if let Some(st) = &s {
            if st.subscript_depth > 0 {
                let (br, rq) = (st.brackets, st.subscript_runs_quotes);
                self.subscript_scan(br, rq)?;
            }
        }
        if t.iter().any(dq_with_backtick) && t.iter().any(|f| re_lookbehind_brace().is_match(&f.text)) {
            self.set_misreading("brace_text_read_again");
        }
        if t.is_empty() {
            return Ok(None);
        }
        if t.len() == 1 {
            return Ok(Some(t.remove(0)));
        }
        let a = t[0].start;
        let l = ml(&t)?.end;
        Ok(Some(self.u("concatenation", a, l, t)?))
    }

    fn bare_word(&mut self) -> R<Option<N>> {
        let n = self.b();
        let r = self.i;
        while self.i < self.len {
            let i = self.c();
            if i == '\\' {
                if self.i + 1 >= self.len {
                    break;
                }
                if self.at(self.i + 1) == '\n' {
                    break;
                }
                self.adv();
                self.adv();
                continue;
            }
            if matches!(i, ' ' | '\t' | '\n' | '\r' | EMPTY | '|' | '&' | ';' | '(' | ')' | '<' | '>' | '"' | '\'' | '$' | '`' | '{' | '}' | '[' | ']') {
                break;
            }
            self.adv();
        }
        if self.b() == n {
            return Ok(None);
        }
        let t = self.slice(r, self.i);
        let s = if re_numeric().is_match(&t) { "number" } else { "word" };
        let b = self.b();
        Ok(Some(self.u(s, n, b, vec![])?))
    }

    fn brace_leftover(&self, n: &[N]) -> bool {
        n.last().map(|l| l.text != "}").unwrap_or(true)
            || n.iter().skip(1).any(|r| r.text.contains('{'))
            || (!n.iter().any(|r| re_er_escape().replace_all(&r.text, "").contains(','))
                && self.src.get(self.b()..).map(|rest| rest.contains('}')).unwrap_or(false))
    }

    fn brace_pending(&mut self) -> bool {
        let n = self.c();
        if n == '`' || n == '\'' || n == '"' {
            return true;
        }
        let r = self.cn(1);
        self.sticky_here(re_vn()) || (n == '$' && (r == '(' || r == '\'' || (r == '{' && !self.sticky_here(re_pn()))))
    }

    fn brace_expression(&mut self) -> R<Option<N>> {
        let n = self.mark();
        if self.c() != '{' {
            return Ok(None);
        }
        let r = self.b();
        self.adv();
        let t = self.b();
        let s = self.b();
        while is_digit(self.c()) || is_alpha_(self.c()) {
            self.adv();
        }
        let i = self.b();
        if i == s || self.c() != '.' || self.cn(1) != '.' {
            self.reset(n);
            return Ok(None);
        }
        let a = self.b();
        self.adv();
        self.adv();
        let l = self.b();
        let f = self.b();
        while is_digit(self.c()) || is_alpha_(self.c()) {
            self.adv();
        }
        let d = self.b();
        if d == f || self.c() != '}' {
            self.reset(n);
            return Ok(None);
        }
        let ll = self.b();
        self.adv();
        let b = self.b();
        let h = self.z(s, i);
        let p = self.z(f, d);
        let sn = re_digits().is_match(&h);
        let mn = re_digits().is_match(&p);
        if sn != mn {
            self.reset(n);
            return Ok(None);
        }
        if !sn && (h.chars().count() != 1 || p.chars().count() != 1) {
            self.reset(n);
            return Ok(None);
        }
        if re_jt().is_match(&format!("{h}..{p}")) {
            self.set_misreading("brace_text_read_again");
        }
        let y = if sn { "number" } else { "word" };
        let v = if mn { "number" } else { "word" };
        let k0 = self.u("{", r, t, vec![])?;
        let k1 = self.u(y, s, i, vec![])?;
        let k2 = self.u("..", a, l, vec![])?;
        let k3 = self.u(v, f, d, vec![])?;
        let k4 = self.u("}", ll, b, vec![])?;
        Ok(Some(self.u("brace_expression", r, b, vec![k0, k1, k2, k3, k4])?))
    }

    fn brace_words(&mut self) -> R<Option<Vec<N>>> {
        if self.c() != '{' {
            return Ok(None);
        }
        let n = self.b();
        self.adv();
        let r = self.b();
        let mut t: Vec<N> = vec![self.u("word", n, r, vec![])?];
        while self.i < self.len {
            let s = self.c();
            if matches!(s, '}' | '\n' | ';' | '|' | '&' | ' ' | '\t' | '<' | '>' | '(' | ')') {
                break;
            }
            if s == '[' || s == ']' {
                let l = self.b();
                self.adv();
                let bb = self.b();
                t.push(self.u("word", l, bb, vec![])?);
                continue;
            }
            let i = self.b();
            while self.i < self.len {
                let l = self.c();
                if l == '\\' && self.i + 1 < self.len {
                    self.adv();
                    self.adv();
                    continue;
                }
                if matches!(l, '}' | '\n' | ';' | '|' | '&' | ' ' | '\t' | '<' | '>' | '(' | ')' | '[' | ']') {
                    break;
                }
                if self.brace_pending() {
                    self.set_misreading("brace_text_read_again");
                }
                self.adv();
            }
            let a = self.b();
            if a > i {
                let l = self.z(i, a);
                if self.c() == '}' && re_jt().is_match(&l) {
                    self.set_misreading("brace_text_read_again");
                }
                let f = if re_numeric().is_match(&l) { "number" } else { "word" };
                t.push(self.u(f, i, a, vec![])?);
            } else {
                break;
            }
        }
        if self.c() == '}' {
            let s = self.b();
            self.adv();
            let bb = self.b();
            t.push(self.u("word", s, bb, vec![])?);
        }
        self.note_brace(n)?;
        Ok(Some(t))
    }
}

fn dq_with_backtick(e: &N) -> bool {
    e.ty == "string" && e.children.iter().any(|n| re_tr_a().is_match(&n.text) && n.text.contains('"'))
}

lre!(pub re_blank_only, r"^[ \t]+$", "");
lre!(pub re_zsh_brace_hint, r"\\\n|\$\[|\$\{[ \t\n|]", "");
lre!(pub re_subscript_hash, r"^#?%?$|\[", "");
lre!(pub re_cqa, r"\$(?:\{(?:\([^)}]{0,32}\))?)?[#^=~+!]*(?:[A-Za-z_]\w*)?[\u0080-\uffff]", "");
lre!(pub re_quote_or_bs_text, r"['\\]", "");

pub fn dollar_non_ascii(text: &str) -> bool {
    re_cqa().is_match(text)
}

impl P {
    fn skip_quoted(&mut self, n: &str) {
        let r = n.chars().last().unwrap_or('\'');
        if n == "$'" {
            self.adv();
        }
        self.adv();
        while self.i < self.len && self.c() != r {
            if n != "'" && self.c() == '\\' && self.i + 1 < self.len {
                self.adv();
            } else if (r == '"' || self.in_dquote > 0) && (self.c() == '$' || self.c() == '`') {
                self.zsh_brace_diff = true;
            }
            self.adv();
        }
    }

    fn flag_scan(&self, n: usize) -> i64 {
        let mut t = n;
        while t < self.len && dollar_flag(self.chars[t]) {
            t += 1;
        }
        let mut s = false;
        while t < self.len {
            let i = self.chars[t];
            if is_word(i) {
                t += 1;
            } else if (i as u32) >= 0x80 {
                s = true;
                t += 1;
            } else {
                break;
            }
        }
        if s { t as i64 } else { -1 }
    }

    fn dq_flush(&mut self, n: &mut Vec<N>, r: usize, t: usize) -> R<()> {
        if self.b() > r {
            let s = self.slice(t, self.i);
            if !re_blank_only().is_match(&s) {
                let b = self.b();
                n.push(self.u("string_content", r, b, vec![])?);
            }
        }
        Ok(())
    }

    fn dquote(&mut self) -> R<N> {
        let n = self.b();
        self.adv();
        self.in_dquote += 1;
        let r = self.b();
        let mut s: Vec<N> = vec![self.u("\"", n, r, vec![])?];
        let mut i = self.b();
        let mut a = self.i;
        while self.i < self.len {
            let f = self.c();
            if f == '"' {
                break;
            }
            if f == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if f == '\n' {
                self.dq_flush(&mut s, i, a)?;
                self.adv();
                i = self.b();
                a = self.i;
                continue;
            }
            if f == '$' {
                let d = self.cn(1);
                if d == '(' || d == '{' || (d == '[' && self.arith_math()) || is_alpha_(d) || special_param(d) || is_digit(d) || high(d) || (dollar_flag(d) && self.flag_scan(self.i + 1) != -1) {
                    self.dq_flush(&mut s, i, a)?;
                    if let Some(l) = self.dollar()? {
                        s.push(l);
                    }
                    i = self.b();
                    a = self.i;
                    continue;
                }
                if d != '"' && d != EMPTY {
                    self.dq_flush(&mut s, i, a)?;
                    let l = self.b();
                    self.adv();
                    let bb = self.b();
                    s.push(self.u("$", l, bb, vec![])?);
                    i = self.b();
                    a = self.i;
                    continue;
                }
            }
            if f == '`' {
                self.dq_flush(&mut s, i, a)?;
                let d = self.backtick()?;
                s.push(d);
                i = self.b();
                a = self.i;
                continue;
            }
            self.adv();
        }
        self.dq_flush(&mut s, i, a)?;
        let l;
        if self.c() == '"' {
            let f = self.b();
            self.adv();
            let bb = self.b();
            l = self.u("\"", f, bb, vec![])?;
        } else {
            let b = self.b();
            l = self.u("\"", b, b, vec![])?;
        }
        s.push(l.clone());
        self.in_dquote -= 1;
        self.u("string", n, l.end, s)
    }

    fn skip_backticks(&mut self) {
        self.adv();
        while self.i < self.len && self.c() != '`' {
            if self.c() == '\\' && self.i + 1 < self.len {
                self.adv();
            }
            self.adv();
        }
    }

    fn dollar(&mut self) -> R<Option<N>> {
        let n = self.i;
        let r = self.cn(1);
        let t = self.b();
        if r == '(' && self.cn(2) == '(' {
            self.adv();
            self.adv();
            self.adv();
            let b = self.b();
            let f = self.u("$((", t, b, vec![])?;
            let d = self.mark();
            let l = self.i;
            let mut b_ = self.arith_list("))", "var")?;
            self.skip_ws();
            let h = self.arith_close(l, ')', true)?;
            let mut s = false;
            if self.c() != ')' || self.cn(1) != ')' {
                self.arith_skip_to(d, "))");
                s = true;
                self.arith_mark(h);
            }
            self.set_dollar_end(n, self.i + 2);
            let p;
            if self.c() == ')' && self.cn(1) == ')' {
                let m = self.b();
                self.adv();
                self.adv();
                let bb = self.b();
                p = self.u("))", m, bb, vec![])?;
            } else {
                let bb = self.b();
                p = self.u("))", bb, bb, vec![])?;
            }
            let mut kids = vec![f];
            kids.append(&mut b_);
            kids.push(p.clone());
            return Ok(Some(self.u(if s { "ERROR" } else { "arithmetic_expansion" }, t, p.end, kids)?));
        }
        if r == '[' {
            self.adv();
            self.adv();
            let b = self.b();
            let f = self.u("$[", t, b, vec![])?;
            let d = self.mark();
            let l = self.i;
            let mut b_ = self.arith_list("]", "var")?;
            self.skip_ws();
            let h = self.arith_close(l, ']', false)?;
            let mut s = false;
            if self.c() != ']' {
                self.arith_skip_to(d, "]");
                s = true;
                self.arith_mark(h);
            }
            self.set_dollar_end(n, self.i + 1);
            let p;
            if self.c() == ']' {
                let m = self.b();
                self.adv();
                let bb = self.b();
                p = self.u("]", m, bb, vec![])?;
            } else {
                let bb = self.b();
                p = self.u("]", bb, bb, vec![])?;
            }
            let mut kids = vec![f];
            kids.append(&mut b_);
            kids.push(p.clone());
            return Ok(Some(self.u(if s { "ERROR" } else { "arithmetic_expansion" }, t, p.end, kids)?));
        }
        if r == '(' {
            self.adv();
            self.adv();
            let bb = self.b();
            let f = self.u("$(", t, bb, vec![])?;
            let (d, l) = (self.in_dquote, self.in_for_head);
            self.in_dquote = 0;
            self.in_for_head = false;
            let mut b = self.stmt_list(Some(")"))?;
            self.in_dquote = d;
            self.in_for_head = l;
            self.skip_ws();
            let h;
            let mut p = false;
            if self.c() == ')' {
                let s = self.b();
                self.adv();
                let bb = self.b();
                h = self.u(")", s, bb, vec![])?;
            } else {
                p = true;
                self.zsh_brace_diff = true;
                let s = self.b();
                let mut m = 1;
                while self.i < self.len {
                    let y = self.c();
                    if y == '\\' && self.i + 1 < self.len {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if y == '"' || y == '\'' {
                        self.skip_quoted(&y.to_string());
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if y == '`' {
                        self.skip_backticks();
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if y == '$' && self.cn(1) == '$' {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if y == '$' && self.cn(1) == '\'' {
                        self.skip_quoted("$'");
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if y == '(' {
                        m += 1;
                    } else if y == ')' {
                        m -= 1;
                        if m == 0 {
                            break;
                        }
                    }
                    self.adv();
                }
                let bb = self.b();
                b.push(self.u("ERROR", s, bb, vec![])?);
                if self.c() == ')' {
                    let y = self.b();
                    self.adv();
                    let bb = self.b();
                    h = self.u(")", y, bb, vec![])?;
                } else {
                    let bb = self.b();
                    h = self.u("ERROR", bb, bb, vec![])?;
                }
            }
            if !p && b.len() == 1 && b[0].ty == "redirected_statement" && b[0].children.len() == 1 && b[0].children[0].ty == "file_redirect" {
                b = b[0].children.clone();
            }
            self.set_dollar_end(n, self.i);
            let mut kids = vec![f];
            kids.append(&mut b);
            kids.push(h.clone());
            return Ok(Some(self.u(if p { "ERROR" } else { "command_substitution" }, t, h.end, kids)?));
        }
        if r == '{' {
            self.adv();
            self.adv();
            let bb = self.b();
            let f = self.u("${", t, bb, vec![])?;
            let mut d = self.expansion_head()?;
            let l;
            let mut b = false;
            while self.c() == '\n' {
                self.adv();
            }
            if self.c() == '}' {
                let h = self.b();
                self.adv();
                let bb = self.b();
                l = self.u("}", h, bb, vec![])?;
            } else {
                b = true;
                self.zsh_brace_diff = true;
                let h = self.b();
                let mut p = 1;
                while self.i < self.len {
                    let m = self.c();
                    if m == '\\' && self.i + 1 < self.len {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if m == '"' || m == '\'' {
                        self.skip_quoted(&m.to_string());
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if m == '$' && self.cn(1) == '(' {
                        let mut y = 1;
                        self.adv();
                        self.adv();
                        while self.i < self.len && y > 0 {
                            let v = self.c();
                            if v == '\\' && self.i + 1 < self.len {
                                self.adv();
                            } else if v == '$' && self.cn(1) == '$' {
                                self.adv();
                            } else if v == '$' && self.cn(1) == '\'' {
                                self.skip_quoted("$'");
                            } else if v == '"' || v == '\'' {
                                self.skip_quoted(&v.to_string());
                            } else if v == '`' {
                                self.adv();
                                while self.i < self.len && self.c() != '`' {
                                    if self.c() == '\\' && self.i + 1 < self.len {
                                        self.adv();
                                    }
                                    self.adv();
                                }
                            } else if v == '(' {
                                y += 1;
                            } else if v == ')' {
                                y -= 1;
                            }
                            self.adv();
                        }
                        continue;
                    }
                    if m == '`' {
                        self.skip_backticks();
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if m == '$' && self.cn(1) == '$' {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if m == '$' && self.cn(1) == '\'' {
                        self.skip_quoted("$'");
                        if self.i < self.len {
                            self.adv();
                        }
                        continue;
                    }
                    if m == '$' && self.cn(1) == '{' {
                        p += 1;
                        self.adv();
                    } else if m == '}' {
                        p -= 1;
                        if p == 0 {
                            break;
                        }
                    }
                    self.adv();
                }
                let bb = self.b();
                let s = self.u("ERROR", h, bb, vec![])?;
                if self.c() == '}' {
                    let m = self.b();
                    self.adv();
                    let bb = self.b();
                    l = self.u("}", m, bb, vec![])?;
                } else {
                    let bb = self.b();
                    l = self.u("ERROR", bb, bb, vec![])?;
                }
                d.push(s);
            }
            if !b && self.in_dquote > 0 && self.z(f.end, l.start).contains('\'') {
                b = true;
            }
            if !b && dollar_non_ascii(&self.z(t, l.start)) {
                b = true;
            }
            if re_zsh_brace_hint().is_match(&self.z(f.end, l.start)) {
                self.zsh_brace_diff = true;
            }
            let ty = if b || self.zsh_brace_diff || self.dollar_operand_diff { "ERROR" } else { "expansion" };
            let mut kids = vec![f];
            kids.append(&mut d);
            kids.push(l.clone());
            return Ok(Some(self.u(ty, t, l.end, kids)?));
        }
        if r == '\'' {
            self.skip_quoted("$'");
            if self.c() == '\'' {
                self.adv();
            }
            let b = self.b();
            self.note_quote_diff(t, b, false);
            return Ok(Some(self.u("ansi_c_string", t, b, vec![])?));
        }
        self.adv();
        let s = self.b();
        let i = self.u("$", t, s, vec![])?;
        let a = self.c();
        if high(a) {
            while is_word(self.c()) || high(self.c()) {
                self.adv();
            }
            let bb = self.b();
            return Ok(Some(self.u("ERROR", t, bb, vec![])?));
        }
        if a == '_' && !is_word(self.cn(1)) && !high(self.cn(1)) {
            let f = self.b();
            self.adv();
            let bb = self.b();
            let d = self.u("special_variable_name", f, bb, vec![])?;
            let bb = self.b();
            return Ok(Some(self.u("simple_expansion", t, bb, vec![i, d])?));
        }
        if is_alpha_(a) {
            let f = self.b();
            while is_word(self.c()) {
                self.adv();
            }
            if high(self.c()) {
                while is_word(self.c()) || high(self.c()) {
                    self.adv();
                }
                let bb = self.b();
                return Ok(Some(self.u("ERROR", t, bb, vec![])?));
            }
            let bb = self.b();
            let d = self.u("variable_name", f, bb, vec![])?;
            return Ok(Some(self.u("simple_expansion", t, bb, vec![i, d])?));
        }
        let l = a == '#' && !dollar_flag(self.cn(1));
        if dollar_flag(a) && !l {
            let f = self.flag_scan(self.i);
            if f != -1 {
                while (self.i as i64) < f {
                    self.adv();
                }
                let bb = self.b();
                return Ok(Some(self.u("ERROR", t, bb, vec![])?));
            }
        }
        if is_digit(a) {
            let f = self.b();
            self.adv();
            let bb = self.b();
            let d = self.u("variable_name", f, bb, vec![])?;
            return Ok(Some(self.u("simple_expansion", t, bb, vec![i, d])?));
        }
        if special_param(a) {
            let f = self.b();
            self.adv();
            let bb = self.b();
            let d = self.u("special_variable_name", f, bb, vec![])?;
            return Ok(Some(self.u("simple_expansion", t, bb, vec![i, d])?));
        }
        Ok(Some(i))
    }
}

impl P {
    fn expansion_head(&mut self) -> R<Vec<N>> {
        let mut n: Vec<N> = Vec::new();
        self.skip_ws();
        {
            let i = self.c();
            let a = self.cn(1);
            if i == '#' && a == '!' && self.cn(2) == '}' {
                self.adv();
                self.adv();
                return Ok(n);
            }
            if i == '!' && a == '#' {
                let mut l = 2;
                if self.cn(l) == '#' {
                    l += 1;
                }
                if self.cn(l) == ' ' {
                    l += 1;
                }
                if self.cn(l) == '}' {
                    while l > 0 {
                        l -= 1;
                        self.adv();
                    }
                    return Ok(n);
                }
            }
        }
        if self.c() == '#' {
            let i = self.b();
            self.adv();
            let bb = self.b();
            n.push(self.u("#", i, bb, vec![])?);
        }
        let r = self.c();
        if (r == '!' || r == '=' || r == '~') && (is_alpha_(self.cn(1)) || is_digit(self.cn(1))) {
            let i = self.b();
            self.adv();
            let bb = self.b();
            n.push(self.u(&r.to_string(), i, bb, vec![])?);
        }
        self.skip_ws();
        if is_alpha_(self.c()) {
            let i = self.b();
            while is_word(self.c()) {
                self.adv();
            }
            let bb = self.b();
            n.push(self.u("variable_name", i, bb, vec![])?);
        } else if is_digit(self.c()) {
            let i = self.b();
            while is_digit(self.c()) {
                self.adv();
            }
            let bb = self.b();
            n.push(self.u("variable_name", i, bb, vec![])?);
        } else if special_param(self.c()) {
            let i = self.b();
            self.adv();
            let bb = self.b();
            n.push(self.u("special_variable_name", i, bb, vec![])?);
        }
        if self.c() == '[' {
            let i = n.last().cloned();
            let a = self.b();
            self.adv();
            let bb = self.b();
            let l = self.u("[", a, bb, vec![])?;
            let f = self.subscript_expr()?;
            self.skip_ws();
            let d = self.b();
            if self.c() == ']' {
                self.adv();
            }
            let bb = self.b();
            let ll = self.u("]", d, bb, vec![])?;
            if let Some(i) = i {
                let b = match f {
                    Some(f) => vec![i.clone(), l, f, ll],
                    None => vec![i.clone(), l, ll],
                };
                let bb = self.b();
                let h = self.u("subscript", i.start, bb, b)?;
                n.pop();
                n.push(h);
            } else {
                let b = match f {
                    Some(f) => vec![l, f, ll],
                    None => vec![l, ll],
                };
                let bb = self.b();
                n.push(self.u("ERROR", a, bb, b)?);
            }
        }
        self.skip_ws();
        let t = self.c();
        if (t == '*' || t == '@') && self.cn(1) == '}' {
            let i = self.b();
            self.adv();
            let bb = self.b();
            n.push(self.u(&t.to_string(), i, bb, vec![])?);
            return Ok(n);
        }
        if t == '@' && is_alpha_(self.cn(1)) {
            let i = self.b();
            self.adv();
            let bb = self.b();
            n.push(self.u("@", i, bb, vec![])?);
            while is_word(self.c()) {
                self.adv();
            }
            return Ok(n);
        }
        let s = self.c();
        if s == ':' {
            let i = self.cn(1);
            if i == '}' {
                self.adv();
                return Ok(n);
            }
            if i != '-' && i != '=' && i != '?' && i != '+' {
                self.adv();
                self.skip_ws();
                let a = self.c();
                let l;
                if a == '-' && is_digit(self.cn(1)) {
                    let f = self.b();
                    self.adv();
                    while is_digit(self.c()) {
                        self.adv();
                    }
                    let bb = self.b();
                    l = Some(self.u("number", f, bb, vec![])?);
                } else {
                    l = self.arith_one(":}", "var")?;
                }
                if let Some(l) = l {
                    n.push(l);
                }
                self.skip_ws();
                if self.c() == ':' {
                    self.adv();
                    self.skip_ws();
                    let f = self.c();
                    let d;
                    if f == '-' && is_digit(self.cn(1)) {
                        let l = self.b();
                        self.adv();
                        while is_digit(self.c()) {
                            self.adv();
                        }
                        let bb = self.b();
                        d = Some(self.u("number", l, bb, vec![])?);
                    } else {
                        d = self.arith_one("}", "var")?;
                    }
                    if let Some(d) = d {
                        n.push(d);
                    }
                }
                return Ok(n);
            }
        }
        if matches!(s, ':' | '#' | '%' | '/' | '^' | ',' | '-' | '=' | '?' | '+') {
            let i = self.b();
            let a = self.cn(1);
            let mut l = s.to_string();
            if s == ':' && matches!(a, '-' | '=' | '?' | '+') {
                self.adv();
                self.adv();
                l = format!("{s}{a}");
            } else if matches!(s, '#' | '%' | '/' | '^' | ',') && a == s {
                self.adv();
                self.adv();
                l = format!("{s}{s}");
            } else {
                self.adv();
            }
            let f = n.last().map(|x| x.ty.clone());
            let d = f.as_deref() == Some("variable_name")
                || (f.as_deref() == Some("special_variable_name") && !(n.first().map(|x| x.ty.as_str()) == Some("#") && n.get(1).map(|x| x.text.as_str()) == Some("#")))
                || f.as_deref() == Some("subscript");
            let bb = self.b();
            n.push(self.u(&l, i, bb, vec![])?);
            let big_l = self.b();
            let b = n.len();
            let h = matches!(l.as_str(), "#" | "##" | "%" | "%%" | "/" | "//" | "^" | "^^" | "," | ",,");
            if l == "/" || l == "//" {
                let p = self.c();
                if p == '#' || p == '%' {
                    let m = self.b();
                    self.adv();
                    let bb = self.b();
                    n.push(self.u(&p.to_string(), m, bb, vec![])?);
                }
                if self.c() == '"' {
                    n.push(self.dquote()?);
                    if let Some(m) = self.operand("regex", true)? {
                        n.push(m);
                    }
                } else if let Some(m) = self.operand("regex", true)? {
                    n.push(m);
                }
                let sb = self.b();
                self.note_quote_range(big_l, sb);
                if self.c() == '/' {
                    let m = self.b();
                    self.adv();
                    let bb = self.b();
                    n.push(self.u("/", m, bb, vec![])?);
                    let y = self.operand("replword", false)?;
                    let bb = self.b();
                    let cond = self.dollar_quote_in(big_l, bb) || self.quoted_code_in(big_l, bb);
                    let ty0 = n.first().map(|x| x.ty.as_str()) == Some("#");
                    if cond && (ty0 || re_subscript_hash().is_match(&self.z(big_l, sb))) {
                        self.note_quote_range(big_l, bb);
                    }
                    if let Some(y) = y {
                        if y.ty == "concatenation" && y.children.len() == 2 && y.children[0].ty == "command_substitution" {
                            n.push(y.children[0].clone());
                            n.push(y.children[1].clone());
                        } else {
                            n.push(y);
                        }
                    }
                }
            } else if matches!(l.as_str(), "#" | "##" | "%" | "%%") {
                for p in self.pattern_parts()? {
                    n.push(p);
                }
            } else if let Some(p) = self.operand(if h { "regex" } else { "word" }, false)? {
                n.push(p);
            }
            if !l.starts_with('/') && (h || n.first().map(|x| x.ty.as_str()) == Some("#") || (!d && (l == "+" || l == "="))) {
                let bb = self.b();
                self.note_quote_range(big_l, bb);
            }
            let bb = self.b();
            if self.quote_or_backslash_offsets.is_none() {
                self.quote_or_backslash_offsets = Some(self.match_offsets(re_quote_or_backslash()));
            }
            if !d && Self::in_range(self.quote_or_backslash_offsets.as_ref().unwrap(), big_l, bb) {
                let mut p: Vec<N> = n[b..].iter().rev().cloned().collect();
                let mut sacc = String::new();
                let mut m = big_l;
                while let Some(y) = p.pop() {
                    let key = Rc::as_ptr(&y) as usize;
                    if self.operands_read.contains(&key) || (y.ty == "command_substitution" && y.children.first().map(|c| c.ty.as_str()) == Some("$(")) {
                        sacc.push_str(&self.z(m, y.start));
                        m = y.end;
                    } else {
                        for ch in y.children.iter().rev() {
                            p.push(ch.clone());
                        }
                    }
                }
                for y in &n[b..] {
                    self.operands_read.insert(Rc::as_ptr(y) as usize);
                }
                let tail = self.z(m, self.b());
                if re_quote_or_bs_text().is_match(&format!("{sacc}{tail}")) && self.sw(SW_LE) {
                    self.zsh_brace_diff = true;
                }
            }
        }
        Ok(n)
    }

    fn word_flush(&mut self, n: &mut Vec<N>, r: usize, t: &mut Option<Ws>) -> R<()> {
        if self.b() > r {
            let b = self.b();
            n.push(self.u("word", r, b, vec![])?);
            self.word_parts(n, t);
        }
        Ok(())
    }

    fn regex_flush(&mut self, n: &mut Vec<N>, r: usize) -> R<()> {
        if self.b() > r {
            let b = self.b();
            n.push(self.u("regex", r, b, vec![])?);
        }
        Ok(())
    }

    fn pattern_parts(&mut self) -> R<Vec<N>> {
        let mut n: Vec<N> = Vec::new();
        let mut r = self.b();
        while self.i < self.len {
            let t = self.c();
            if t == '}' {
                break;
            }
            if t == '{' {
                self.zsh_brace_diff = true;
            }
            if t == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if t == '"' {
                self.regex_flush(&mut n, r)?;
                n.push(self.dquote()?);
                r = self.b();
                continue;
            }
            if t == '\'' {
                self.regex_flush(&mut n, r)?;
                let s = self.b();
                self.adv();
                while self.i < self.len && self.c() != '\'' {
                    self.adv();
                }
                if self.c() == '\'' {
                    self.adv();
                }
                let bb = self.b();
                n.push(self.u("raw_string", s, bb, vec![])?);
                r = self.b();
                continue;
            }
            if t == '`' {
                self.zsh_brace_diff = true;
                self.skip_backticks();
                if self.c() == '`' {
                    self.adv();
                }
                continue;
            }
            if t == '$' {
                let s = self.cn(1);
                if s == '$' {
                    self.adv();
                    self.adv();
                    continue;
                }
                if s == '\'' {
                    self.regex_flush(&mut n, r)?;
                    let i = self.b();
                    self.skip_quoted("$'");
                    if self.c() == '\'' {
                        self.adv();
                    }
                    let bb = self.b();
                    n.push(self.u("ansi_c_string", i, bb, vec![])?);
                    r = self.b();
                    continue;
                }
                if s == '{' {
                    let mut i = 1;
                    self.adv();
                    self.adv();
                    while self.i < self.len && i > 0 {
                        let a = self.c();
                        if a == '\\' && self.i + 1 < self.len {
                            self.adv();
                        } else if a == '$' && self.cn(1) == '$' {
                            self.adv();
                        } else if a == '$' && self.cn(1) == '\'' {
                            self.skip_quoted("$'");
                        } else if a == '"' || a == '\'' {
                            self.skip_quoted(&a.to_string());
                        } else if a == '`' {
                            self.zsh_brace_diff = true;
                            self.adv();
                            while self.i < self.len && self.c() != '`' {
                                if self.c() == '\\' && self.i + 1 < self.len {
                                    self.adv();
                                }
                                self.adv();
                            }
                        } else if a == '$' && self.cn(1) == '{' {
                            i += 1;
                            self.adv();
                        } else if a == '$' && self.cn(1) == '(' {
                            self.zsh_brace_diff = true;
                        } else if a == '{' {
                            self.zsh_brace_diff = true;
                        } else if a == '}' {
                            i -= 1;
                        }
                        self.adv();
                    }
                    continue;
                }
                if s == '(' {
                    self.zsh_brace_diff = true;
                    let mut i = 1;
                    self.adv();
                    self.adv();
                    while self.i < self.len && i > 0 {
                        let a = self.c();
                        if a == '\\' && self.i + 1 < self.len {
                            self.adv();
                        } else if a == '$' && self.cn(1) == '$' {
                            self.adv();
                        } else if a == '$' && self.cn(1) == '\'' {
                            self.skip_quoted("$'");
                        } else if a == '"' || a == '\'' {
                            self.skip_quoted(&a.to_string());
                        } else if a == '`' {
                            self.adv();
                            while self.i < self.len && self.c() != '`' {
                                if self.c() == '\\' && self.i + 1 < self.len {
                                    self.adv();
                                }
                                self.adv();
                            }
                        } else if a == '(' {
                            i += 1;
                        } else if a == ')' {
                            i -= 1;
                        }
                        self.adv();
                    }
                    continue;
                }
            }
            self.adv();
        }
        self.regex_flush(&mut n, r)?;
        Ok(n)
    }
}

impl P {
    fn skip_plain_backticks(&mut self) {
        self.adv();
        while self.i < self.len && self.c() != '`' {
            if self.c() == '\\' && self.i + 1 < self.len {
                self.adv();
            }
            self.adv();
        }
    }

    fn operand(&mut self, mode: &str, r: bool) -> R<Option<N>> {
        let t = self.b();
        if mode == "word" && self.c() == '(' {
            self.adv();
            let b0 = self.b();
            let mut l: Vec<N> = vec![self.u("(", t, b0, vec![])?];
            while self.i < self.len {
                self.skip_ws();
                let b = self.c();
                if b == ')' || b == '}' || b == '\n' || b == EMPTY {
                    break;
                }
                let h = self.b();
                while self.i < self.len {
                    let p = self.c();
                    if matches!(p, ')' | '}' | ' ' | '\t' | '\n' | EMPTY) {
                        break;
                    }
                    if p == '\\' && self.i + 1 < self.len {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if p == '$' && self.cn(1) == '$' {
                        self.adv();
                        self.adv();
                        continue;
                    }
                    if p == '$' && self.cn(1) == '\'' {
                        self.skip_quoted("$'");
                        if self.c() == '\'' {
                            self.adv();
                        }
                        continue;
                    }
                    if p == '$' && self.cn(1) == '(' {
                        self.zsh_brace_diff = true;
                    }
                    if p == '"' || p == '\'' {
                        self.skip_quoted(&p.to_string());
                        if self.c() == p {
                            self.adv();
                        }
                        continue;
                    }
                    if p == '`' {
                        self.zsh_brace_diff = true;
                        self.skip_plain_backticks();
                        if self.c() == '`' {
                            self.adv();
                        }
                        continue;
                    }
                    if p == '{' {
                        self.zsh_brace_diff = true;
                    }
                    self.adv();
                }
                if self.b() > h {
                    let bb = self.b();
                    l.push(self.u("word", h, bb, vec![])?);
                } else {
                    break;
                }
            }
            if self.c() == ')' {
                let b = self.b();
                self.adv();
                let bb = self.b();
                l.push(self.u(")", b, bb, vec![])?);
            }
            while self.c() == '\n' {
                self.adv();
            }
            let bb = self.b();
            return Ok(Some(self.u("array", t, bb, l)?));
        }
        if mode == "regex" {
            while self.i < self.len {
                let l = self.c();
                if l == '{' {
                    self.zsh_brace_diff = true;
                }
                if l == '}' {
                    break;
                }
                if r && l == '/' {
                    break;
                }
                if l == '\\' && self.i + 1 < self.len {
                    self.adv();
                    self.adv();
                    continue;
                }
                if l == '"' || l == '\'' {
                    self.adv();
                    let b = self.sw(SW_IE);
                    while self.i < self.len && self.c() != l {
                        if self.c() == '\\' && self.i + 1 < self.len {
                            if l == '\'' && b && self.cn(1) == '\'' {
                                self.zsh_brace_diff = true;
                            }
                            self.adv();
                        } else if l == '"' && b && !self.zsh_brace_diff {
                            if self.c() == '`' {
                                self.zsh_brace_diff = true;
                            } else if self.c() == '$' {
                                let mut h = 1;
                                while self.cn(h) == '\\' && self.cn(h + 1) == '\n' {
                                    h += 2;
                                }
                                let p = self.cn(h);
                                if p == '{' || p == '(' || p == '[' {
                                    self.zsh_brace_diff = true;
                                }
                            }
                        }
                        self.adv();
                    }
                    if self.c() == l {
                        self.adv();
                    }
                    continue;
                }
                if l == '`' {
                    self.zsh_brace_diff = true;
                    self.skip_plain_backticks();
                    if self.c() == '`' {
                        self.adv();
                    }
                    continue;
                }
                if l == '$' {
                    let b = self.cn(1);
                    if b == '$' && self.sw(SW_OE) {
                        let mut h = 2;
                        while self.cn(h) == '$' {
                            h += 1;
                        }
                        if h % 2 == 0 && self.cn(h) == '{' {
                            self.dollar_operand_diff = true;
                        }
                        for _ in 1..h {
                            self.adv();
                        }
                        continue;
                    }
                    if b == '{' {
                        let mut h = 0;
                        self.adv();
                        self.adv();
                        h += 1;
                        while self.i < self.len && h > 0 {
                            let p = self.c();
                            if p == '\\' && self.i + 1 < self.len {
                                self.adv();
                            } else if p == '$' && self.cn(1) == '$' {
                                self.adv();
                            } else if p == '$' && self.cn(1) == '\'' {
                                self.skip_quoted("$'");
                            } else if p == '"' || p == '\'' {
                                self.skip_quoted(&p.to_string());
                            } else if p == '`' {
                                self.zsh_brace_diff = true;
                                self.skip_plain_backticks();
                            } else if p == '$' && self.cn(1) == '{' {
                                h += 1;
                                self.adv();
                            } else if p == '$' && self.cn(1) == '(' {
                                self.zsh_brace_diff = true;
                            } else if p == '{' {
                                self.zsh_brace_diff = true;
                            } else if p == '}' {
                                h -= 1;
                            }
                            self.adv();
                        }
                        continue;
                    }
                    if b == '(' {
                        self.zsh_brace_diff = true;
                        let mut h = 0;
                        self.adv();
                        self.adv();
                        h += 1;
                        while self.i < self.len && h > 0 {
                            let p = self.c();
                            if p == '\\' && self.i + 1 < self.len {
                                self.adv();
                            } else if p == '$' && self.cn(1) == '$' {
                                self.adv();
                            } else if p == '$' && self.cn(1) == '\'' {
                                self.skip_quoted("$'");
                            } else if p == '"' || p == '\'' {
                                self.skip_quoted(&p.to_string());
                            } else if p == '`' {
                                self.skip_plain_backticks();
                            } else if p == '(' {
                                h += 1;
                            } else if p == ')' {
                                h -= 1;
                            }
                            self.adv();
                        }
                        continue;
                    }
                }
                self.adv();
            }
            let d = self.b();
            if d == t {
                return Ok(None);
            }
            return Ok(Some(self.u("regex", t, d, vec![])?));
        }
        let mut s: Vec<N> = Vec::new();
        let mut i = self.b();
        let mut a = self.word_state();
        let mut l = self.b();
        while self.i < self.len {
            if self.b() == i {
                self.word_parts(&s, &mut a);
            }
            let d = self.c();
            if d == '}' {
                break;
            }
            if d == '{' {
                self.zsh_brace_diff = true;
            }
            if r && d == '/' {
                break;
            }
            if d == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if a.is_some() {
                if d == ' ' || d == '\t' || d == '\n' {
                    l = self.b() + 1;
                } else if d == ']' || a.as_ref().unwrap().brackets > 0 || self.b() > l {
                    Self::word_bracket(&mut a, &d.to_string());
                }
            }
            let ll = self.cn(1);
            if d == '$' {
                if ll == '{' || ll == '(' || ll == '[' {
                    self.word_flush(&mut s, i, &mut a)?;
                    if let Some(b) = self.dollar()? {
                        s.push(b);
                    }
                    i = self.b();
                    continue;
                }
                if ll == '\'' {
                    self.word_flush(&mut s, i, &mut a)?;
                    let b = self.b();
                    self.skip_quoted("$'");
                    if self.c() == '\'' {
                        self.adv();
                    }
                    let bb = self.b();
                    s.push(self.u("ansi_c_string", b, bb, vec![])?);
                    i = self.b();
                    continue;
                }
                if is_alpha_(ll) || is_digit(ll) || special_param(ll) || high(ll) {
                    self.word_flush(&mut s, i, &mut a)?;
                    if let Some(b) = self.dollar()? {
                        s.push(b);
                    }
                    i = self.b();
                    continue;
                }
                if let Some(a) = a.as_mut() {
                    a.holds_dollar = true;
                    a.after_expansion = true;
                }
            }
            if d == '"' {
                self.word_flush(&mut s, i, &mut a)?;
                s.push(self.dquote()?);
                i = self.b();
                continue;
            }
            if d == '\'' {
                self.word_flush(&mut s, i, &mut a)?;
                let b = self.b();
                self.skip_quoted(&d.to_string());
                if self.c() == '\'' {
                    self.adv();
                }
                let bb = self.b();
                s.push(self.u("raw_string", b, bb, vec![])?);
                i = self.b();
                continue;
            }
            if (d == '<' || d == '>') && ll == '(' {
                self.zsh_brace_diff = true;
                self.word_flush(&mut s, i, &mut a)?;
                if let Some(b) = self.process_subst()? {
                    s.push(b);
                }
                i = self.b();
                continue;
            }
            if d == '`' {
                self.word_flush(&mut s, i, &mut a)?;
                let b = self.backtick()?;
                s.push(b);
                i = self.b();
                continue;
            }
            self.adv();
        }
        self.word_flush(&mut s, i, &mut a)?;
        if s.len() > 1 && s[0].ty == "word" && re_blank_only().is_match(&s[0].text) {
            s.remove(0);
        }
        if s.is_empty() {
            return Ok(None);
        }
        if s.len() == 1 {
            return Ok(Some(s.remove(0)));
        }
        let f = ml(&s)?.end;
        let st = s[0].start;
        Ok(Some(self.u("concatenation", st, f, s)?))
    }

    fn backtick(&mut self) -> R<N> {
        let n = self.b();
        self.adv();
        let bb = self.b();
        let r = self.u("`", n, bb, vec![])?;
        let mut t = self.i;
        {
            let mut d = false;
            while t < self.len {
                let l = self.chars[t];
                if l == '\\' {
                    // A dangling escape has no second character. Reject it
                    // before either recovery path advances past the EOF offset.
                    if t + 1 == self.len {
                        return Err(Abort);
                    }
                    let b = self.at(t + 1);
                    if matches!(b, '`' | '$' | '\\' | '"' | '\n') {
                        d = true;
                    }
                    t += 2;
                    continue;
                }
                if l == '`' {
                    break;
                }
                t += 1;
            }
            if d {
                let l = self.b();
                while self.i < t {
                    self.adv();
                }
                let bb = self.b();
                let b = self.u("backtick_escape_unsupported", l, bb, vec![])?;
                self.zsh_math_diff = self.zsh_math_diff || (re_dwo().is_match(&b.text) && self.arith_math());
                let h;
                if self.c() == '`' {
                    let p = self.b();
                    self.adv();
                    let bb = self.b();
                    h = self.u("`", p, bb, vec![])?;
                } else {
                    let bb = self.b();
                    h = self.u("`", bb, bb, vec![])?;
                }
                return self.u("command_substitution", n, h.end, vec![r, b, h]);
            }
        }
        self.in_backtick += 1;
        let s = self.in_dquote;
        self.in_dquote = 0;
        let i = self.mark();
        let a = std::mem::take(&mut self.heredocs);
        let mut l: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            if self.c() == '`' || self.c() == EMPTY {
                break;
            }
            let d = self.mark();
            let ll = self.tok("cmd");
            if ll.ty == "EOF" || ll.ty == "BACKTICK" {
                self.reset(d);
                break;
            }
            if ll.ty == "NEWLINE" {
                continue;
            }
            self.reset(d);
            let Some(b) = self.and_or()? else { break };
            l.push(b);
            self.skip_ws();
            if self.c() == '`' {
                break;
            }
            let h = self.mark();
            let p = self.tok("cmd");
            if p.ty == "OP" && (p.value == ";" || p.value == "&") {
                l.push(self.g(&p.value, &p)?);
            } else if p.ty != "NEWLINE" {
                self.reset(h);
            }
        }
        self.heredocs = a;
        self.in_backtick -= 1;
        self.in_dquote = s;
        if self.i != t {
            self.reset(i);
            while self.i < t {
                self.adv();
            }
            l.clear();
            let bb = self.b();
            let d = self.u("backtick_body_overrun", r.end, bb, vec![])?;
            self.zsh_math_diff = self.zsh_math_diff || (re_dwo().is_match(&d.text) && self.arith_math());
            l.push(d);
        }
        let f;
        if self.c() == '`' {
            let d = self.b();
            self.adv();
            let bb = self.b();
            f = self.u("`", d, bb, vec![])?;
        } else {
            let bb = self.b();
            f = self.u("`", bb, bb, vec![])?;
        }
        if l.is_empty() {
            let bb = self.b();
            l.push(self.u("backtick_body_empty", r.end, bb, vec![])?);
        }
        let mut kids = vec![r];
        kids.extend(l);
        kids.push(f.clone());
        self.u("command_substitution", n, f.end, kids)
    }
}

lre!(pub re_dwo, r"\((?:\\+\n)*\(|\$(?:\\+\n)*\[", "");

lre!(pub re_extglob_open, r"[*?+@!]\(", "");
lre!(pub re_glob_chars, r"[*?]", "");
lre!(pub re_dash_alpha, r"^[-+?*@!][a-zA-Z]", "");
lre!(pub re_not_glob, r"[*?(]", "");
lre!(pub re_ws_only_lines, r"^(?:[ \t]|\\\n)*$", "");

impl P {
    fn expect_keyword(&mut self, n: &str, r: &mut Vec<N>) -> R<()> {
        self.skip_newlines();
        let t = self.mark();
        let s = self.tok("cmd");
        if s.ty == "WORD" && s.value == n {
            r.push(self.g(n, &s)?);
        } else {
            self.reset(t);
        }
        Ok(())
    }

    fn if_stmt(&mut self, n: &Tok) -> R<N> {
        self.saw_if_or_loop = true;
        let r = self.g("if", n)?;
        let mut t: Vec<N> = vec![r.clone()];
        let s = self.stmt_list(None)?;
        t.extend(s);
        self.expect_keyword("then", &mut t)?;
        let i = self.stmt_list(None)?;
        t.extend(i);
        loop {
            let l = self.mark();
            let f = self.tok("cmd");
            if f.ty == "WORD" && f.value == "elif" {
                let d = self.g("elif", &f)?;
                let ll = self.stmt_list(None)?;
                let mut b: Vec<N> = vec![d.clone()];
                b.extend(ll);
                self.expect_keyword("then", &mut b)?;
                let h = self.stmt_list(None)?;
                b.extend(h);
                let p = ml(&b)?.end;
                t.push(self.u("elif_clause", d.start, p, b)?);
            } else if f.ty == "WORD" && f.value == "else" {
                let d = self.g("else", &f)?;
                let ll = self.stmt_list(None)?;
                let b_end = if !ll.is_empty() { ml(&ll)?.end } else { d.end };
                let mut kids = vec![d.clone()];
                kids.extend(ll);
                t.push(self.u("else_clause", d.start, b_end, kids)?);
            } else {
                self.reset(l);
                break;
            }
        }
        self.expect_keyword("fi", &mut t)?;
        let a = ml(&t)?.end;
        self.u("if_statement", r.start, a, t)
    }

    fn while_stmt(&mut self, n: &Tok) -> R<N> {
        self.saw_if_or_loop = true;
        let r = self.g(&n.value, n)?;
        let mut t: Vec<N> = vec![r.clone()];
        let s = self.stmt_list(None)?;
        t.extend(s);
        if let Some(i) = self.do_group()? {
            t.push(i);
        }
        let a = ml(&t)?.end;
        self.u("while_statement", r.start, a, t)
    }

    fn for_stmt(&mut self, n: &Tok) -> R<N> {
        let r = self.g(&n.value, n)?;
        self.skip_ws();
        if n.value == "for" && self.c() == '(' && self.cn(1) == '(' {
            let b = self.b();
            self.adv();
            self.adv();
            let bb = self.b();
            let h = self.u("((", b, bb, vec![])?;
            let mut p: Vec<N> = vec![r.clone(), h];
            let s = self.in_for_head;
            for w in 0..3 {
                let o = self.i;
                self.in_for_head = w < 2;
                self.skip_ws();
                let t = self.arith_list(if w < 2 { ";" } else { "))" }, "assign")?;
                p.extend(t);
                self.skip_ws();
                let nn = if w < 2 { ';' } else { ')' };
                let k = self.arith_close(o, nn, w == 2)?;
                let at_close = if w < 2 { self.c() == ';' } else { self.c() == ')' && self.cn(1) == ')' };
                if !at_close && self.arith_resync(k, w == 2) {
                    let bb = self.b();
                    p.push(self.u("ERROR", bb, bb, vec![])?);
                }
                if w < 2 && self.c() == ';' {
                    let u_ = self.b();
                    self.adv();
                    let bb = self.b();
                    p.push(self.u(";", u_, bb, vec![])?);
                }
            }
            self.in_for_head = s;
            self.skip_ws();
            if self.c() == ')' && self.cn(1) == ')' {
                let w = self.b();
                self.adv();
                self.adv();
                let bb = self.b();
                p.push(self.u("))", w, bb, vec![])?);
            } else {
                let bb = self.b();
                p.push(self.u("))", bb, bb, vec![])?);
            }
            let m = self.mark();
            let y = self.tok("cmd");
            if y.ty == "OP" && y.value == ";" {
                p.push(self.g(";", &y)?);
            } else if y.ty != "NEWLINE" {
                self.reset(m);
            }
            if let Some(v) = self.do_group()? {
                p.push(v);
            } else {
                self.skip_newlines();
                self.skip_ws();
                if self.c() == '{' {
                    let w = self.b();
                    self.adv();
                    let bb = self.b();
                    let o = self.u("{", w, bb, vec![])?;
                    let t = self.stmt_list(Some("}"))?;
                    let nn;
                    if self.c() == '}' {
                        let k = self.b();
                        self.adv();
                        let bb = self.b();
                        nn = self.u("}", k, bb, vec![])?;
                    } else {
                        let bb = self.b();
                        nn = self.u("}", bb, bb, vec![])?;
                    }
                    let mut kids = vec![o.clone()];
                    kids.extend(t);
                    kids.push(nn.clone());
                    p.push(self.u("compound_statement", o.start, nn.end, kids)?);
                }
            }
            let i = ml(&p)?.end;
            return self.u("c_style_for_statement", r.start, i, p);
        }
        let mut t: Vec<N> = vec![r.clone()];
        let s = self.tok("arg");
        let first = s.value.chars().next().unwrap_or(EMPTY);
        if s.ty == "WORD" && is_alpha_(first) && s.value.chars().all(is_word) {
            t.push(self.u("variable_name", s.start, s.end, vec![])?);
        } else {
            t.push(self.u("ERROR", s.start, s.end, vec![])?);
        }
        self.skip_ws();
        let i = self.mark();
        let a = self.tok("arg");
        if a.ty == "WORD" && a.value == "in" {
            t.push(self.g("in", &a)?);
            let mut b: Option<usize> = None;
            loop {
                self.skip_ws();
                let h = self.c();
                if h == ';' || h == '\n' || h == EMPTY {
                    break;
                }
                if h == '#' && b.is_none() {
                    b = Some((self.i..self.len).find(|&k| self.chars[k] == '\n').unwrap_or(usize::MAX));
                }
                let Some(p) = self.word("arg", false)? else { break };
                t.push(p);
            }
            if let Some(b) = b {
                if self.i != b {
                    self.set_misreading("hash_in_for_list");
                }
            }
        } else {
            self.reset(i);
        }
        let l = self.mark();
        let f = self.tok("cmd");
        if f.ty == "OP" && f.value == ";" {
            t.push(self.g(";", &f)?);
        } else if f.ty != "NEWLINE" {
            self.reset(l);
        }
        if let Some(d) = self.do_group()? {
            t.push(d);
        }
        let ll = ml(&t)?.end;
        self.u("for_statement", r.start, ll, t)
    }

    fn do_group(&mut self) -> R<Option<N>> {
        self.skip_newlines();
        let n = self.mark();
        let r = self.tok("cmd");
        if r.ty != "WORD" || r.value != "do" {
            self.reset(n);
            return Ok(None);
        }
        let t = self.g("do", &r)?;
        let s = self.stmt_list(None)?;
        let mut i = vec![t.clone()];
        i.extend(s);
        self.expect_keyword("done", &mut i)?;
        let a = ml(&i)?.end;
        Ok(Some(self.u("do_group", t.start, a, i)?))
    }

    fn case_stmt(&mut self, n: &Tok) -> R<N> {
        let r = self.g("case", n)?;
        let mut t: Vec<N> = vec![r.clone()];
        self.skip_ws();
        if let Some(s) = self.word("arg", false)? {
            t.push(s);
        }
        self.skip_ws();
        self.expect_keyword("in", &mut t)?;
        self.skip_newlines();
        loop {
            self.skip_ws();
            self.skip_newlines();
            let a = self.mark();
            let l = self.tok("arg");
            if l.ty == "WORD" && l.value == "esac" {
                t.push(self.g("esac", &l)?);
                break;
            }
            if l.ty == "EOF" {
                break;
            }
            self.reset(a);
            let Some(f) = self.case_item()? else { break };
            t.push(f);
        }
        let i = ml(&t)?.end;
        self.u("case_statement", r.start, i, t)
    }

    fn case_item(&mut self) -> R<Option<N>> {
        self.skip_ws();
        let n = self.b();
        let mut r: Vec<N> = Vec::new();
        if self.c() == '(' {
            let f = self.b();
            self.adv();
            let bb = self.b();
            r.push(self.u("(", f, bb, vec![])?);
        }
        let mut t = true;
        loop {
            self.skip_ws();
            let f = self.c();
            if f == ')' || f == EMPTY {
                break;
            }
            let d = self.case_pattern()?;
            if d.is_empty() {
                break;
            }
            if !t && d.len() > 1 {
                let mut l: Vec<N> = Vec::new();
                for p in &d {
                    if p.ty == "extglob_pattern" {
                        l.push(self.u("word", p.start, p.end, vec![])?);
                    } else {
                        l.push(p.clone());
                    }
                }
                let b = l[0].start;
                let h = ml(&l)?.end;
                r.push(self.u("concatenation", b, h, l)?);
            } else {
                r.extend(d);
            }
            t = false;
            self.skip_ws();
            if self.c() == '\\' && self.cn(1) == '\n' {
                self.adv();
                self.adv();
                self.skip_ws();
            }
            if self.c() == '|' {
                let l = self.b();
                self.adv();
                let bb = self.b();
                r.push(self.u("|", l, bb, vec![])?);
                if self.c() == '\\' && self.cn(1) == '\n' {
                    self.adv();
                    self.adv();
                }
            } else {
                break;
            }
        }
        if self.c() == ')' {
            let f = self.b();
            self.adv();
            let bb = self.b();
            r.push(self.u(")", f, bb, vec![])?);
        }
        let s = self.stmt_list(None)?;
        let s_empty = s.is_empty();
        r.extend(s);
        let i = self.mark();
        let a = self.tok("cmd");
        if a.ty == "OP" && matches!(a.value.as_str(), ";;" | ";&" | ";;&") {
            r.push(self.g(&a.value, &a)?);
        } else {
            self.reset(i);
        }
        if r.is_empty() {
            return Ok(None);
        }
        if s_empty {
            for f in 0..r.len() {
                let d = r[f].clone();
                if d.ty != "extglob_pattern" {
                    continue;
                }
                let l = self.z(d.start, d.end);
                if re_dash_alpha().is_match(&l) && !re_not_glob().is_match(&l) {
                    r[f] = self.u("word", d.start, d.end, vec![])?;
                }
            }
        }
        let l = ml(&r)?.end;
        Ok(Some(self.u("case_item", n, l, r)?))
    }

    fn case_pattern(&mut self) -> R<Vec<N>> {
        self.skip_ws();
        let n = self.mark();
        let r = self.b();
        let t = self.i;
        let mut s = 0;
        let mut i = false;
        let mut a = false;
        let mut l = false;
        while self.i < self.len {
            let b = self.c();
            if b == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if b == '$' && self.cn(1) == '$' {
                i = true;
                self.adv();
                self.adv();
                continue;
            }
            let h = b == '$' && self.cn(1) == '\'';
            if b == '"' || b == '\'' || h {
                l = true;
                let p = if h { '\'' } else { b };
                if h {
                    self.adv();
                }
                self.adv();
                while self.i < self.len && self.c() != p {
                    if b != '\'' && self.c() == '\\' && self.i + 1 < self.len {
                        self.adv();
                    }
                    self.adv();
                }
                if self.c() == p {
                    self.adv();
                }
                continue;
            }
            if b == '(' {
                s += 1;
                self.adv();
                continue;
            }
            if s > 0 {
                if b == ')' {
                    s -= 1;
                    self.adv();
                    continue;
                }
                if b == '\n' {
                    break;
                }
                self.adv();
                continue;
            }
            if matches!(b, ')' | '|' | ' ' | '\t' | '\n') {
                break;
            }
            if b == '$' {
                i = true;
            }
            if b == '[' {
                a = true;
            }
            self.adv();
        }
        if self.b() == r {
            return Ok(vec![]);
        }
        let f = self.slice(t, self.i);
        let d = re_extglob_open().is_match(&f);
        if l && !d {
            self.reset(n);
            return self.case_pattern_quoted();
        }
        if !d && (i || a) {
            self.reset(n);
            let b = self.word("arg", false)?;
            return Ok(b.into_iter().collect());
        }
        let ll = if d || re_glob_chars().is_match(&f) || re_dash_alpha().is_match(&f) { "extglob_pattern" } else { "word" };
        self.note_brace(r)?;
        let bb = self.b();
        Ok(vec![self.u(ll, r, bb, vec![])?])
    }

    fn case_pattern_quoted(&mut self) -> R<Vec<N>> {
        let mut n: Vec<N> = Vec::new();
        let r = self.b();
        let mut t = self.b();
        let mut s = self.i;
        while self.i < self.len {
            let i = self.c();
            if i == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if i == '"' {
                self.case_flush(&mut n, t, s)?;
                n.push(self.dquote()?);
                t = self.b();
                s = self.i;
                continue;
            }
            if i == '\'' {
                self.case_flush(&mut n, t, s)?;
                let a = self.tok("arg");
                n.push(self.g("raw_string", &a)?);
                t = self.b();
                s = self.i;
                continue;
            }
            if i == '$' && self.cn(1) == '$' {
                self.adv();
                self.adv();
                continue;
            }
            if i == '$' && self.cn(1) == '\'' {
                self.case_flush(&mut n, t, s)?;
                let a = self.tok("arg");
                n.push(self.g("ansi_c_string", &a)?);
                t = self.b();
                s = self.i;
                continue;
            }
            if matches!(i, ')' | '|' | ' ' | '\t' | '\n') {
                break;
            }
            self.adv();
        }
        self.case_flush(&mut n, t, s)?;
        self.note_brace(r)?;
        Ok(n)
    }

    fn case_flush(&mut self, n: &mut Vec<N>, r: usize, t: usize) -> R<()> {
        if self.i > t {
            let s = self.slice(t, self.i);
            let i = if re_glob_chars().is_match(&s) { "extglob_pattern" } else { "word" };
            let b = self.b();
            n.push(self.u(i, r, b, vec![])?);
        }
        Ok(())
    }

    fn function_kw(&mut self, n: &Tok) -> R<N> {
        let r = self.g("function", n)?;
        self.skip_ws();
        let t = self.tok("arg");
        let s = self.u("word", t.start, t.end, vec![])?;
        let mut i: Vec<N> = vec![r.clone(), s];
        self.skip_ws();
        if self.c() == '(' && self.cn(1) == ')' {
            let f = self.tok("cmd");
            i.push(self.g("(", &f)?);
            let d = self.b();
            self.adv();
            let bb = self.b();
            i.push(self.u(")", d, bb, vec![])?);
        }
        self.skip_ws();
        self.skip_newlines();
        if let Some(a) = self.stmt()? {
            if a.ty == "redirected_statement" && a.children.len() >= 2 && a.children[0].ty == "compound_statement" {
                i.extend(a.children.iter().cloned());
            } else {
                i.push(a);
            }
        }
        let l = ml(&i)?.end;
        self.u("function_definition", r.start, l, i)
    }

    fn declaration(&mut self, n: &Tok) -> R<N> {
        let r = self.g(&n.value, n)?;
        let mut t: Vec<N> = vec![r.clone()];
        let mut s: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            if let Some(d) = self.redirect(false)? {
                s.push(d);
                continue;
            }
            let l = self.c();
            if l == '(' {
                let b = self.b();
                t.push(self.u("variable_name", b, b + 1, vec![])?);
                break;
            }
            if matches!(l, EMPTY | '\n' | ';' | '&' | '|' | ')' | '<' | '>') {
                break;
            }
            if let Some(b) = self.assignment()? {
                t.push(b);
                continue;
            }
            if l == '"' || l == '\'' || l == '$' {
                if let Some(sv) = self.word("arg", false)? {
                    t.push(sv);
                    continue;
                }
                break;
            }
            let h = self.mark();
            let p = self.tok("arg");
            if p.ty == "WORD" || p.ty == "NUMBER" {
                let first = p.value.chars().next().unwrap_or(EMPTY);
                if p.value.starts_with('-') {
                    t.push(self.g("word", &p)?);
                } else if is_alpha_(first) {
                    t.push(self.u("variable_name", p.start, p.end, vec![])?);
                } else {
                    t.push(self.g("word", &p)?);
                }
            } else {
                self.reset(h);
                break;
            }
        }
        let i = ml(&t)?.end;
        let a = self.u("declaration_command", r.start, i, t)?;
        if s.is_empty() {
            return Ok(a);
        }
        let l = ml(&s)?.end;
        let f = a.end.max(l);
        let mut kids = vec![a];
        kids.extend(s);
        self.u("redirected_statement", r.start, f, kids)
    }

    fn unset_stmt(&mut self, n: &Tok) -> R<N> {
        let r = self.g("unset", n)?;
        let mut t: Vec<N> = vec![r.clone()];
        let mut s: Vec<N> = Vec::new();
        loop {
            self.skip_ws();
            if let Some(d) = self.redirect(false)? {
                s.push(d);
                continue;
            }
            let l = self.c();
            if l == '(' {
                let b = self.b();
                t.push(self.u("variable_name", b, b + 1, vec![])?);
                break;
            }
            if matches!(l, EMPTY | '\n' | ';' | '&' | '|' | ')' | '<' | '>') {
                break;
            }
            let Some(b) = self.word("arg", false)? else { break };
            if b.ty == "word" {
                if b.text.starts_with('-') {
                    t.push(b);
                } else {
                    t.push(self.u("variable_name", b.start, b.end, vec![])?);
                }
            } else {
                t.push(b);
            }
        }
        let i = ml(&t)?.end;
        let a = self.u("unset_command", r.start, i, t)?;
        if s.is_empty() {
            return Ok(a);
        }
        let l = ml(&s)?.end;
        let f = a.end.max(l);
        let mut kids = vec![a];
        kids.extend(s);
        self.u("redirected_statement", r.start, f, kids)
    }
}

lre!(pub re_yr, r"^(?!.*<<)(?:[\w\s$+\-*/%<>=!&|^~?:,.()[\];]|\$\{#?\w+\})*$", "s");
lre!(pub re_quote_chars, r#"["']"#, "");
lre!(pub re_test_blank, r"^(?:[ \t]|\\\n)*$", "");

fn bin_prec(op: &str) -> Option<i64> {
    Some(match op {
        "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "^=" | "|=" => 2,
        "||" => 4,
        "&&" => 5,
        "|" => 6,
        "^" => 7,
        "&" => 8,
        "==" | "!=" => 9,
        "<" | ">" | "<=" | ">=" => 10,
        "<<" | ">>" => 11,
        "+" | "-" => 12,
        "*" | "/" | "%" => 13,
        "**" => 14,
        _ => return None,
    })
}
fn right_assoc(op: &str) -> bool {
    matches!(op, "=" | "+=" | "-=" | "*=" | "/=" | "%=" | "<<=" | ">>=" | "&=" | "^=" | "|=" | "**")
}

impl P {

    fn test_expr(&mut self, n: &'static str) -> R<Option<N>> {
        let Some(mut r) = self.test_and(n)? else { return Ok(None) };
        loop {
            self.skip_ws();
            let t = self.mark();
            if n == "]]" && self.c() == '|' && self.cn(1) == '|' {
                let s = self.b();
                self.adv();
                self.adv();
                let bb = self.b();
                let i = self.u("||", s, bb, vec![])?;
                self.test_skip(n);
                let Some(a) = self.test_and(n)? else {
                    self.reset(t);
                    break;
                };
                r = self.u("binary_expression", r.start, a.end, vec![r.clone(), i, a])?;
            } else {
                break;
            }
        }
        Ok(Some(r))
    }

    fn test_and(&mut self, n: &'static str) -> R<Option<N>> {
        let Some(mut r) = self.test_primary(n)? else { return Ok(None) };
        loop {
            self.skip_ws();
            let t = self.mark();
            if n == "]]" && self.c() == '&' && self.cn(1) == '&' {
                let s = self.b();
                self.adv();
                self.adv();
                let bb = self.b();
                let i = self.u("&&", s, bb, vec![])?;
                self.test_skip(n);
                let Some(a) = self.test_primary(n)? else {
                    self.reset(t);
                    break;
                };
                r = self.u("binary_expression", r.start, a.end, vec![r.clone(), i, a])?;
            } else {
                break;
            }
        }
        Ok(Some(r))
    }

    fn test_skip(&mut self, n: &str) {
        self.skip_ws();
        if n == "]]" {
            loop {
                let r = self.c();
                if r == '\n' {
                    self.adv();
                    self.skip_ws();
                } else if r == '#' {
                    while self.c() != EMPTY && self.c() != '\n' {
                        self.adv();
                    }
                } else {
                    break;
                }
            }
        }
    }

    fn test_primary(&mut self, n: &'static str) -> R<Option<N>> {
        self.test_skip(n);
        if self.c() == '(' {
            let t = self.b();
            self.adv();
            let bb = self.b();
            let s = self.u("(", t, bb, vec![])?;
            let i = self.test_expr(n)?;
            self.skip_ws();
            let a;
            if self.c() == ')' {
                let f = self.b();
                self.adv();
                let bb = self.b();
                a = self.u(")", f, bb, vec![])?;
            } else {
                let bb = self.b();
                a = self.u(")", bb, bb, vec![])?;
            }
            let l = match i {
                Some(i) => vec![s.clone(), i, a.clone()],
                None => vec![s.clone(), a.clone()],
            };
            return Ok(Some(self.u("parenthesized_expression", s.start, a.end, l)?));
        }
        self.test_binary(n)
    }

    fn test_unary(&mut self, n: &'static str) -> R<Option<N>> {
        self.test_skip(n);
        let r = self.c();
        let ws = |s: char| matches!(s, ' ' | '\t' | '\n' | EMPTY);
        if r == '!' && (ws(self.cn(1)) || self.cn(1) == '(') {
            let s = self.b();
            self.adv();
            let bb = self.b();
            let i = self.u("!", s, bb, vec![])?;
            let Some(a) = self.test_unary(n)? else { return Ok(Some(i)) };
            return Ok(Some(self.u("unary_expression", i.start, a.end, vec![i, a])?));
        }
        if r == '(' {
            let s = self.b();
            self.adv();
            let bb = self.b();
            let i = self.u("(", s, bb, vec![])?;
            let a = self.test_expr(n)?;
            self.skip_ws();
            let l;
            if self.c() == ')' {
                let d = self.b();
                self.adv();
                let bb = self.b();
                l = self.u(")", d, bb, vec![])?;
            } else {
                let bb = self.b();
                l = self.u(")", bb, bb, vec![])?;
            }
            let f = match a {
                Some(a) => vec![i.clone(), a, l.clone()],
                None => vec![i.clone(), l.clone()],
            };
            return Ok(Some(self.u("parenthesized_expression", i.start, l.end, f)?));
        }
        if r == '-' && is_alpha_(self.cn(1)) {
            let s = self.mark();
            let i = self.b();
            self.adv();
            while is_word(self.c()) {
                self.adv();
            }
            if !ws(self.c()) {
                self.reset(s);
                return self.test_operand(n);
            }
            let bb = self.b();
            let a = self.u("test_operator", i, bb, vec![])?;
            let l = self.i;
            self.skip_ws();
            let f = self.test_operand(n)?;
            let Some(f) = f else {
                let d = self.slice(l, self.i);
                if !re_test_blank().is_match(&d) {
                    let bb = self.b();
                    let ll = self.u("test_rhs_missing", a.end, bb, vec![])?;
                    let bb = self.b();
                    return Ok(Some(self.u("unary_expression", a.start, bb, vec![a, ll])?));
                }
                return Ok(Some(a));
            };
            return Ok(Some(self.u("unary_expression", a.start, f.end, vec![a, f])?));
        }
        self.test_operand(n)
    }

    fn test_rhs_missing(&mut self, n: &N, r: &N) -> R<Option<N>> {
        let bb = self.b();
        let t = self.u("test_rhs_missing", r.end, bb, vec![])?;
        let bb = self.b();
        Ok(Some(self.u("binary_expression", n.start, bb, vec![n.clone(), r.clone(), t])?))
    }

    fn test_binary(&mut self, n: &'static str) -> R<Option<N>> {
        self.skip_ws();
        let Some(r) = self.test_unary(n)? else { return Ok(None) };
        self.skip_ws();
        let t = self.c();
        let s = self.cn(1);
        let mut i: Option<N> = None;
        let a = self.b();
        if t == '=' && s == '=' {
            self.adv();
            self.adv();
            let bb = self.b();
            i = Some(self.u("==", a, bb, vec![])?);
        } else if t == '!' && s == '=' {
            self.adv();
            self.adv();
            let bb = self.b();
            i = Some(self.u("!=", a, bb, vec![])?);
        } else if t == '=' && s == '~' {
            self.adv();
            self.adv();
            let bb = self.b();
            i = Some(self.u("=~", a, bb, vec![])?);
        } else if t == '=' && s != '=' {
            self.adv();
            let bb = self.b();
            i = Some(self.u("=", a, bb, vec![])?);
        } else if n == "]]" && t == '<' && s != '<' {
            self.adv();
            let bb = self.b();
            i = Some(self.u("<", a, bb, vec![])?);
        } else if n == "]]" && t == '>' && s != '>' {
            self.adv();
            let bb = self.b();
            i = Some(self.u(">", a, bb, vec![])?);
        } else if t == '-' && is_alpha_(s) {
            self.adv();
            while is_word(self.c()) {
                self.adv();
            }
            let bb = self.b();
            i = Some(self.u("test_operator", a, bb, vec![])?);
        }
        let Some(i) = i else { return Ok(Some(r)) };
        if n == "]]" && i.ty == "=" && ![' ', '\t', '\n', EMPTY].contains(&self.c()) {
            self.set_misreading("equals_in_test");
        }
        self.hash_in_test();
        if n == "]]" {
            let f = i.ty.as_str();
            if f == "=~" {
                self.skip_ws();
                let d = self.c();
                let mut l: Option<N> = None;
                if d == '"' || d == '\'' {
                    let b = self.mark();
                    let h = if d == '"' {
                        self.dquote()?
                    } else {
                        let tk = self.tok("arg");
                        self.g("raw_string", &tk)?
                    };
                    let p = self.i;
                    let mut sx = p;
                    while sx < self.len && (self.chars[sx] == ' ' || self.chars[sx] == '\t') {
                        sx += 1;
                    }
                    let m = self.at(sx);
                    let mut y = sx + 1;
                    while self.at(y) == '\\' {
                        if self.at(y + 1) == '\n' {
                            y += 2;
                        } else if self.at(y + 1) == '\r' && self.at(y + 2) == '\n' {
                            y += 3;
                        } else {
                            break;
                        }
                    }
                    let v = self.at(y);
                    if (m == ']' && v == ']' && sx > p) || (m == '&' && v == '&') || (m == '|' && v == '|' && sx > p) || m == '\n' || m == EMPTY {
                        l = Some(h);
                    } else {
                        self.reset(b);
                    }
                }
                if l.is_none() {
                    l = self.test_regex(true)?;
                }
                let Some(l) = l else { return self.test_rhs_missing(&r, &i) };
                return Ok(Some(self.u("binary_expression", r.start, l.end, vec![r, i, l])?));
            }
            if f == "=" {
                let Some(d) = self.test_regex(false)? else { return self.test_rhs_missing(&r, &i) };
                return Ok(Some(self.u("binary_expression", r.start, d.end, vec![r, i, d])?));
            }
            if f == "==" || f == "!=" {
                let d = self.test_patterns()?;
                if d.is_empty() {
                    return self.test_rhs_missing(&r, &i);
                }
                let l = ml(&d)?.end;
                let mut kids = vec![r.clone(), i.clone()];
                kids.extend(d);
                return Ok(Some(self.u("binary_expression", r.start, l, kids)?));
            }
        }
        let Some(l) = self.test_operand(n)? else { return self.test_rhs_missing(&r, &i) };
        Ok(Some(self.u("binary_expression", r.start, l.end, vec![r, i, l])?))
    }

    fn test_regex(&mut self, n: bool) -> R<Option<N>> {
        self.skip_ws();
        let r = self.b();
        let mut t = 0;
        while self.i < self.len {
            let s = self.c();
            if s == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if s == '\n' {
                if t == 0 {
                    break;
                }
                self.adv();
                continue;
            }
            if s == '"' || s == '\'' {
                let i = s;
                self.adv();
                while self.i < self.len && self.c() != i {
                    if i == '"' && self.c() == '\\' && self.i + 1 < self.len {
                        self.adv();
                    }
                    self.adv();
                }
                if self.i < self.len {
                    self.adv();
                }
                continue;
            }
            if s == '`' {
                self.adv();
                while self.i < self.len && self.c() != '`' {
                    if self.c() == '\\' && self.i + 1 < self.len {
                        self.adv();
                    }
                    self.adv();
                }
                if self.i < self.len {
                    self.adv();
                }
                continue;
            }
            if t == 0 {
                if s == ' ' || s == '\t' {
                    break;
                }
                if s == '&' || (!n && s == '|') {
                    break;
                }
                if s == ')' {
                    break;
                }
            }
            if s == '(' {
                t += 1;
            } else if s == ')' && t > 0 {
                t -= 1;
            }
            self.adv();
        }
        if self.b() == r {
            return Ok(None);
        }
        self.note_brace(r)?;
        let bb = self.b();
        Ok(Some(self.u("regex", r, bb, vec![])?))
    }

    fn test_patterns(&mut self) -> R<Vec<N>> {
        self.skip_ws();
        let mut n: Vec<N> = Vec::new();
        let r = self.b();
        let mut t = self.b();
        let mut s = self.i;
        let mut i = 0;
        while self.i < self.len {
            let a = self.c();
            if a == '\\' && self.i + 1 < self.len {
                self.adv();
                self.adv();
                continue;
            }
            if a == '\n' {
                if i == 0 {
                    break;
                }
                self.adv();
                continue;
            }
            if i == 0 {
                if a == '&' || a == '|' {
                    break;
                }
                if a == ' ' || a == '\t' {
                    let mut l = self.i;
                    loop {
                        let b = self.at(l);
                        if b == ' ' || b == '\t' {
                            l += 1;
                        } else if b == '\\' && self.at(l + 1) == '\n' {
                            l += 2;
                        } else if b == '\\' && self.at(l + 1) == '\r' && self.at(l + 2) == '\n' {
                            l += 3;
                        } else {
                            break;
                        }
                    }
                    let f = self.at(l);
                    let mut d = l + 1;
                    while self.at(d) == '\\' {
                        if self.at(d + 1) == '\n' {
                            d += 2;
                        } else if self.at(d + 1) == '\r' && self.at(d + 2) == '\n' {
                            d += 3;
                        } else {
                            break;
                        }
                    }
                    let ll = self.at(d);
                    if (f == ']' && ll == ']') || (f == '&' && ll == '&') || (f == '|' && ll == '|') || f == '#' || f == '\n' {
                        break;
                    }
                    self.adv();
                    continue;
                }
            }
            if a == '$' {
                let l = self.cn(1);
                if l == '\'' {
                    self.pattern_flush(&mut n, t, s)?;
                    let f = self.tok("arg");
                    n.push(self.g("ansi_c_string", &f)?);
                    t = self.b();
                    s = self.i;
                    continue;
                }
                if l == '"' {
                    self.pattern_flush(&mut n, t, s)?;
                    let b = self.b();
                    let f = Tok { ty: "DOLLAR", value: "$".into(), start: b, end: b + 1 };
                    self.adv();
                    n.push(self.g("$", &f)?);
                    n.push(self.dquote()?);
                    t = self.b();
                    s = self.i;
                    continue;
                }
                if l == '(' || l == '{' || (l == '[' && self.arith_math()) || is_alpha_(l) || special_param(l) || high(l) {
                    self.pattern_flush(&mut n, t, s)?;
                    if let Some(f) = self.dollar()? {
                        n.push(f);
                    }
                    t = self.b();
                    s = self.i;
                    continue;
                }
            }
            if a == '"' {
                self.pattern_flush(&mut n, t, s)?;
                n.push(self.dquote()?);
                t = self.b();
                s = self.i;
                continue;
            }
            if a == '\'' {
                self.pattern_flush(&mut n, t, s)?;
                let l = self.tok("arg");
                n.push(self.g("raw_string", &l)?);
                t = self.b();
                s = self.i;
                continue;
            }
            if a == '`' {
                self.pattern_flush(&mut n, t, s)?;
                let l = self.backtick()?;
                n.push(l);
                t = self.b();
                s = self.i;
                continue;
            }
            if (a == '<' || a == '>') && self.cn(1) == '(' {
                self.pattern_flush(&mut n, t, s)?;
                if let Some(l) = self.process_subst()? {
                    n.push(l);
                }
                t = self.b();
                s = self.i;
                continue;
            }
            if a == ')' && i == 0 {
                break;
            }
            if a == '(' {
                i += 1;
            } else if a == ')' && i > 0 {
                i -= 1;
            }
            self.adv();
        }
        self.pattern_flush(&mut n, t, s)?;
        let bb = self.b();
        self.note_quote_range(r, bb);
        Ok(n)
    }

    fn pattern_flush(&mut self, n: &mut Vec<N>, r: usize, t: usize) -> R<()> {
        if self.i > t {
            let s = self.slice(t, self.i);
            let i = if re_digits().is_match(&s) { "number" } else { "extglob_pattern" };
            let b = self.b();
            n.push(self.u(i, r, b, vec![])?);
        }
        Ok(())
    }

    fn test_operand(&mut self, n: &str) -> R<Option<N>> {
        self.hash_in_test();
        if n == "]" && self.c() == ']' && delim_not_paren(self.cn(1)) {
            return Ok(None);
        }
        if n == "]]" && self.c() == ']' && self.cn(1) == ']' && delim_not_paren(self.cn(2)) {
            return Ok(None);
        }
        self.word("arg", false)
    }
}

impl P {
    fn arith_math(&mut self) -> bool {
        self.sw(SW_CE)
    }

    fn arith_stop(&self, n: &str) -> bool {
        let r = self.c();
        match n {
            "))" => r == ')' && self.cn(1) == ')',
            ")" => r == ')',
            ";" => r == ';',
            ":" => r == ':',
            "]" => r == ']',
            "}" => r == '}',
            ":}" => r == ':' || r == '}',
            _ => r == EMPTY || r == '\n',
        }
    }

    fn arith_scan(&self, n: usize, r: char, s: bool) -> i64 {
        let i = s || r == ')' || r == ']';
        let (mut a, mut l, mut f) = (0i64, 0i64, 0i64);
        let mut d = n;
        while d < self.len {
            let mut ch = self.chars[d];
            d += 1;
            if ch == r && f == 0 && !(i && (a > 0 || l > 0)) {
                return d as i64 - 1;
            }
            if ch == '\\' {
                let b = self.at(d);
                let has_b = d < self.len;
                d += 1;
                if b == '\n' || b == '$' || b == '\\' || b == '`' || b == r || (b == '}' && f > 0) || (r == ']' && has_b && "[](){}".contains(b)) {
                    continue;
                }
                ch = if has_b { b } else { EMPTY };
            }
            match ch {
                '$' => {
                    let b = self.at(d);
                    if b == '(' || b == '[' {
                        match self.dollar_ends.get(&(d - 1)) {
                            None => return -1,
                            Some(&h) => d = h,
                        }
                    } else if b == '{' {
                        d += 1;
                        f += 1;
                    } else if b == '$' {
                        d += 1;
                    }
                }
                '}' => {
                    if f > 0 {
                        f -= 1;
                    }
                }
                '`' => return -1,
                '(' => {
                    if !i || f == 0 {
                        a += 1;
                    }
                }
                ')' => {
                    if !i || f == 0 {
                        if i && a == 0 {
                            return -1;
                        }
                        a -= 1;
                    }
                }
                '[' => {
                    if !i || f == 0 {
                        l += 1;
                    }
                }
                ']' => {
                    if !i || f == 0 {
                        if i && l == 0 {
                            return -1;
                        }
                        l -= 1;
                    }
                }
                '"' => {
                    if r != '"' && f == 0 {
                        continue;
                    }
                    if f == 0 {
                        return -1;
                    }
                    let b = self.arith_scan(d, '"', s);
                    if b < 0 {
                        return b;
                    }
                    d = b as usize + 1;
                }
                _ => {}
            }
        }
        -1
    }

    fn arith_close(&mut self, n: usize, r: char, t: bool) -> R<i64> {
        if !self.arith_math() {
            return Ok(-1);
        }
        let i = self.arith_scan(n, r, self.in_for_head);
        let a = self.c() == r && (!t || self.cn(1) == ')');
        let l = if i < self.i as i64 {
            true
        } else if a && i != self.i as i64 {
            true
        } else if t && self.at(i as usize + 1) != ')' {
            true
        } else if !re_yr().is_match(&self.slice(self.i, i as usize)) {
            true
        } else {
            !a && re_quote_chars().is_match(&self.slice(n, i as usize))
        };
        self.zsh_math_diff = self.zsh_math_diff || l;
        self.zsh_math_closes_alike = !l;
        Ok(i)
    }

    fn arith_resync(&mut self, n: i64, r: bool) -> bool {
        if !(self.zsh_math_closes_alike || self.sw(SW_PE)) || n < self.i as i64 || (r && self.at(n as usize + 1) != ')') {
            return false;
        }
        while (self.i as i64) < n {
            self.adv();
        }
        true
    }

    fn arith_mark(&mut self, n: i64) {
        if self.i as i64 != n && self.arith_math() {
            self.zsh_math_diff = true;
        }
    }

    fn arith_skip_to(&mut self, n: usize, r: &str) {
        self.reset(n);
        let mut t = 0;
        while self.i < self.len {
            let s = self.c();
            if r == "))" || r == ")" {
                if s == '(' {
                    t += 1;
                } else if s == ')' {
                    if t == 0 {
                        if r == ")" || self.cn(1) == ')' {
                            return;
                        }
                    } else {
                        t -= 1;
                    }
                }
            } else if r == "]" {
                if s == '[' {
                    t += 1;
                } else if s == ']' {
                    if t == 0 {
                        return;
                    }
                    t -= 1;
                }
            } else if self.arith_stop(r) {
                return;
            }
            self.adv();
        }
    }

    fn arith_one(&mut self, n: &str, r: &str) -> R<Option<N>> {
        self.in_dquote += 1;
        let t = self.arith_ternary(n, r);
        self.in_dquote -= 1;
        t
    }

    fn arith_list(&mut self, n: &str, r: &str) -> R<Vec<N>> {
        let mut t: Vec<N> = Vec::new();
        loop {
            if let Some(s) = self.arith_one(n, r)? {
                t.push(s);
            }
            self.skip_ws();
            if self.c() == ',' && !self.arith_stop(n) {
                self.adv();
                continue;
            }
            break;
        }
        Ok(t)
    }

    fn arith_ternary(&mut self, n: &str, r: &str) -> R<Option<N>> {
        let Some(t) = self.arith_binary(n, 0, r)? else { return Ok(None) };
        self.skip_ws();
        if self.c() == '?' {
            let s = self.b();
            self.adv();
            let bb = self.b();
            let i = self.u("?", s, bb, vec![])?;
            let a = self.arith_binary(":", 0, r)?;
            self.skip_ws();
            let l;
            if self.c() == ':' {
                let b = self.b();
                self.adv();
                let bb = self.b();
                l = self.u(":", b, bb, vec![])?;
            } else {
                let bb = self.b();
                l = self.u(":", bb, bb, vec![])?;
            }
            let f = self.arith_ternary(n, r)?;
            let d_end = f.as_ref().map(|f| f.end).unwrap_or(l.end);
            let mut kids = vec![t.clone(), i];
            if let Some(a) = a {
                kids.push(a);
            }
            kids.push(l);
            if let Some(f) = f {
                kids.push(f);
            }
            return Ok(Some(self.u("ternary_expression", t.start, d_end, kids)?));
        }
        Ok(Some(t))
    }

    fn arith_op(&self) -> Option<(&'static str, usize)> {
        let n = self.c();
        let r = self.cn(1);
        let t = self.cn(2);
        if n == '<' && r == '<' && t == '=' { return Some(("<<=", 3)); }
        if n == '>' && r == '>' && t == '=' { return Some((">>=", 3)); }
        if n == '*' && r == '*' { return Some(("**", 2)); }
        if n == '<' && r == '<' { return Some(("<<", 2)); }
        if n == '>' && r == '>' { return Some((">>", 2)); }
        if n == '=' && r == '=' { return Some(("==", 2)); }
        if n == '!' && r == '=' { return Some(("!=", 2)); }
        if n == '<' && r == '=' { return Some(("<=", 2)); }
        if n == '>' && r == '=' { return Some((">=", 2)); }
        if n == '&' && r == '&' { return Some(("&&", 2)); }
        if n == '|' && r == '|' { return Some(("||", 2)); }
        if n == '+' && r == '=' { return Some(("+=", 2)); }
        if n == '-' && r == '=' { return Some(("-=", 2)); }
        if n == '*' && r == '=' { return Some(("*=", 2)); }
        if n == '/' && r == '=' { return Some(("/=", 2)); }
        if n == '%' && r == '=' { return Some(("%=", 2)); }
        if n == '&' && r == '=' { return Some(("&=", 2)); }
        if n == '^' && r == '=' { return Some(("^=", 2)); }
        if n == '|' && r == '=' { return Some(("|=", 2)); }
        if n == '+' && r != '+' { return Some(("+", 1)); }
        if n == '-' && r != '-' { return Some(("-", 1)); }
        if n == '*' { return Some(("*", 1)); }
        if n == '/' { return Some(("/", 1)); }
        if n == '%' { return Some(("%", 1)); }
        if n == '<' { return Some(("<", 1)); }
        if n == '>' { return Some((">", 1)); }
        if n == '&' { return Some(("&", 1)); }
        if n == '|' { return Some(("|", 1)); }
        if n == '^' { return Some(("^", 1)); }
        if n == '=' { return Some(("=", 1)); }
        None
    }

    fn arith_binary(&mut self, n: &str, r: i64, t: &str) -> R<Option<N>> {
        let Some(mut s) = self.arith_unary(n, t)? else { return Ok(None) };
        loop {
            self.skip_ws();
            if self.arith_stop(n) {
                break;
            }
            if self.c() == ',' {
                break;
            }
            let Some((a, l)) = self.arith_op() else { break };
            let Some(f) = bin_prec(a) else { break };
            if f < r {
                break;
            }
            let d = self.b();
            for _ in 0..l {
                self.adv();
            }
            let bb = self.b();
            let ll = self.u(a, d, bb, vec![])?;
            let b = if right_assoc(a) { f } else { f + 1 };
            let Some(h) = self.arith_binary(n, b, t)? else { break };
            s = self.u("binary_expression", s.start, h.end, vec![s.clone(), ll, h])?;
        }
        Ok(Some(s))
    }

    fn arith_unary(&mut self, n: &str, r: &str) -> R<Option<N>> {
        self.skip_ws();
        if self.arith_stop(n) {
            return Ok(None);
        }
        let t = self.c();
        let s = self.cn(1);
        if (t == '+' && s == '+') || (t == '-' && s == '-') {
            let i = self.b();
            self.adv();
            self.adv();
            let bb = self.b();
            let a = self.u(&format!("{t}{s}"), i, bb, vec![])?;
            let Some(l) = self.arith_unary(n, r)? else { return Ok(Some(a)) };
            return Ok(Some(self.u("unary_expression", a.start, l.end, vec![a, l])?));
        }
        if t == '-' || t == '+' || t == '!' || t == '~' {
            if r != "var" && t == '-' && is_digit(s) {
                let f = self.b();
                self.adv();
                while is_digit(self.c()) {
                    self.adv();
                }
                let bb = self.b();
                return Ok(Some(self.u("number", f, bb, vec![])?));
            }
            let i = self.b();
            self.adv();
            let bb = self.b();
            let a = self.u(&t.to_string(), i, bb, vec![])?;
            let Some(l) = self.arith_unary(n, r)? else { return Ok(Some(a)) };
            return Ok(Some(self.u("unary_expression", a.start, l.end, vec![a, l])?));
        }
        self.arith_postfix(n, r)
    }

    fn arith_postfix(&mut self, n: &str, r: &str) -> R<Option<N>> {
        let Some(t) = self.arith_primary(n, r)? else { return Ok(None) };
        let s = self.c();
        let i = self.cn(1);
        if (s == '+' && i == '+') || (s == '-' && i == '-') {
            let a = self.b();
            self.adv();
            self.adv();
            let bb = self.b();
            let l = self.u(&format!("{s}{i}"), a, bb, vec![])?;
            return Ok(Some(self.u("postfix_expression", t.start, l.end, vec![t, l])?));
        }
        Ok(Some(t))
    }

    fn arith_primary(&mut self, n: &str, r: &str) -> R<Option<N>> {
        self.skip_ws();
        if self.arith_stop(n) {
            return Ok(None);
        }
        let t = self.c();
        if t == '(' {
            let s = self.b();
            self.adv();
            let bb = self.b();
            let i = self.u("(", s, bb, vec![])?;
            let a = self.arith_list(")", r)?;
            self.skip_ws();
            let l;
            if self.c() == ')' {
                let f = self.b();
                self.adv();
                let bb = self.b();
                l = self.u(")", f, bb, vec![])?;
            } else {
                let bb = self.b();
                l = self.u(")", bb, bb, vec![])?;
            }
            let mut kids = vec![i.clone()];
            kids.extend(a);
            kids.push(l.clone());
            return Ok(Some(self.u("parenthesized_expression", i.start, l.end, kids)?));
        }
        if t == '"' {
            return Ok(Some(self.dquote()?));
        }
        if t == '$' {
            return self.dollar();
        }
        if is_digit(t) {
            let s = self.b();
            while is_digit(self.c()) {
                self.adv();
            }
            if self.b() - s == 1 && t == '0' && (self.c() == 'x' || self.c() == 'X') {
                self.adv();
                while is_hex(self.c()) {
                    self.adv();
                }
            } else if self.c() == '#' {
                self.adv();
                while is_base_digit(self.c()) {
                    self.adv();
                }
                if self.c() == '$' && self.arith_math() {
                    let bb = self.b();
                    let i = self.u("number", s, bb, vec![])?;
                    let a = self.dollar()?;
                    return Ok(Some(match a {
                        Some(a) => {
                            let bb = self.b();
                            self.u("binary_expression", s, bb, vec![i, a])?
                        }
                        None => i,
                    }));
                }
            }
            let bb = self.b();
            return Ok(Some(self.u("number", s, bb, vec![])?));
        }
        if is_alpha_(t) {
            let s = self.b();
            while is_word(self.c()) {
                self.adv();
            }
            let i = self.c();
            if r == "assign" {
                self.skip_ws();
                let l = self.c();
                let f = self.cn(1);
                if l == '=' && f != '=' {
                    let bb = self.b();
                    let d = self.u("variable_name", s, bb, vec![])?;
                    let ll = self.b();
                    self.adv();
                    let bb = self.b();
                    let b = self.u("=", ll, bb, vec![])?;
                    let h = self.arith_ternary(n, r)?;
                    let p = h.as_ref().map(|h| h.end).unwrap_or(b.end);
                    let kids = match h {
                        Some(h) => vec![d, b, h],
                        None => vec![d, b],
                    };
                    return Ok(Some(self.u("variable_assignment", s, p, kids)?));
                }
            }
            if i == '[' {
                let bb = self.b();
                let l = self.u("variable_name", s, bb, vec![])?;
                let f = self.b();
                self.adv();
                let bb = self.b();
                let d = self.u("[", f, bb, vec![])?;
                let ll = match self.arith_ternary("]", "var")? {
                    Some(x) => Some(x),
                    None => self.dollar()?,
                };
                self.skip_ws();
                let b;
                if self.c() == ']' {
                    let p = self.b();
                    self.adv();
                    let bb = self.b();
                    b = self.u("]", p, bb, vec![])?;
                } else {
                    let bb = self.b();
                    b = self.u("]", bb, bb, vec![])?;
                }
                let h = match ll {
                    Some(ll) => vec![l, d, ll, b.clone()],
                    None => vec![l, d, b.clone()],
                };
                return Ok(Some(self.u("subscript", s, b.end, h)?));
            }
            let bb = self.b();
            return Ok(Some(self.u(if r == "var" { "variable_name" } else { "word" }, s, bb, vec![])?));
        }
        Ok(None)
    }
}
