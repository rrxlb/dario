//! HTML parsing and source locations for artifact rendering and validation.
pub mod tokenizer;

use tokenizer::{Attr, CharKind, Doctype, Sink, State, Tag, Token, Tokenizer};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Ns {
    Html,
    MathMl,
    Svg,
}

#[derive(Clone, Debug)]
pub struct Loc {
    pub start: usize,
    pub end: usize,
    pub start_tag: (usize, usize),
    pub end_tag: bool,
    pub attrs: Vec<(String, usize, usize)>,
}

#[derive(Clone, Debug)]
pub enum Kind {
    Document,
    Fragment,
    Element { name: String, ns: Ns, attrs: Vec<Attr> },
    Text(String),
    Comment,
}

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: Kind,
    pub parent: Option<usize>,
    pub children: Vec<usize>,
    pub content: Option<usize>,
    pub loc: Option<Loc>,
}

pub struct Dom {
    pub nodes: Vec<Node>,
}

impl Dom {
    pub fn name(&self, node: usize) -> &str {
        match &self.nodes[node].kind {
            Kind::Element { name, .. } => name,
            _ => "",
        }
    }

    pub fn ns(&self, node: usize) -> Option<Ns> {
        match &self.nodes[node].kind {
            Kind::Element { ns, .. } => Some(*ns),
            _ => None,
        }
    }

    pub fn attrs(&self, node: usize) -> &[Attr] {
        match &self.nodes[node].kind {
            Kind::Element { attrs, .. } => attrs,
            _ => &[],
        }
    }

    pub fn attr(&self, node: usize, name: &str) -> Option<&str> {
        self.attrs(node).iter().find(|attr| attr.name == name).map(|attr| attr.value.as_str())
    }

    pub fn is_element(&self, node: usize) -> bool {
        matches!(self.nodes[node].kind, Kind::Element { .. })
    }

    fn create(&mut self, kind: Kind) -> usize {
        self.nodes.push(Node { kind, parent: None, children: Vec::new(), content: None, loc: None });
        self.nodes.len() - 1
    }

    fn append_child(&mut self, parent: usize, child: usize) {
        self.nodes[parent].children.push(child);
        self.nodes[child].parent = Some(parent);
    }

    fn insert_before(&mut self, parent: usize, child: usize, reference: usize) {
        let index = self.nodes[parent].children.iter().position(|&node| node == reference).map_or(self.nodes[parent].children.len().saturating_sub(1), |index| index);
        self.nodes[parent].children.insert(index, child);
        self.nodes[child].parent = Some(parent);
    }

    fn detach(&mut self, node: usize) {
        if let Some(parent) = self.nodes[node].parent.take() {
            if let Some(index) = self.nodes[parent].children.iter().position(|&child| child == node) {
                self.nodes[parent].children.remove(index);
            }
        }
    }

    fn insert_text(&mut self, parent: usize, text: &str) {
        if let Some(&last) = self.nodes[parent].children.last() {
            if let Kind::Text(value) = &mut self.nodes[last].kind {
                value.push_str(text);
                return;
            }
        }
        let node = self.create(Kind::Text(text.to_string()));
        self.append_child(parent, node);
    }

    fn insert_text_before(&mut self, parent: usize, text: &str, reference: usize) {
        let index = self.nodes[parent].children.iter().position(|&node| node == reference);
        let previous = index.and_then(|index| index.checked_sub(1)).map(|index| self.nodes[parent].children[index]);
        if let Some(previous) = previous {
            if let Kind::Text(value) = &mut self.nodes[previous].kind {
                value.push_str(text);
                return;
            }
        }
        let node = self.create(Kind::Text(text.to_string()));
        self.insert_before(parent, node, reference);
    }

    fn adopt_attributes(&mut self, recipient: usize, attrs: &[Attr]) {
        if let Kind::Element { attrs: existing, .. } = &mut self.nodes[recipient].kind {
            let names: Vec<String> = existing.iter().map(|attr| attr.name.clone()).collect();
            for attr in attrs {
                if !names.contains(&attr.name) {
                    existing.push(attr.clone());
                }
            }
        }
    }
}

pub fn char_to_byte(text: &str, index: usize) -> usize {
    text.char_indices().nth(index).map_or(text.len(), |(byte, _)| byte)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum Mode {
    Initial,
    BeforeHtml,
    BeforeHead,
    InHead,
    InHeadNoScript,
    AfterHead,
    InBody,
    Text,
    InTable,
    InTableText,
    InCaption,
    InColumnGroup,
    InTableBody,
    InRow,
    InCell,
    InSelect,
    InSelectInTable,
    InTemplate,
    AfterBody,
    InFrameset,
    AfterFrameset,
    AfterAfterBody,
    AfterAfterFrameset,
}

const SPECIAL_HTML: &[&str] = &[
    "address", "applet", "area", "article", "aside", "base", "basefont", "bgsound", "blockquote", "body", "br", "button", "caption", "center", "col", "colgroup", "dd", "details", "dir", "div", "dl",
    "dt", "embed", "fieldset", "figcaption", "figure", "footer", "form", "frame", "frameset", "h1", "h2", "h3", "h4", "h5", "h6", "head", "header", "hgroup", "hr", "html", "iframe", "img", "input",
    "li", "link", "listing", "main", "marquee", "menu", "meta", "nav", "noembed", "noframes", "noscript", "object", "ol", "p", "param", "plaintext", "pre", "script", "section", "select", "source",
    "style", "summary", "table", "tbody", "td", "template", "textarea", "tfoot", "th", "thead", "title", "tr", "track", "ul", "wbr", "xmp",
];
const NUMBERED_HEADERS: &[&str] = &["h1", "h2", "h3", "h4", "h5", "h6"];
const IMPLICIT_END: &[&str] = &["dd", "dt", "li", "optgroup", "option", "p", "rb", "rp", "rt", "rtc"];
const IMPLICIT_END_THOROUGH: &[&str] = &["dd", "dt", "li", "optgroup", "option", "p", "rb", "rp", "rt", "rtc", "caption", "colgroup", "tbody", "td", "tfoot", "th", "thead", "tr"];
const SCOPE_HTML: &[&str] = &["applet", "caption", "html", "marquee", "object", "table", "td", "template", "th"];
const SCOPE_LIST: &[&str] = &["applet", "caption", "html", "marquee", "object", "table", "td", "template", "th", "ol", "ul"];
const SCOPE_BUTTON: &[&str] = &["applet", "caption", "html", "marquee", "object", "table", "td", "template", "th", "button"];
const SCOPE_MATHML: &[&str] = &["annotation-xml", "mi", "mn", "mo", "ms", "mtext"];
const SCOPE_SVG: &[&str] = &["desc", "foreignObject", "title"];
const TABLE_STRUCTURE: &[&str] = &["table", "tbody", "tfoot", "thead", "tr"];
const TABLE_VOID: &[&str] = &["caption", "col", "colgroup", "tbody", "td", "tfoot", "th", "thead", "tr"];
const EXITS_FOREIGN: &[&str] = &[
    "b", "big", "blockquote", "body", "br", "center", "code", "dd", "div", "dl", "dt", "em", "embed", "h1", "h2", "h3", "h4", "h5", "h6", "head", "hr", "i", "img", "li", "listing", "menu", "meta",
    "nobr", "ol", "p", "pre", "ruby", "s", "small", "span", "strong", "strike", "sub", "sup", "table", "tt", "u", "ul", "var",
];
const SVG_ATTRS: &[&str] = &[
    "attributeName", "attributeType", "baseFrequency", "baseProfile", "calcMode", "clipPathUnits", "diffuseConstant", "edgeMode", "filterUnits", "glyphRef", "gradientTransform", "gradientUnits",
    "kernelMatrix", "kernelUnitLength", "keyPoints", "keySplines", "keyTimes", "lengthAdjust", "limitingConeAngle", "markerHeight", "markerUnits", "markerWidth", "maskContentUnits", "maskUnits",
    "numOctaves", "pathLength", "patternContentUnits", "patternTransform", "patternUnits", "pointsAtX", "pointsAtY", "pointsAtZ", "preserveAlpha", "preserveAspectRatio", "primitiveUnits", "refX",
    "refY", "repeatCount", "repeatDur", "requiredExtensions", "requiredFeatures", "specularConstant", "specularExponent", "spreadMethod", "startOffset", "stdDeviation", "stitchTiles", "surfaceScale",
    "systemLanguage", "tableValues", "targetX", "targetY", "textLength", "viewBox", "viewTarget", "xChannelSelector", "yChannelSelector", "zoomAndPan",
];
const SVG_TAGS: &[&str] = &[
    "altGlyph", "altGlyphDef", "altGlyphItem", "animateColor", "animateMotion", "animateTransform", "clipPath", "feBlend", "feColorMatrix", "feComponentTransfer", "feComposite", "feConvolveMatrix",
    "feDiffuseLighting", "feDisplacementMap", "feDistantLight", "feFlood", "feFuncA", "feFuncB", "feFuncG", "feFuncR", "feGaussianBlur", "feImage", "feMerge", "feMergeNode", "feMorphology",
    "feOffset", "fePointLight", "feSpecularLighting", "feSpotLight", "feTile", "feTurbulence", "foreignObject", "glyphRef", "linearGradient", "radialGradient", "textPath",
];
const XML_ATTRS: &[(&str, &str)] = &[
    ("xlink:actuate", "actuate"),
    ("xlink:arcrole", "arcrole"),
    ("xlink:href", "href"),
    ("xlink:role", "role"),
    ("xlink:show", "show"),
    ("xlink:title", "title"),
    ("xlink:type", "type"),
    ("xml:lang", "lang"),
    ("xml:space", "space"),
    ("xmlns", "xmlns"),
    ("xmlns:xlink", "xlink"),
];

const QUIRKS_PUBLIC_PREFIXES: &[&str] = &[
    "+//silmaril//dtd html pro v0r11 19970101//", "-//as//dtd html 3.0 aswedit + extensions//", "-//advasoft ltd//dtd html 3.0 aswedit + extensions//", "-//ietf//dtd html 2.0 level 1//",
    "-//ietf//dtd html 2.0 level 2//", "-//ietf//dtd html 2.0 strict level 1//", "-//ietf//dtd html 2.0 strict level 2//", "-//ietf//dtd html 2.0 strict//", "-//ietf//dtd html 2.0//",
    "-//ietf//dtd html 2.1e//", "-//ietf//dtd html 3.0//", "-//ietf//dtd html 3.2 final//", "-//ietf//dtd html 3.2//", "-//ietf//dtd html 3//", "-//ietf//dtd html level 0//",
    "-//ietf//dtd html level 1//", "-//ietf//dtd html level 2//", "-//ietf//dtd html level 3//", "-//ietf//dtd html strict level 0//", "-//ietf//dtd html strict level 1//",
    "-//ietf//dtd html strict level 2//", "-//ietf//dtd html strict level 3//", "-//ietf//dtd html strict//", "-//ietf//dtd html//", "-//metrius//dtd metrius presentational//",
    "-//microsoft//dtd internet explorer 2.0 html strict//", "-//microsoft//dtd internet explorer 2.0 html//", "-//microsoft//dtd internet explorer 2.0 tables//",
    "-//microsoft//dtd internet explorer 3.0 html strict//", "-//microsoft//dtd internet explorer 3.0 html//", "-//microsoft//dtd internet explorer 3.0 tables//",
    "-//netscape comm. corp.//dtd html//", "-//netscape comm. corp.//dtd strict html//", "-//o'reilly and associates//dtd html 2.0//", "-//o'reilly and associates//dtd html extended 1.0//",
    "-//o'reilly and associates//dtd html extended relaxed 1.0//", "-//sq//dtd html 2.0 hotmetal + extensions//",
    "-//softquad software//dtd hotmetal pro 6.0::19990601::extensions to html 4.0//", "-//softquad//dtd hotmetal pro 4.0::19971010::extensions to html 4.0//",
    "-//spyglass//dtd html 2.0 extended//", "-//sun microsystems corp.//dtd hotjava html//", "-//sun microsystems corp.//dtd hotjava strict html//", "-//w3c//dtd html 3 1995-03-24//",
    "-//w3c//dtd html 3.2 draft//", "-//w3c//dtd html 3.2 final//", "-//w3c//dtd html 3.2//", "-//w3c//dtd html 3.2s draft//", "-//w3c//dtd html 4.0 frameset//",
    "-//w3c//dtd html 4.0 transitional//", "-//w3c//dtd html experimental 19960712//", "-//w3c//dtd html experimental 970421//", "-//w3c//dtd w3 html//", "-//w3o//dtd w3 html 3.0//",
    "-//webtechs//dtd mozilla html 2.0//", "-//webtechs//dtd mozilla html//",
];
const HTML401_TRANSITIONAL: &[&str] = &["-//w3c//dtd html 4.01 frameset//", "-//w3c//dtd html 4.01 transitional//"];

fn quirks(doctype: &Doctype) -> bool {
    if doctype.force_quirks || doctype.name.as_deref() != Some("html") {
        return true;
    }
    if doctype.system_id.as_deref().is_some_and(|id| id.to_lowercase() == "http://www.ibm.com/data/dtd/v11/ibmxhtml1-transitional.dtd") {
        return true;
    }
    let Some(public) = doctype.public_id.as_deref().map(str::to_lowercase) else {
        return false;
    };
    if ["-//w3o//dtd w3 html strict 3.0//en//", "-/w3c/dtd html 4.0 transitional/en", "html"].contains(&public.as_str()) {
        return true;
    }
    QUIRKS_PUBLIC_PREFIXES.iter().any(|prefix| public.starts_with(prefix))
        || (doctype.system_id.is_none() && HTML401_TRANSITIONAL.iter().any(|prefix| public.starts_with(prefix)))
}

#[derive(Clone, Copy, PartialEq)]
enum Entry {
    Marker,
    Element(usize),
}

struct EntryData {
    element: usize,
    token: Tag,
}

#[derive(Clone)]
struct Closing {
    end_tag: bool,
    name: String,
    start: usize,
    end: usize,
}

fn tag(token: &Token) -> &Tag {
    match token {
        Token::StartTag(tag) | Token::EndTag(tag) => tag,
        _ => unreachable!("tag handler given a non-tag token"),
    }
}

fn tag_mut(token: &mut Token) -> &mut Tag {
    match token {
        Token::StartTag(tag) | Token::EndTag(tag) => tag,
        _ => unreachable!("tag handler given a non-tag token"),
    }
}

fn tname(token: &Token) -> &str {
    &tag(token).name
}

struct Parser {
    dom: Dom,
    stack: Vec<usize>,
    current: Option<usize>,
    tmpl_count: usize,
    entries: Vec<Entry>,
    entry_data: Vec<EntryData>,
    bookmark: Option<Entry>,
    mode: Mode,
    original_mode: Mode,
    tmpl_modes: Vec<Mode>,
    head: Option<usize>,
    form: Option<usize>,
    current_not_in_html: bool,
    in_foreign_node: bool,
    pending: Vec<Token>,
    pending_non_whitespace: bool,
    frameset_ok: bool,
    skip_next_new_line: bool,
    foster_parenting: bool,
    quirks: bool,
    closing: Option<Closing>,
    next_state: Option<State>,
}

pub fn parse(html: &str) -> Dom {
    let chars: Vec<char> = html.chars().collect();
    let mut parser = Parser {
        dom: Dom { nodes: vec![Node { kind: Kind::Document, parent: None, children: Vec::new(), content: None, loc: None }] },
        stack: Vec::new(),
        current: Some(0),
        tmpl_count: 0,
        entries: Vec::new(),
        entry_data: Vec::new(),
        bookmark: None,
        mode: Mode::Initial,
        original_mode: Mode::Initial,
        tmpl_modes: Vec::new(),
        head: None,
        form: None,
        current_not_in_html: false,
        in_foreign_node: false,
        pending: Vec::new(),
        pending_non_whitespace: false,
        frameset_ok: true,
        skip_next_new_line: false,
        foster_parenting: false,
        quirks: false,
        closing: None,
        next_state: None,
    };
    Tokenizer::new(&chars).run(&mut parser);
    parser.dom
}

impl Sink for Parser {
    fn token(&mut self, mut token: Token) {
        if matches!(token, Token::StartTag(_)) {
            self.on_start_tag(&mut token);
        } else {
            self.process_token(&mut token);
        }
    }

    fn next_state(&mut self) -> Option<State> {
        self.next_state.take()
    }

    fn in_foreign_node(&self) -> bool {
        self.in_foreign_node
    }
}

impl Parser {

    fn current_tid(&self) -> Option<&str> {
        self.current.map(|node| self.dom.name(node))
    }

    fn tid(&self, index: usize) -> &str {
        self.dom.name(self.stack[index])
    }

    fn is_in_template(&self) -> bool {
        self.current_tid() == Some("template") && self.current.and_then(|node| self.dom.ns(node)) == Some(Ns::Html)
    }

    fn update_current(&mut self) {
        self.current = self.stack.last().copied();
    }

    fn current_tmpl_content_or_node(&self) -> usize {
        let current = self.current.unwrap_or(0);
        if self.is_in_template() {
            self.dom.nodes[current].content.unwrap_or(current)
        } else {
            current
        }
    }

    fn push(&mut self, element: usize) {
        self.stack.push(element);
        self.current = Some(element);
        if self.is_in_template() {
            self.tmpl_count += 1;
        }
        self.on_item_push(element, true);
    }

    fn pop(&mut self) {
        let popped = self.current;
        if self.tmpl_count > 0 && self.is_in_template() {
            self.tmpl_count -= 1;
        }
        self.stack.pop();
        self.update_current();
        if let Some(popped) = popped {
            self.on_item_pop(popped, true);
        }
    }

    fn index_of(&self, element: usize) -> Option<usize> {
        self.stack.iter().rposition(|&node| node == element)
    }

    fn replace(&mut self, old: usize, new: usize) {
        if let Some(index) = self.index_of(old) {
            self.stack[index] = new;
            if index + 1 == self.stack.len() {
                self.current = Some(new);
            }
        }
    }

    fn insert_after(&mut self, reference: usize, new: usize) {
        let index = self.index_of(reference).map_or(0, |index| index + 1);
        self.stack.insert(index, new);
        let top = index + 1 == self.stack.len();
        if top {
            self.update_current();
        }
        if let Some(current) = self.current {
            self.on_item_push(current, top);
        }
    }

    fn pop_until_tag_name_popped(&mut self, name: &str) {
        let mut target = self.stack.len() as isize;
        loop {
            target = self.stack[..target as usize].iter().rposition(|&node| self.dom.name(node) == name).map_or(-1, |index| index as isize);
            if !(target > 0 && self.dom.ns(self.stack[target as usize]) != Some(Ns::Html)) {
                break;
            }
        }
        self.shorten_to_length(target.max(0) as usize);
    }

    fn shorten_to_length(&mut self, length: usize) {
        while self.stack.len() > length {
            let popped = self.current;
            if self.tmpl_count > 0 && self.is_in_template() {
                self.tmpl_count -= 1;
            }
            self.stack.pop();
            self.update_current();
            if let Some(popped) = popped {
                let top = self.stack.len() < length + 1;
                self.on_item_pop(popped, top);
            }
        }
    }

    fn pop_until_element_popped(&mut self, element: usize) {
        let index = self.index_of(element).unwrap_or(0);
        self.shorten_to_length(index);
    }

    fn index_of_tags(&self, names: &[&str]) -> Option<usize> {
        (0..self.stack.len()).rev().find(|&index| names.contains(&self.tid(index)) && self.dom.ns(self.stack[index]) == Some(Ns::Html))
    }

    fn pop_until_popped(&mut self, names: &[&str]) {
        let index = self.index_of_tags(names).unwrap_or(0);
        self.shorten_to_length(index);
    }

    fn clear_back_to(&mut self, names: &[&str]) {
        let length = self.index_of_tags(names).map_or(0, |index| index + 1);
        self.shorten_to_length(length);
    }

    fn clear_back_to_table_context(&mut self) {
        self.clear_back_to(&["table", "template", "html"]);
    }

    fn clear_back_to_table_body_context(&mut self) {
        self.clear_back_to(&["tbody", "tfoot", "thead", "template", "html"]);
    }

    fn clear_back_to_table_row_context(&mut self) {
        self.clear_back_to(&["tr", "template", "html"]);
    }

    fn remove(&mut self, element: usize) {
        if let Some(index) = self.index_of(element) {
            if index + 1 == self.stack.len() {
                self.pop();
            } else {
                self.stack.remove(index);
                self.update_current();
                self.on_item_pop(element, false);
            }
        }
    }

    fn try_peek_properly_nested_body(&self) -> Option<usize> {
        (self.stack.len() >= 2 && self.tid(1) == "body").then(|| self.stack[1])
    }

    fn contains(&self, element: usize) -> bool {
        self.index_of(element).is_some()
    }

    fn common_ancestor(&self, element: usize) -> Option<usize> {
        self.index_of(element).and_then(|index| index.checked_sub(1)).map(|index| self.stack[index])
    }

    fn is_root_html_current(&self) -> bool {
        self.stack.len() == 1 && self.tid(0) == "html"
    }

    fn has_in_dynamic_scope(&self, name: &str, scope: &[&str]) -> bool {
        for index in (0..self.stack.len()).rev() {
            let tn = self.tid(index);
            match self.dom.ns(self.stack[index]) {
                Some(Ns::Html) => {
                    if tn == name {
                        return true;
                    }
                    if scope.contains(&tn) {
                        return false;
                    }
                }
                Some(Ns::Svg) => {
                    if SCOPE_SVG.contains(&tn) {
                        return false;
                    }
                }
                Some(Ns::MathMl) => {
                    if SCOPE_MATHML.contains(&tn) {
                        return false;
                    }
                }
                None => {}
            }
        }
        true
    }

    fn has_in_scope(&self, name: &str) -> bool {
        self.has_in_dynamic_scope(name, SCOPE_HTML)
    }

    fn has_in_list_item_scope(&self, name: &str) -> bool {
        self.has_in_dynamic_scope(name, SCOPE_LIST)
    }

    fn has_in_button_scope(&self, name: &str) -> bool {
        self.has_in_dynamic_scope(name, SCOPE_BUTTON)
    }

    fn has_numbered_header_in_scope(&self) -> bool {
        for index in (0..self.stack.len()).rev() {
            let tn = self.tid(index);
            match self.dom.ns(self.stack[index]) {
                Some(Ns::Html) => {
                    if NUMBERED_HEADERS.contains(&tn) {
                        return true;
                    }
                    if SCOPE_HTML.contains(&tn) {
                        return false;
                    }
                }
                Some(Ns::Svg) => {
                    if SCOPE_SVG.contains(&tn) {
                        return false;
                    }
                }
                Some(Ns::MathMl) => {
                    if SCOPE_MATHML.contains(&tn) {
                        return false;
                    }
                }
                None => {}
            }
        }
        true
    }

    fn has_in_table_scope(&self, name: &str) -> bool {
        for index in (0..self.stack.len()).rev() {
            if self.dom.ns(self.stack[index]) != Some(Ns::Html) {
                continue;
            }
            let tn = self.tid(index);
            if tn == name {
                return true;
            }
            if tn == "table" || tn == "html" {
                return false;
            }
        }
        true
    }

    fn has_table_body_context_in_table_scope(&self) -> bool {
        for index in (0..self.stack.len()).rev() {
            if self.dom.ns(self.stack[index]) != Some(Ns::Html) {
                continue;
            }
            match self.tid(index) {
                "tbody" | "thead" | "tfoot" => return true,
                "table" | "html" => return false,
                _ => {}
            }
        }
        true
    }

    fn has_in_select_scope(&self, name: &str) -> bool {
        for index in (0..self.stack.len()).rev() {
            if self.dom.ns(self.stack[index]) != Some(Ns::Html) {
                continue;
            }
            let tn = self.tid(index);
            if tn == name {
                return true;
            }
            if tn != "option" && tn != "optgroup" {
                return false;
            }
        }
        true
    }

    fn generate_implied_end_tags(&mut self) {
        while self.current_tid().is_some_and(|tid| IMPLICIT_END.contains(&tid)) {
            self.pop();
        }
    }

    fn generate_implied_end_tags_thoroughly(&mut self) {
        while self.current_tid().is_some_and(|tid| IMPLICIT_END_THOROUGH.contains(&tid)) {
            self.pop();
        }
    }

    fn generate_implied_end_tags_with_exclusion(&mut self, exclusion: &str) {
        while self.current_tid().is_some_and(|tid| tid != exclusion && IMPLICIT_END_THOROUGH.contains(&tid)) {
            self.pop();
        }
    }

    fn insert_marker(&mut self) {
        self.entries.insert(0, Entry::Marker);
    }

    fn new_entry(&mut self, element: usize, token: &Tag) -> Entry {
        self.entry_data.push(EntryData { element, token: token.clone() });
        Entry::Element(self.entry_data.len() - 1)
    }

    fn entry_element(&self, entry: Entry) -> Option<usize> {
        match entry {
            Entry::Element(id) => Some(self.entry_data[id].element),
            Entry::Marker => None,
        }
    }

    fn ensure_noah_ark(&mut self, element: usize) {
        if self.entries.len() < 3 {
            return;
        }
        let attrs = self.dom.attrs(element).to_vec();
        let name = self.dom.name(element).to_string();
        let ns = self.dom.ns(element);
        let mut candidates: Vec<(usize, Vec<Attr>)> = Vec::new();
        for (index, entry) in self.entries.iter().enumerate() {
            let Entry::Element(id) = *entry else {
                break;
            };
            let other = self.entry_data[id].element;
            if self.dom.name(other) == name && self.dom.ns(other) == ns {
                let other_attrs = self.dom.attrs(other);
                if other_attrs.len() == attrs.len() {
                    candidates.push((index, other_attrs.to_vec()));
                }
            }
        }
        if candidates.len() < 3 {
            return;
        }
        let mut valid = 0;
        for (index, candidate) in candidates {
            if candidate.iter().all(|attr| attrs.iter().find(|new| new.name == attr.name).map(|new| &new.value) == Some(&attr.value)) {
                valid += 1;
                if valid >= 3 {
                    if index < self.entries.len() {
                        self.entries.remove(index);
                    }
                }
            }
        }
    }

    fn push_element_entry(&mut self, element: usize, token: &Tag) {
        self.ensure_noah_ark(element);
        let entry = self.new_entry(element, token);
        self.entries.insert(0, entry);
    }

    fn insert_element_after_bookmark(&mut self, element: usize, token: &Tag) {
        let index = self.bookmark.and_then(|bookmark| self.entries.iter().position(|&entry| entry == bookmark)).unwrap_or(self.entries.len().saturating_sub(1));
        let entry = self.new_entry(element, token);
        self.entries.insert(index, entry);
    }

    fn remove_entry(&mut self, entry: Entry) {
        if let Some(index) = self.entries.iter().position(|&existing| existing == entry) {
            self.entries.remove(index);
        }
    }

    fn clear_to_last_marker(&mut self) {
        match self.entries.iter().position(|&entry| entry == Entry::Marker) {
            None => self.entries.clear(),
            Some(index) => {
                self.entries.drain(..=index);
            }
        }
    }

    fn entry_in_scope_with_tag_name(&self, name: &str) -> Option<Entry> {
        let entry = *self.entries.iter().find(|&&entry| match entry {
            Entry::Marker => true,
            Entry::Element(id) => self.dom.name(self.entry_data[id].element) == name,
        })?;
        (entry != Entry::Marker).then_some(entry)
    }

    fn entry_of(&self, element: usize) -> Option<Entry> {
        self.entries.iter().copied().find(|&entry| self.entry_element(entry) == Some(element))
    }

    fn on_item_push(&mut self, node: usize, top: bool) {
        if top && self.stack.len() > 1 {
            self.set_context_modes(Some(node));
        }
    }

    fn on_item_pop(&mut self, node: usize, top: bool) {
        if let Some(closing) = self.closing.clone() {
            self.set_end_location(node, &closing);
        }
        if top {
            self.set_context_modes(self.current);
        }
    }

    fn set_context_modes(&mut self, current: Option<usize>) {
        let html = match current {
            Some(0) => true,
            Some(node) => self.dom.ns(node) == Some(Ns::Html),
            None => false,
        };
        self.current_not_in_html = !html;
        self.in_foreign_node = !html && current.is_some_and(|node| !self.is_integration_point(node, None));
    }

    fn set_end_location(&mut self, element: usize, closing: &Closing) {
        let matches = closing.end_tag && self.dom.name(element) == closing.name;
        if let Some(loc) = self.dom.nodes[element].loc.as_mut() {
            if matches {
                loc.end_tag = true;
                loc.end = closing.end;
            } else {
                loc.end = closing.start;
            }
        }
    }

    fn create_element(&mut self, name: &str, ns: Ns, attrs: &[Attr]) -> usize {
        self.dom.create(Kind::Element { name: name.to_string(), ns, attrs: attrs.to_vec() })
    }

    fn attach_element_to_tree(&mut self, element: usize, token: Option<&Tag>) {
        self.dom.nodes[element].loc = token.map(|tag| Loc { start: tag.start, end: tag.end, start_tag: (tag.start, tag.end), end_tag: false, attrs: tag.attr_spans.clone() });
        if self.should_foster_parent_on_insertion() {
            self.foster_parent_element(element);
        } else {
            let parent = self.current_tmpl_content_or_node();
            self.dom.append_child(parent, element);
        }
    }

    fn append_element(&mut self, token: &Tag, ns: Ns) {
        let element = self.create_element(&token.name, ns, &token.attrs);
        self.attach_element_to_tree(element, Some(token));
    }

    fn insert_element(&mut self, token: &Tag, ns: Ns) {
        let element = self.create_element(&token.name, ns, &token.attrs);
        self.attach_element_to_tree(element, Some(token));
        self.push(element);
    }

    fn insert_fake_element(&mut self, name: &str) {
        let element = self.create_element(name, Ns::Html, &[]);
        self.attach_element_to_tree(element, None);
        self.push(element);
    }

    fn insert_template(&mut self, token: &Tag) {
        let template = self.create_element(&token.name, Ns::Html, &token.attrs);
        let content = self.dom.create(Kind::Fragment);
        self.dom.nodes[template].content = Some(content);
        self.attach_element_to_tree(template, Some(token));
        self.push(template);
    }

    fn insert_fake_root_element(&mut self) {
        let element = self.create_element("html", Ns::Html, &[]);
        let parent = self.current.unwrap_or(0);
        self.dom.append_child(parent, element);
        self.push(element);
    }

    fn append_comment_node(&mut self, parent: usize) {
        let comment = self.dom.create(Kind::Comment);
        self.dom.append_child(parent, comment);
    }

    fn insert_characters(&mut self, chars: &str) {
        if self.should_foster_parent_on_insertion() {
            let (parent, before) = self.find_foster_parenting_location();
            match before {
                Some(before) => self.dom.insert_text_before(parent, chars, before),
                None => self.dom.insert_text(parent, chars),
            }
        } else {
            let parent = self.current_tmpl_content_or_node();
            self.dom.insert_text(parent, chars);
        }
    }

    fn adopt_nodes(&mut self, donor: usize, recipient: usize) {
        while let Some(&child) = self.dom.nodes[donor].children.first() {
            self.dom.detach(child);
            self.dom.append_child(recipient, child);
        }
    }

    fn should_process_start_tag_in_foreign_content(&self, token: &Token) -> bool {
        if !self.current_not_in_html {
            return false;
        }
        let Some(current) = self.current else {
            return self.in_foreign_node;
        };
        let name = tname(token);
        if name == "svg" && self.dom.name(current) == "annotation-xml" && self.dom.ns(current) == Some(Ns::MathMl) {
            return false;
        }
        self.in_foreign_node || ((name == "mglyph" || name == "malignmark") && !self.is_integration_point(current, Some(Ns::Html)))
    }

    fn process_token(&mut self, token: &mut Token) {
        match token {
            Token::Chars(CharKind::Character, _) => self.on_character(token),
            Token::Chars(CharKind::Null, _) => self.on_null_character(token),
            Token::Chars(CharKind::Whitespace, _) => self.on_whitespace_character(token),
            Token::Comment(..) => self.on_comment(token),
            Token::Doctype(_) => self.on_doctype(token),
            Token::StartTag(_) => self.process_start_tag(token),
            Token::EndTag(_) => self.on_end_tag(token),
            Token::Eof(_) => self.on_eof(token),
        }
    }

    fn is_integration_point(&self, element: usize, foreign: Option<Ns>) -> bool {
        let name = self.dom.name(element);
        let ns = self.dom.ns(element);
        let html_point = if ns == Some(Ns::MathMl) && name == "annotation-xml" {
            match self.dom.attrs(element).iter().find(|attr| attr.name == "encoding") {
                Some(attr) => {
                    let value = attr.value.to_lowercase();
                    value == "text/html" || value == "application/xhtml+xml"
                }
                None => false,
            }
        } else {
            ns == Some(Ns::Svg) && (name == "foreignObject" || name == "desc" || name == "title")
        };
        let mathml_point = ns == Some(Ns::MathMl) && ["mi", "mo", "mn", "ms", "mtext"].contains(&name);
        ((foreign.is_none() || foreign == Some(Ns::Html)) && html_point) || ((foreign.is_none() || foreign == Some(Ns::MathMl)) && mathml_point)
    }

    fn reconstruct_active_formatting_elements(&mut self) {
        let length = self.entries.len();
        if length == 0 {
            return;
        }
        let end = self.entries.iter().position(|&entry| match entry {
            Entry::Marker => true,
            Entry::Element(id) => self.contains(self.entry_data[id].element),
        });
        let unopen = match end {
            None => length as isize - 1,
            Some(end) => end as isize - 1,
        };
        let mut index = unopen;
        while index >= 0 {
            let Entry::Element(id) = self.entries[index as usize] else {
                break;
            };
            let token = self.entry_data[id].token.clone();
            let ns = self.dom.ns(self.entry_data[id].element).unwrap_or(Ns::Html);
            self.insert_element(&token, ns);
            self.entry_data[id].element = self.current.unwrap_or(0);
            index -= 1;
        }
    }

    fn close_table_cell(&mut self) {
        self.generate_implied_end_tags();
        self.pop_until_popped(&["td", "th"]);
        self.clear_to_last_marker();
        self.mode = Mode::InRow;
    }

    fn close_p_element(&mut self) {
        self.generate_implied_end_tags_with_exclusion("p");
        self.pop_until_tag_name_popped("p");
    }

    fn reset_insertion_mode(&mut self) {
        for index in (0..self.stack.len()).rev() {
            match self.tid(index) {
                "tr" => return self.mode = Mode::InRow,
                "tbody" | "thead" | "tfoot" => return self.mode = Mode::InTableBody,
                "caption" => return self.mode = Mode::InCaption,
                "colgroup" => return self.mode = Mode::InColumnGroup,
                "table" => return self.mode = Mode::InTable,
                "body" => return self.mode = Mode::InBody,
                "frameset" => return self.mode = Mode::InFrameset,
                "select" => return self.reset_insertion_mode_for_select(index),
                "template" => return self.mode = self.tmpl_modes.first().copied().unwrap_or(Mode::InBody),
                "html" => return self.mode = if self.head.is_some() { Mode::AfterHead } else { Mode::BeforeHead },
                "td" | "th" if index > 0 => return self.mode = Mode::InCell,
                "head" if index > 0 => return self.mode = Mode::InHead,
                _ => {}
            }
        }
        self.mode = Mode::InBody;
    }

    fn reset_insertion_mode_for_select(&mut self, select: usize) {
        if select > 0 {
            for index in (1..select).rev() {
                match self.tid(index) {
                    "template" => break,
                    "table" => {
                        self.mode = Mode::InSelectInTable;
                        return;
                    }
                    _ => {}
                }
            }
        }
        self.mode = Mode::InSelect;
    }

    fn should_foster_parent_on_insertion(&self) -> bool {
        self.foster_parenting && self.current_tid().is_some_and(|tid| TABLE_STRUCTURE.contains(&tid))
    }

    fn find_foster_parenting_location(&self) -> (usize, Option<usize>) {
        for index in (0..self.stack.len()).rev() {
            let element = self.stack[index];
            match self.tid(index) {
                "template" if self.dom.ns(element) == Some(Ns::Html) => return (self.dom.nodes[element].content.unwrap_or(element), None),
                "table" => {
                    return match self.dom.nodes[element].parent {
                        Some(parent) => (parent, Some(element)),
                        None => (self.stack[index - 1], None),
                    }
                }
                _ => {}
            }
        }
        (self.stack[0], None)
    }

    fn foster_parent_element(&mut self, element: usize) {
        match self.find_foster_parenting_location() {
            (parent, Some(before)) => self.dom.insert_before(parent, element, before),
            (parent, None) => self.dom.append_child(parent, element),
        }
    }

    fn is_special_element(&self, element: usize) -> bool {
        let name = self.dom.name(element);
        match self.dom.ns(element) {
            Some(Ns::Html) => SPECIAL_HTML.contains(&name),
            Some(Ns::MathMl) => ["mi", "mo", "mn", "ms", "mtext", "annotation-xml"].contains(&name),
            Some(Ns::Svg) => ["title", "foreignObject", "desc"].contains(&name),
            None => false,
        }
    }

    fn on_character(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        if self.in_foreign_node {
            return self.character_in_foreign_content(token);
        }
        match self.mode {
            Mode::Initial => self.token_in_initial_mode(token),
            Mode::BeforeHtml => self.token_before_html(token),
            Mode::BeforeHead => self.token_before_head(token),
            Mode::InHead => self.token_in_head(token),
            Mode::InHeadNoScript => self.token_in_head_no_script(token),
            Mode::AfterHead => self.token_after_head(token),
            Mode::InBody | Mode::InCaption | Mode::InCell | Mode::InTemplate => self.character_in_body(token),
            Mode::Text | Mode::InSelect | Mode::InSelectInTable => self.insert_token_characters(token),
            Mode::InTable | Mode::InTableBody | Mode::InRow => self.character_in_table(token),
            Mode::InTableText => self.character_in_table_text(token),
            Mode::InColumnGroup => self.token_in_column_group(token),
            Mode::AfterBody => self.token_after_body(token),
            Mode::AfterAfterBody => self.token_after_after_body(token),
            _ => {}
        }
    }

    fn on_null_character(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        if self.in_foreign_node {
            if let Token::Chars(_, chars) = token {
                *chars = "\u{FFFD}".into();
            }
            return self.insert_token_characters(token);
        }
        match self.mode {
            Mode::Initial => self.token_in_initial_mode(token),
            Mode::BeforeHtml => self.token_before_html(token),
            Mode::BeforeHead => self.token_before_head(token),
            Mode::InHead => self.token_in_head(token),
            Mode::InHeadNoScript => self.token_in_head_no_script(token),
            Mode::AfterHead => self.token_after_head(token),
            Mode::Text => self.insert_token_characters(token),
            Mode::InTable | Mode::InTableBody | Mode::InRow => self.character_in_table(token),
            Mode::InColumnGroup => self.token_in_column_group(token),
            Mode::AfterBody => self.token_after_body(token),
            Mode::AfterAfterBody => self.token_after_after_body(token),
            _ => {}
        }
    }

    fn on_comment(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        if self.current_not_in_html {
            return self.append_comment();
        }
        match self.mode {
            Mode::Initial
            | Mode::BeforeHtml
            | Mode::BeforeHead
            | Mode::InHead
            | Mode::InHeadNoScript
            | Mode::AfterHead
            | Mode::InBody
            | Mode::InTable
            | Mode::InCaption
            | Mode::InColumnGroup
            | Mode::InTableBody
            | Mode::InRow
            | Mode::InCell
            | Mode::InSelect
            | Mode::InSelectInTable
            | Mode::InTemplate
            | Mode::InFrameset
            | Mode::AfterFrameset => self.append_comment(),
            Mode::InTableText => self.token_in_table_text(token),
            Mode::AfterBody => self.append_comment_node(self.stack.first().copied().unwrap_or(0)),
            Mode::AfterAfterBody | Mode::AfterAfterFrameset => self.append_comment_node(0),
            Mode::Text => {}
        }
    }

    fn on_doctype(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        match self.mode {
            Mode::Initial => {
                if let Token::Doctype(doctype) = token {
                    self.quirks = quirks(doctype);
                }
                self.mode = Mode::BeforeHtml;
            }
            Mode::InTableText => self.token_in_table_text(token),
            _ => {}
        }
    }

    fn on_start_tag(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        let tag = tag(token);
        self.closing = Some(Closing { end_tag: false, name: tag.name.clone(), start: tag.start, end: tag.end });
        self.process_start_tag(token);
    }

    fn process_start_tag(&mut self, token: &mut Token) {
        if self.should_process_start_tag_in_foreign_content(token) {
            self.start_tag_in_foreign_content(token);
        } else {
            self.start_tag_outside_foreign_content(token);
        }
    }

    fn start_tag_outside_foreign_content(&mut self, token: &mut Token) {
        match self.mode {
            Mode::Initial => self.token_in_initial_mode(token),
            Mode::BeforeHtml => self.start_tag_before_html(token),
            Mode::BeforeHead => self.start_tag_before_head(token),
            Mode::InHead => self.start_tag_in_head(token),
            Mode::InHeadNoScript => self.start_tag_in_head_no_script(token),
            Mode::AfterHead => self.start_tag_after_head(token),
            Mode::InBody => self.start_tag_in_body(token),
            Mode::InTable => self.start_tag_in_table(token),
            Mode::InTableText => self.token_in_table_text(token),
            Mode::InCaption => self.start_tag_in_caption(token),
            Mode::InColumnGroup => self.start_tag_in_column_group(token),
            Mode::InTableBody => self.start_tag_in_table_body(token),
            Mode::InRow => self.start_tag_in_row(token),
            Mode::InCell => self.start_tag_in_cell(token),
            Mode::InSelect => self.start_tag_in_select(token),
            Mode::InSelectInTable => self.start_tag_in_select_in_table(token),
            Mode::InTemplate => self.start_tag_in_template(token),
            Mode::AfterBody => self.start_tag_after_body(token),
            Mode::InFrameset => self.start_tag_in_frameset(token),
            Mode::AfterFrameset => self.start_tag_after_frameset(token),
            Mode::AfterAfterBody => self.start_tag_after_after_body(token),
            Mode::AfterAfterFrameset => self.start_tag_after_after_frameset(token),
            Mode::Text => {}
        }
    }

    fn on_end_tag(&mut self, token: &mut Token) {
        self.skip_next_new_line = false;
        let tag = tag(token);
        self.closing = Some(Closing { end_tag: true, name: tag.name.clone(), start: tag.start, end: tag.end });
        if self.current_not_in_html {
            self.end_tag_in_foreign_content(token);
        } else {
            self.end_tag_outside_foreign_content(token);
        }
    }

    fn end_tag_outside_foreign_content(&mut self, token: &mut Token) {
        match self.mode {
            Mode::Initial => self.token_in_initial_mode(token),
            Mode::BeforeHtml => self.end_tag_before_html(token),
            Mode::BeforeHead => self.end_tag_before_head(token),
            Mode::InHead => self.end_tag_in_head(token),
            Mode::InHeadNoScript => self.end_tag_in_head_no_script(token),
            Mode::AfterHead => self.end_tag_after_head(token),
            Mode::InBody => self.end_tag_in_body(token),
            Mode::Text => self.end_tag_in_text(),
            Mode::InTable => self.end_tag_in_table(token),
            Mode::InTableText => self.token_in_table_text(token),
            Mode::InCaption => self.end_tag_in_caption(token),
            Mode::InColumnGroup => self.end_tag_in_column_group(token),
            Mode::InTableBody => self.end_tag_in_table_body(token),
            Mode::InRow => self.end_tag_in_row(token),
            Mode::InCell => self.end_tag_in_cell(token),
            Mode::InSelect => self.end_tag_in_select(token),
            Mode::InSelectInTable => self.end_tag_in_select_in_table(token),
            Mode::InTemplate => self.end_tag_in_template(token),
            Mode::AfterBody => self.end_tag_after_body(token),
            Mode::InFrameset => self.end_tag_in_frameset(token),
            Mode::AfterFrameset => self.end_tag_after_frameset(token),
            Mode::AfterAfterBody => self.token_after_after_body(token),
            Mode::AfterAfterFrameset => {}
        }
    }

    fn on_eof(&mut self, token: &mut Token) {
        match self.mode {
            Mode::Initial => self.token_in_initial_mode(token),
            Mode::BeforeHtml => self.token_before_html(token),
            Mode::BeforeHead => self.token_before_head(token),
            Mode::InHead => self.token_in_head(token),
            Mode::InHeadNoScript => self.token_in_head_no_script(token),
            Mode::AfterHead => self.token_after_head(token),
            Mode::InBody
            | Mode::InTable
            | Mode::InCaption
            | Mode::InColumnGroup
            | Mode::InTableBody
            | Mode::InRow
            | Mode::InCell
            | Mode::InSelect
            | Mode::InSelectInTable => self.eof_in_body(token),
            Mode::Text => self.eof_in_text(token),
            Mode::InTableText => self.token_in_table_text(token),
            Mode::InTemplate => self.eof_in_template(token),
            Mode::AfterBody | Mode::InFrameset | Mode::AfterFrameset | Mode::AfterAfterBody | Mode::AfterAfterFrameset => self.stop_parsing(token),
        }
    }

    fn on_whitespace_character(&mut self, token: &mut Token) {
        if self.skip_next_new_line {
            self.skip_next_new_line = false;
            if let Token::Chars(_, chars) = token {
                if chars.starts_with('\n') {
                    if chars.len() == 1 {
                        return;
                    }
                    chars.remove(0);
                }
            }
        }
        if self.in_foreign_node {
            return self.insert_token_characters(token);
        }
        match self.mode {
            Mode::InHead
            | Mode::InHeadNoScript
            | Mode::AfterHead
            | Mode::Text
            | Mode::InColumnGroup
            | Mode::InSelect
            | Mode::InSelectInTable
            | Mode::InFrameset
            | Mode::AfterFrameset => self.insert_token_characters(token),
            Mode::InBody | Mode::InCaption | Mode::InCell | Mode::InTemplate | Mode::AfterBody | Mode::AfterAfterBody | Mode::AfterAfterFrameset => self.whitespace_character_in_body(token),
            Mode::InTable | Mode::InTableBody | Mode::InRow => self.character_in_table(token),
            Mode::InTableText => self.pending.push(token.clone()),
            _ => {}
        }
    }

    fn insert_token_characters(&mut self, token: &Token) {
        if let Token::Chars(_, chars) = token {
            self.insert_characters(chars);
        }
    }

    fn aa_obtain_formatting_element_entry(&mut self, token: &mut Token) -> Option<Entry> {
        let name = tname(token).to_string();
        match self.entry_in_scope_with_tag_name(&name) {
            Some(entry) => {
                let element = self.entry_element(entry)?;
                if !self.contains(element) {
                    self.remove_entry(entry);
                    None
                } else if !self.has_in_scope(&name) {
                    None
                } else {
                    Some(entry)
                }
            }
            None => {
                self.generic_end_tag_in_body(token);
                None
            }
        }
    }

    fn aa_obtain_furthest_block(&mut self, entry: Entry) -> Option<usize> {
        let element = self.entry_element(entry)?;
        let mut furthest = None;
        let mut index = self.stack.len() as isize - 1;
        while index >= 0 {
            let candidate = self.stack[index as usize];
            if candidate == element {
                break;
            }
            if self.is_special_element(candidate) {
                furthest = Some(candidate);
            }
            index -= 1;
        }
        if furthest.is_none() {
            self.shorten_to_length(index.max(0) as usize);
            self.remove_entry(entry);
        }
        furthest
    }

    fn aa_inner_loop(&mut self, furthest: usize, formatting: usize) -> usize {
        let mut last = furthest;
        let mut next = self.common_ancestor(furthest);
        let mut element = next;
        let mut i = 0;
        while let Some(current) = element {
            if current == formatting {
                break;
            }
            next = self.common_ancestor(current);
            let entry = self.entry_of(current);
            let overflow = entry.is_some() && i >= 3;
            if entry.is_none() || overflow {
                if overflow {
                    self.remove_entry(entry.unwrap_or(Entry::Marker));
                }
                self.remove(current);
            } else if let Some(Entry::Element(id)) = entry {
                let recreated = self.aa_recreate_element_from_entry(id);
                if last == furthest {
                    self.bookmark = entry;
                }
                self.dom.detach(last);
                self.dom.append_child(recreated, last);
                last = recreated;
            }
            i += 1;
            element = next;
        }
        last
    }

    fn aa_recreate_element_from_entry(&mut self, id: usize) -> usize {
        let old = self.entry_data[id].element;
        let ns = self.dom.ns(old).unwrap_or(Ns::Html);
        let token = self.entry_data[id].token.clone();
        let new = self.create_element(&token.name, ns, &token.attrs);
        self.replace(old, new);
        self.entry_data[id].element = new;
        new
    }

    fn aa_insert_last_node_in_common_ancestor(&mut self, mut common: usize, last: usize) {
        let name = self.dom.name(common).to_string();
        if TABLE_STRUCTURE.contains(&name.as_str()) {
            self.foster_parent_element(last);
        } else {
            if name == "template" && self.dom.ns(common) == Some(Ns::Html) {
                common = self.dom.nodes[common].content.unwrap_or(common);
            }
            self.dom.append_child(common, last);
        }
    }

    fn aa_replace_formatting_element(&mut self, furthest: usize, entry: Entry) {
        let Entry::Element(id) = entry else {
            return;
        };
        let old = self.entry_data[id].element;
        let ns = self.dom.ns(old).unwrap_or(Ns::Html);
        let token = self.entry_data[id].token.clone();
        let new = self.create_element(&token.name, ns, &token.attrs);
        self.adopt_nodes(furthest, new);
        self.dom.append_child(furthest, new);
        self.insert_element_after_bookmark(new, &token);
        self.remove_entry(entry);
        self.remove(old);
        self.insert_after(furthest, new);
    }

    fn call_adoption_agency(&mut self, token: &mut Token) {
        for _ in 0..8 {
            let Some(entry) = self.aa_obtain_formatting_element_entry(token) else {
                break;
            };
            let Some(furthest) = self.aa_obtain_furthest_block(entry) else {
                break;
            };
            self.bookmark = Some(entry);
            let formatting = self.entry_element(entry).unwrap_or(0);
            let last = self.aa_inner_loop(furthest, formatting);
            let common = self.common_ancestor(formatting);
            self.dom.detach(last);
            if let Some(common) = common {
                self.aa_insert_last_node_in_common_ancestor(common, last);
            }
            self.aa_replace_formatting_element(furthest, entry);
        }
    }

    fn append_comment(&mut self) {
        let parent = self.current_tmpl_content_or_node();
        self.append_comment_node(parent);
    }

    fn stop_parsing(&mut self, token: &Token) {
        let Token::Eof(at) = *token else {
            return;
        };
        let closing = Closing { end_tag: false, name: String::new(), start: at, end: at };
        for index in (2..self.stack.len()).rev() {
            self.set_end_location(self.stack[index], &closing);
        }
        if let Some(&html) = self.stack.first() {
            if self.dom.nodes[html].loc.as_ref().is_some_and(|loc| !loc.end_tag) {
                self.set_end_location(html, &closing);
                if let Some(&body) = self.stack.get(1) {
                    if self.dom.nodes[body].loc.as_ref().is_some_and(|loc| !loc.end_tag) {
                        self.set_end_location(body, &closing);
                    }
                }
            }
        }
    }

    fn token_in_initial_mode(&mut self, token: &mut Token) {
        self.quirks = true;
        self.mode = Mode::BeforeHtml;
        self.process_token(token);
    }

    fn start_tag_before_html(&mut self, token: &mut Token) {
        if tname(token) == "html" {
            self.insert_element(tag(token), Ns::Html);
            self.mode = Mode::BeforeHead;
        } else {
            self.token_before_html(token);
        }
    }

    fn end_tag_before_html(&mut self, token: &mut Token) {
        if matches!(tname(token), "html" | "head" | "body" | "br") {
            self.token_before_html(token);
        }
    }

    fn token_before_html(&mut self, token: &mut Token) {
        self.insert_fake_root_element();
        self.mode = Mode::BeforeHead;
        self.process_token(token);
    }

    fn start_tag_before_head(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "head" => {
                self.insert_element(tag(token), Ns::Html);
                self.head = self.current;
                self.mode = Mode::InHead;
            }
            _ => self.token_before_head(token),
        }
    }

    fn end_tag_before_head(&mut self, token: &mut Token) {
        if matches!(tname(token), "head" | "body" | "html" | "br") {
            self.token_before_head(token);
        }
    }

    fn token_before_head(&mut self, token: &mut Token) {
        self.insert_fake_element("head");
        self.head = self.current;
        self.mode = Mode::InHead;
        self.process_token(token);
    }

    fn switch_to_text_parsing(&mut self, token: &Token, state: State) {
        self.insert_element(tag(token), Ns::Html);
        self.next_state = Some(state);
        self.original_mode = self.mode;
        self.mode = Mode::Text;
    }

    fn start_tag_in_head(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "base" | "basefont" | "bgsound" | "link" | "meta" => {
                self.append_element(tag(token), Ns::Html);
            }
            "title" => self.switch_to_text_parsing(token, State::Rcdata),
            "noscript" | "noframes" | "style" => self.switch_to_text_parsing(token, State::Rawtext),
            "script" => self.switch_to_text_parsing(token, State::ScriptData),
            "template" => {
                self.insert_template(tag(token));
                self.insert_marker();
                self.frameset_ok = false;
                self.mode = Mode::InTemplate;
                self.tmpl_modes.insert(0, Mode::InTemplate);
            }
            "head" => {}
            _ => self.token_in_head(token),
        }
    }

    fn end_tag_in_head(&mut self, token: &mut Token) {
        match tname(token) {
            "head" => {
                self.pop();
                self.mode = Mode::AfterHead;
            }
            "body" | "br" | "html" => self.token_in_head(token),
            "template" => self.template_end_tag_in_head(),
            _ => {}
        }
    }

    fn template_end_tag_in_head(&mut self) {
        if self.tmpl_count > 0 {
            self.generate_implied_end_tags_thoroughly();
            self.pop_until_tag_name_popped("template");
            self.clear_to_last_marker();
            if !self.tmpl_modes.is_empty() {
                self.tmpl_modes.remove(0);
            }
            self.reset_insertion_mode();
        }
    }

    fn token_in_head(&mut self, token: &mut Token) {
        self.pop();
        self.mode = Mode::AfterHead;
        self.process_token(token);
    }

    fn start_tag_in_head_no_script(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "basefont" | "bgsound" | "head" | "link" | "meta" | "noframes" | "style" => self.start_tag_in_head(token),
            "noscript" => {}
            _ => self.token_in_head_no_script(token),
        }
    }

    fn end_tag_in_head_no_script(&mut self, token: &mut Token) {
        match tname(token) {
            "noscript" => {
                self.pop();
                self.mode = Mode::InHead;
            }
            "br" => self.token_in_head_no_script(token),
            _ => {}
        }
    }

    fn token_in_head_no_script(&mut self, token: &mut Token) {
        self.pop();
        self.mode = Mode::InHead;
        self.process_token(token);
    }

    fn start_tag_after_head(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "body" => {
                self.insert_element(tag(token), Ns::Html);
                self.frameset_ok = false;
                self.mode = Mode::InBody;
            }
            "frameset" => {
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InFrameset;
            }
            "base" | "basefont" | "bgsound" | "link" | "meta" | "noframes" | "script" | "style" | "template" | "title" => {
                let head = self.head.unwrap_or(0);
                self.push(head);
                self.start_tag_in_head(token);
                self.remove(head);
            }
            "head" => {}
            _ => self.token_after_head(token),
        }
    }

    fn end_tag_after_head(&mut self, token: &mut Token) {
        match tname(token) {
            "body" | "html" | "br" => self.token_after_head(token),
            "template" => self.template_end_tag_in_head(),
            _ => {}
        }
    }

    fn token_after_head(&mut self, token: &mut Token) {
        self.insert_fake_element("body");
        self.mode = Mode::InBody;
        self.mode_in_body(token);
    }

    fn mode_in_body(&mut self, token: &mut Token) {
        match token {
            Token::Chars(CharKind::Character, _) => self.character_in_body(token),
            Token::Chars(CharKind::Whitespace, _) => self.whitespace_character_in_body(token),
            Token::Comment(..) => self.append_comment(),
            Token::StartTag(_) => self.start_tag_in_body(token),
            Token::EndTag(_) => self.end_tag_in_body(token),
            Token::Eof(_) => self.eof_in_body(token),
            _ => {}
        }
    }

    fn whitespace_character_in_body(&mut self, token: &Token) {
        self.reconstruct_active_formatting_elements();
        self.insert_token_characters(token);
    }

    fn character_in_body(&mut self, token: &Token) {
        self.reconstruct_active_formatting_elements();
        self.insert_token_characters(token);
        self.frameset_ok = false;
    }

    fn close_p_in_button_scope(&mut self) {
        if self.has_in_button_scope("p") {
            self.close_p_element();
        }
    }

    fn start_tag_in_body(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "i" | "s" | "b" | "u" | "em" | "tt" | "big" | "code" | "font" | "small" | "strike" | "strong" => {
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
                let current = self.current.unwrap_or(0);
                self.push_element_entry(current, tag(token));
            }
            "a" => {
                if let Some(entry) = self.entry_in_scope_with_tag_name("a") {
                    self.call_adoption_agency(token);
                    if let Some(element) = self.entry_element(entry) {
                        self.remove(element);
                    }
                    self.remove_entry(entry);
                }
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
                let current = self.current.unwrap_or(0);
                self.push_element_entry(current, tag(token));
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                self.close_p_in_button_scope();
                if self.current_tid().is_some_and(|tid| NUMBERED_HEADERS.contains(&tid)) {
                    self.pop();
                }
                self.insert_element(tag(token), Ns::Html);
            }
            "p" | "dl" | "ol" | "ul" | "div" | "dir" | "nav" | "main" | "menu" | "aside" | "center" | "figure" | "footer" | "header" | "hgroup" | "dialog" | "details" | "address" | "article"
            | "search" | "section" | "summary" | "fieldset" | "blockquote" | "figcaption" => {
                self.close_p_in_button_scope();
                self.insert_element(tag(token), Ns::Html);
            }
            "li" | "dd" | "dt" => {
                self.frameset_ok = false;
                for index in (0..self.stack.len()).rev() {
                    let element_id = self.tid(index).to_string();
                    if (name == "li" && element_id == "li") || ((name == "dd" || name == "dt") && (element_id == "dd" || element_id == "dt")) {
                        self.generate_implied_end_tags_with_exclusion(&element_id);
                        self.pop_until_tag_name_popped(&element_id);
                        break;
                    }
                    if element_id != "address" && element_id != "div" && element_id != "p" && self.is_special_element(self.stack[index]) {
                        break;
                    }
                }
                self.close_p_in_button_scope();
                self.insert_element(tag(token), Ns::Html);
            }
            "br" | "img" | "wbr" | "area" | "embed" | "keygen" => self.area_start_tag_in_body(token),
            "hr" => {
                self.close_p_in_button_scope();
                self.append_element(tag(token), Ns::Html);
                self.frameset_ok = false;
            }
            "rb" | "rtc" => {
                if self.has_in_scope("ruby") {
                    self.generate_implied_end_tags();
                }
                self.insert_element(tag(token), Ns::Html);
            }
            "rt" | "rp" => {
                if self.has_in_scope("ruby") {
                    self.generate_implied_end_tags_with_exclusion("rtc");
                }
                self.insert_element(tag(token), Ns::Html);
            }
            "pre" | "listing" => {
                self.close_p_in_button_scope();
                self.insert_element(tag(token), Ns::Html);
                self.skip_next_new_line = true;
                self.frameset_ok = false;
            }
            "xmp" => {
                self.close_p_in_button_scope();
                self.reconstruct_active_formatting_elements();
                self.frameset_ok = false;
                self.switch_to_text_parsing(token, State::Rawtext);
            }
            "svg" | "math" => {
                self.reconstruct_active_formatting_elements();
                let ns = if name == "svg" { Ns::Svg } else { Ns::MathMl };
                let tag = tag_mut(token);
                if ns == Ns::Svg {
                    adjust_svg_attrs(tag);
                } else {
                    adjust_mathml_attrs(tag);
                }
                adjust_xml_attrs(tag);
                if tag.self_closing {
                    self.append_element(tag, ns);
                } else {
                    self.insert_element(tag, ns);
                }
            }
            "html" => {
                if self.tmpl_count == 0 {
                    let html = self.stack[0];
                    self.dom.adopt_attributes(html, &tag(token).attrs);
                }
            }
            "base" | "link" | "meta" | "style" | "title" | "script" | "bgsound" | "basefont" | "template" => self.start_tag_in_head(token),
            "body" => {
                if let Some(body) = self.try_peek_properly_nested_body() {
                    if self.tmpl_count == 0 {
                        self.frameset_ok = false;
                        self.dom.adopt_attributes(body, &tag(token).attrs);
                    }
                }
            }
            "form" => {
                let in_template = self.tmpl_count > 0;
                if self.form.is_none() || in_template {
                    self.close_p_in_button_scope();
                    self.insert_element(tag(token), Ns::Html);
                    if !in_template {
                        self.form = self.current;
                    }
                }
            }
            "nobr" => {
                self.reconstruct_active_formatting_elements();
                if self.has_in_scope("nobr") {
                    self.call_adoption_agency(token);
                    self.reconstruct_active_formatting_elements();
                }
                self.insert_element(tag(token), Ns::Html);
                let current = self.current.unwrap_or(0);
                self.push_element_entry(current, tag(token));
            }
            "table" => {
                if !self.quirks {
                    self.close_p_in_button_scope();
                }
                self.insert_element(tag(token), Ns::Html);
                self.frameset_ok = false;
                self.mode = Mode::InTable;
            }
            "input" => {
                self.reconstruct_active_formatting_elements();
                self.append_element(tag(token), Ns::Html);
                if !is_hidden_input(tag(token)) {
                    self.frameset_ok = false;
                }
            }
            "param" | "track" | "source" => {
                self.append_element(tag(token), Ns::Html);
            }
            "image" => {
                tag_mut(token).name = "img".into();
                self.area_start_tag_in_body(token);
            }
            "button" => {
                if self.has_in_scope("button") {
                    self.generate_implied_end_tags();
                    self.pop_until_tag_name_popped("button");
                }
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
                self.frameset_ok = false;
            }
            "applet" | "object" | "marquee" => {
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
                self.insert_marker();
                self.frameset_ok = false;
            }
            "iframe" => {
                self.frameset_ok = false;
                self.switch_to_text_parsing(token, State::Rawtext);
            }
            "select" => {
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
                self.frameset_ok = false;
                self.mode = if matches!(self.mode, Mode::InTable | Mode::InCaption | Mode::InTableBody | Mode::InRow | Mode::InCell) { Mode::InSelectInTable } else { Mode::InSelect };
            }
            "option" | "optgroup" => {
                if self.current_tid() == Some("option") {
                    self.pop();
                }
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
            }
            "noembed" | "noframes" | "noscript" => self.switch_to_text_parsing(token, State::Rawtext),
            "frameset" => {
                if let Some(body) = self.try_peek_properly_nested_body() {
                    if self.frameset_ok {
                        self.dom.detach(body);
                        self.tmpl_count = 0;
                        self.shorten_to_length(1);
                        self.insert_element(tag(token), Ns::Html);
                        self.mode = Mode::InFrameset;
                    }
                }
            }
            "textarea" => {
                self.insert_element(tag(token), Ns::Html);
                self.skip_next_new_line = true;
                self.next_state = Some(State::Rcdata);
                self.original_mode = self.mode;
                self.frameset_ok = false;
                self.mode = Mode::Text;
            }
            "plaintext" => {
                self.close_p_in_button_scope();
                self.insert_element(tag(token), Ns::Html);
                self.next_state = Some(State::Plaintext);
            }
            "col" | "th" | "td" | "tr" | "head" | "frame" | "tbody" | "tfoot" | "thead" | "caption" | "colgroup" => {}
            _ => {
                self.reconstruct_active_formatting_elements();
                self.insert_element(tag(token), Ns::Html);
            }
        }
    }

    fn area_start_tag_in_body(&mut self, token: &mut Token) {
        self.reconstruct_active_formatting_elements();
        self.append_element(tag(token), Ns::Html);
        self.frameset_ok = false;
    }

    fn generic_end_tag_in_body(&mut self, token: &Token) {
        let name = tname(token);
        for index in (1..self.stack.len()).rev() {
            let element = self.stack[index];
            if self.dom.name(element) == name {
                let element_id = name.to_string();
                self.generate_implied_end_tags_with_exclusion(&element_id);
                if self.stack.len() > index {
                    self.shorten_to_length(index);
                }
                break;
            }
            if self.is_special_element(element) {
                break;
            }
        }
    }

    fn end_tag_in_body(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "a" | "b" | "i" | "s" | "u" | "em" | "tt" | "big" | "code" | "font" | "nobr" | "small" | "strike" | "strong" => self.call_adoption_agency(token),
            "p" => {
                if !self.has_in_button_scope("p") {
                    self.insert_fake_element("p");
                }
                self.close_p_element();
            }
            "dl" | "ul" | "ol" | "dir" | "div" | "nav" | "pre" | "main" | "menu" | "aside" | "button" | "center" | "figure" | "footer" | "header" | "hgroup" | "dialog" | "address" | "article"
            | "details" | "search" | "section" | "summary" | "listing" | "fieldset" | "blockquote" | "figcaption" => {
                if self.has_in_scope(&name) {
                    self.generate_implied_end_tags();
                    self.pop_until_tag_name_popped(&name);
                }
            }
            "li" => {
                if self.has_in_list_item_scope("li") {
                    self.generate_implied_end_tags_with_exclusion("li");
                    self.pop_until_tag_name_popped("li");
                }
            }
            "dd" | "dt" => {
                if self.has_in_scope(&name) {
                    self.generate_implied_end_tags_with_exclusion(&name);
                    self.pop_until_tag_name_popped(&name);
                }
            }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                if self.has_numbered_header_in_scope() {
                    self.generate_implied_end_tags();
                    self.pop_until_popped(NUMBERED_HEADERS);
                }
            }
            "br" => {
                self.reconstruct_active_formatting_elements();
                self.insert_fake_element("br");
                self.pop();
                self.frameset_ok = false;
            }
            "body" => {
                if self.has_in_scope("body") {
                    self.mode = Mode::AfterBody;
                    if let Some(body) = self.try_peek_properly_nested_body() {
                        if let Some(closing) = self.closing.clone() {
                            self.set_end_location(body, &closing);
                        }
                    }
                }
            }
            "html" => {
                if self.has_in_scope("body") {
                    self.mode = Mode::AfterBody;
                    self.end_tag_after_body(token);
                }
            }
            "form" => {
                let in_template = self.tmpl_count > 0;
                let form = self.form;
                if !in_template {
                    self.form = None;
                }
                if (form.is_some() || in_template) && self.has_in_scope("form") {
                    self.generate_implied_end_tags();
                    if in_template {
                        self.pop_until_tag_name_popped("form");
                    } else if let Some(form) = form {
                        self.remove(form);
                    }
                }
            }
            "applet" | "object" | "marquee" => {
                if self.has_in_scope(&name) {
                    self.generate_implied_end_tags();
                    self.pop_until_tag_name_popped(&name);
                    self.clear_to_last_marker();
                }
            }
            "template" => self.template_end_tag_in_head(),
            _ => self.generic_end_tag_in_body(token),
        }
    }

    fn eof_in_body(&mut self, token: &mut Token) {
        if !self.tmpl_modes.is_empty() {
            self.eof_in_template(token);
        } else {
            self.stop_parsing(token);
        }
    }

    fn end_tag_in_text(&mut self) {
        self.pop();
        self.mode = self.original_mode;
    }

    fn eof_in_text(&mut self, token: &mut Token) {
        self.pop();
        self.mode = self.original_mode;
        self.on_eof(token);
    }

    fn character_in_table(&mut self, token: &mut Token) {
        if self.current_tid().is_some_and(|tid| TABLE_STRUCTURE.contains(&tid)) {
            self.pending.clear();
            self.pending_non_whitespace = false;
            self.original_mode = self.mode;
            self.mode = Mode::InTableText;
            match token {
                Token::Chars(CharKind::Character, _) => self.character_in_table_text(token),
                Token::Chars(CharKind::Whitespace, _) => self.pending.push(token.clone()),
                _ => {}
            }
        } else {
            self.token_in_table(token);
        }
    }

    fn start_tag_in_table(&mut self, token: &mut Token) {
        match tname(token) {
            "td" | "th" | "tr" => {
                self.clear_back_to_table_context();
                self.insert_fake_element("tbody");
                self.mode = Mode::InTableBody;
                self.start_tag_in_table_body(token);
            }
            "style" | "script" | "template" => self.start_tag_in_head(token),
            "col" => {
                self.clear_back_to_table_context();
                self.insert_fake_element("colgroup");
                self.mode = Mode::InColumnGroup;
                self.start_tag_in_column_group(token);
            }
            "form" => {
                if self.form.is_none() && self.tmpl_count == 0 {
                    self.insert_element(tag(token), Ns::Html);
                    self.form = self.current;
                    self.pop();
                }
            }
            "table" => {
                if self.has_in_table_scope("table") {
                    self.pop_until_tag_name_popped("table");
                    self.reset_insertion_mode();
                    self.process_start_tag(token);
                }
            }
            "tbody" | "tfoot" | "thead" => {
                self.clear_back_to_table_context();
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InTableBody;
            }
            "input" => {
                if is_hidden_input(tag(token)) {
                    self.append_element(tag(token), Ns::Html);
                } else {
                    self.token_in_table(token);
                }
            }
            "caption" => {
                self.clear_back_to_table_context();
                self.insert_marker();
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InCaption;
            }
            "colgroup" => {
                self.clear_back_to_table_context();
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InColumnGroup;
            }
            _ => self.token_in_table(token),
        }
    }

    fn end_tag_in_table(&mut self, token: &mut Token) {
        match tname(token) {
            "table" => {
                if self.has_in_table_scope("table") {
                    self.pop_until_tag_name_popped("table");
                    self.reset_insertion_mode();
                }
            }
            "template" => self.template_end_tag_in_head(),
            "body" | "caption" | "col" | "colgroup" | "html" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr" => {}
            _ => self.token_in_table(token),
        }
    }

    fn token_in_table(&mut self, token: &mut Token) {
        let saved = self.foster_parenting;
        self.foster_parenting = true;
        self.mode_in_body(token);
        self.foster_parenting = saved;
    }

    fn character_in_table_text(&mut self, token: &Token) {
        self.pending.push(token.clone());
        self.pending_non_whitespace = true;
    }

    fn token_in_table_text(&mut self, token: &mut Token) {
        let pending = std::mem::take(&mut self.pending);
        if self.pending_non_whitespace {
            for mut chars in pending {
                self.token_in_table(&mut chars);
            }
        } else {
            for chars in pending {
                self.insert_token_characters(&chars);
            }
        }
        self.mode = self.original_mode;
        self.process_token(token);
    }

    fn start_tag_in_caption(&mut self, token: &mut Token) {
        if TABLE_VOID.contains(&tname(token)) {
            if self.has_in_table_scope("caption") {
                self.generate_implied_end_tags();
                self.pop_until_tag_name_popped("caption");
                self.clear_to_last_marker();
                self.mode = Mode::InTable;
                self.start_tag_in_table(token);
            }
        } else {
            self.start_tag_in_body(token);
        }
    }

    fn end_tag_in_caption(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "caption" | "table" => {
                if self.has_in_table_scope("caption") {
                    self.generate_implied_end_tags();
                    self.pop_until_tag_name_popped("caption");
                    self.clear_to_last_marker();
                    self.mode = Mode::InTable;
                    if name == "table" {
                        self.end_tag_in_table(token);
                    }
                }
            }
            "body" | "col" | "colgroup" | "html" | "tbody" | "td" | "tfoot" | "th" | "thead" | "tr" => {}
            _ => self.end_tag_in_body(token),
        }
    }

    fn start_tag_in_column_group(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "col" => {
                self.append_element(tag(token), Ns::Html);
            }
            "template" => self.start_tag_in_head(token),
            _ => self.token_in_column_group(token),
        }
    }

    fn end_tag_in_column_group(&mut self, token: &mut Token) {
        match tname(token) {
            "colgroup" => {
                if self.current_tid() == Some("colgroup") {
                    self.pop();
                    self.mode = Mode::InTable;
                }
            }
            "template" => self.template_end_tag_in_head(),
            "col" => {}
            _ => self.token_in_column_group(token),
        }
    }

    fn token_in_column_group(&mut self, token: &mut Token) {
        if self.current_tid() == Some("colgroup") {
            self.pop();
            self.mode = Mode::InTable;
            self.process_token(token);
        }
    }

    fn start_tag_in_table_body(&mut self, token: &mut Token) {
        match tname(token) {
            "tr" => {
                self.clear_back_to_table_body_context();
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InRow;
            }
            "th" | "td" => {
                self.clear_back_to_table_body_context();
                self.insert_fake_element("tr");
                self.mode = Mode::InRow;
                self.start_tag_in_row(token);
            }
            "caption" | "col" | "colgroup" | "tbody" | "tfoot" | "thead" => {
                if self.has_table_body_context_in_table_scope() {
                    self.clear_back_to_table_body_context();
                    self.pop();
                    self.mode = Mode::InTable;
                    self.start_tag_in_table(token);
                }
            }
            _ => self.start_tag_in_table(token),
        }
    }

    fn end_tag_in_table_body(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "tbody" | "tfoot" | "thead" => {
                if self.has_in_table_scope(&name) {
                    self.clear_back_to_table_body_context();
                    self.pop();
                    self.mode = Mode::InTable;
                }
            }
            "table" => {
                if self.has_table_body_context_in_table_scope() {
                    self.clear_back_to_table_body_context();
                    self.pop();
                    self.mode = Mode::InTable;
                    self.end_tag_in_table(token);
                }
            }
            "body" | "caption" | "col" | "colgroup" | "html" | "td" | "th" | "tr" => {}
            _ => self.end_tag_in_table(token),
        }
    }

    fn start_tag_in_row(&mut self, token: &mut Token) {
        match tname(token) {
            "th" | "td" => {
                self.clear_back_to_table_row_context();
                self.insert_element(tag(token), Ns::Html);
                self.mode = Mode::InCell;
                self.insert_marker();
            }
            "caption" | "col" | "colgroup" | "tbody" | "tfoot" | "thead" | "tr" => {
                if self.has_in_table_scope("tr") {
                    self.clear_back_to_table_row_context();
                    self.pop();
                    self.mode = Mode::InTableBody;
                    self.start_tag_in_table_body(token);
                }
            }
            _ => self.start_tag_in_table(token),
        }
    }

    fn end_tag_in_row(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "tr" => {
                if self.has_in_table_scope("tr") {
                    self.clear_back_to_table_row_context();
                    self.pop();
                    self.mode = Mode::InTableBody;
                }
            }
            "table" => {
                if self.has_in_table_scope("tr") {
                    self.clear_back_to_table_row_context();
                    self.pop();
                    self.mode = Mode::InTableBody;
                    self.end_tag_in_table_body(token);
                }
            }
            "tbody" | "tfoot" | "thead" => {
                if self.has_in_table_scope(&name) || self.has_in_table_scope("tr") {
                    self.clear_back_to_table_row_context();
                    self.pop();
                    self.mode = Mode::InTableBody;
                    self.end_tag_in_table_body(token);
                }
            }
            "body" | "caption" | "col" | "colgroup" | "html" | "td" | "th" => {}
            _ => self.end_tag_in_table(token),
        }
    }

    fn start_tag_in_cell(&mut self, token: &mut Token) {
        if TABLE_VOID.contains(&tname(token)) {
            if self.has_in_table_scope("td") || self.has_in_table_scope("th") {
                self.close_table_cell();
                self.start_tag_in_row(token);
            }
        } else {
            self.start_tag_in_body(token);
        }
    }

    fn end_tag_in_cell(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        match name.as_str() {
            "td" | "th" => {
                if self.has_in_table_scope(&name) {
                    self.generate_implied_end_tags();
                    self.pop_until_tag_name_popped(&name);
                    self.clear_to_last_marker();
                    self.mode = Mode::InRow;
                }
            }
            "table" | "tbody" | "tfoot" | "thead" | "tr" => {
                if self.has_in_table_scope(&name) {
                    self.close_table_cell();
                    self.end_tag_in_row(token);
                }
            }
            "body" | "caption" | "col" | "colgroup" | "html" => {}
            _ => self.end_tag_in_body(token),
        }
    }

    fn start_tag_in_select(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "option" => {
                if self.current_tid() == Some("option") {
                    self.pop();
                }
                self.insert_element(tag(token), Ns::Html);
            }
            "optgroup" => {
                if self.current_tid() == Some("option") {
                    self.pop();
                }
                if self.current_tid() == Some("optgroup") {
                    self.pop();
                }
                self.insert_element(tag(token), Ns::Html);
            }
            "hr" => {
                if self.current_tid() == Some("option") {
                    self.pop();
                }
                if self.current_tid() == Some("optgroup") {
                    self.pop();
                }
                self.append_element(tag(token), Ns::Html);
            }
            "input" | "keygen" | "textarea" | "select" => {
                if self.has_in_select_scope("select") {
                    self.pop_until_tag_name_popped("select");
                    self.reset_insertion_mode();
                    if tname(token) != "select" {
                        self.process_start_tag(token);
                    }
                }
            }
            "script" | "template" => self.start_tag_in_head(token),
            _ => {}
        }
    }

    fn end_tag_in_select(&mut self, token: &mut Token) {
        match tname(token) {
            "optgroup" => {
                if self.stack.len() > 1 && self.current_tid() == Some("option") && self.tid(self.stack.len() - 2) == "optgroup" {
                    self.pop();
                }
                if self.current_tid() == Some("optgroup") {
                    self.pop();
                }
            }
            "option" => {
                if self.current_tid() == Some("option") {
                    self.pop();
                }
            }
            "select" => {
                if self.has_in_select_scope("select") {
                    self.pop_until_tag_name_popped("select");
                    self.reset_insertion_mode();
                }
            }
            "template" => self.template_end_tag_in_head(),
            _ => {}
        }
    }

    fn start_tag_in_select_in_table(&mut self, token: &mut Token) {
        if matches!(tname(token), "caption" | "table" | "tbody" | "tfoot" | "thead" | "tr" | "td" | "th") {
            self.pop_until_tag_name_popped("select");
            self.reset_insertion_mode();
            self.process_start_tag(token);
        } else {
            self.start_tag_in_select(token);
        }
    }

    fn end_tag_in_select_in_table(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        if matches!(name.as_str(), "caption" | "table" | "tbody" | "tfoot" | "thead" | "tr" | "td" | "th") {
            if self.has_in_table_scope(&name) {
                self.pop_until_tag_name_popped("select");
                self.reset_insertion_mode();
                self.on_end_tag(token);
            }
        } else {
            self.end_tag_in_select(token);
        }
    }

    fn set_template_mode(&mut self, mode: Mode) {
        match self.tmpl_modes.first_mut() {
            Some(top) => *top = mode,
            None => self.tmpl_modes.push(mode),
        }
        self.mode = mode;
    }

    fn start_tag_in_template(&mut self, token: &mut Token) {
        match tname(token) {
            "base" | "basefont" | "bgsound" | "link" | "meta" | "noframes" | "script" | "style" | "template" | "title" => self.start_tag_in_head(token),
            "caption" | "colgroup" | "tbody" | "tfoot" | "thead" => {
                self.set_template_mode(Mode::InTable);
                self.start_tag_in_table(token);
            }
            "col" => {
                self.set_template_mode(Mode::InColumnGroup);
                self.start_tag_in_column_group(token);
            }
            "tr" => {
                self.set_template_mode(Mode::InTableBody);
                self.start_tag_in_table_body(token);
            }
            "td" | "th" => {
                self.set_template_mode(Mode::InRow);
                self.start_tag_in_row(token);
            }
            _ => {
                self.set_template_mode(Mode::InBody);
                self.start_tag_in_body(token);
            }
        }
    }

    fn end_tag_in_template(&mut self, token: &mut Token) {
        if tname(token) == "template" {
            self.template_end_tag_in_head();
        }
    }

    fn eof_in_template(&mut self, token: &mut Token) {
        if self.tmpl_count > 0 {
            self.pop_until_tag_name_popped("template");
            self.clear_to_last_marker();
            if !self.tmpl_modes.is_empty() {
                self.tmpl_modes.remove(0);
            }
            self.reset_insertion_mode();
            self.on_eof(token);
        } else {
            self.stop_parsing(token);
        }
    }

    fn start_tag_after_body(&mut self, token: &mut Token) {
        if tname(token) == "html" {
            self.start_tag_in_body(token);
        } else {
            self.token_after_body(token);
        }
    }

    fn end_tag_after_body(&mut self, token: &mut Token) {
        if tname(token) == "html" {
            self.mode = Mode::AfterAfterBody;
            if self.stack.first().is_some_and(|&html| self.dom.name(html) == "html") {
                if let Some(closing) = self.closing.clone() {
                    let html = self.stack[0];
                    self.set_end_location(html, &closing);
                    if let Some(&body) = self.stack.get(1) {
                        if !self.dom.nodes[body].loc.as_ref().is_some_and(|loc| loc.end_tag) {
                            self.set_end_location(body, &closing);
                        }
                    }
                }
            }
        } else {
            self.token_after_body(token);
        }
    }

    fn token_after_body(&mut self, token: &mut Token) {
        self.mode = Mode::InBody;
        self.mode_in_body(token);
    }

    fn start_tag_in_frameset(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "frameset" => self.insert_element(tag(token), Ns::Html),
            "frame" => {
                self.append_element(tag(token), Ns::Html);
            }
            "noframes" => self.start_tag_in_head(token),
            _ => {}
        }
    }

    fn end_tag_in_frameset(&mut self, token: &mut Token) {
        if tname(token) == "frameset" && !self.is_root_html_current() {
            self.pop();
            if self.current_tid() != Some("frameset") {
                self.mode = Mode::AfterFrameset;
            }
        }
    }

    fn start_tag_after_frameset(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "noframes" => self.start_tag_in_head(token),
            _ => {}
        }
    }

    fn end_tag_after_frameset(&mut self, token: &mut Token) {
        if tname(token) == "html" {
            self.mode = Mode::AfterAfterFrameset;
        }
    }

    fn start_tag_after_after_body(&mut self, token: &mut Token) {
        if tname(token) == "html" {
            self.start_tag_in_body(token);
        } else {
            self.token_after_after_body(token);
        }
    }

    fn token_after_after_body(&mut self, token: &mut Token) {
        self.mode = Mode::InBody;
        self.mode_in_body(token);
    }

    fn start_tag_after_after_frameset(&mut self, token: &mut Token) {
        match tname(token) {
            "html" => self.start_tag_in_body(token),
            "noframes" => self.start_tag_in_head(token),
            _ => {}
        }
    }

    fn character_in_foreign_content(&mut self, token: &Token) {
        self.insert_token_characters(token);
        self.frameset_ok = false;
    }

    fn pop_until_html_or_integration_point(&mut self) {
        while let Some(current) = self.current {
            if self.dom.ns(current) == Some(Ns::Html) || current == 0 || self.is_integration_point(current, None) {
                break;
            }
            self.pop();
        }
    }

    fn start_tag_in_foreign_content(&mut self, token: &mut Token) {
        let tag = tag(token);
        let exits = EXITS_FOREIGN.contains(&tag.name.as_str()) || (tag.name == "font" && tag.attrs.iter().any(|attr| matches!(attr.name.as_str(), "color" | "size" | "face")));
        if exits {
            self.pop_until_html_or_integration_point();
            self.start_tag_outside_foreign_content(token);
            return;
        }
        let ns = self.current.and_then(|node| self.dom.ns(node)).unwrap_or(Ns::Html);
        let tag = tag_mut(token);
        match ns {
            Ns::MathMl => adjust_mathml_attrs(tag),
            Ns::Svg => {
                if let Some(adjusted) = SVG_TAGS.iter().find(|name| name.to_lowercase() == tag.name) {
                    tag.name = (*adjusted).to_string();
                }
                adjust_svg_attrs(tag);
            }
            Ns::Html => {}
        }
        adjust_xml_attrs(tag);
        if tag.self_closing {
            self.append_element(tag, ns);
        } else {
            self.insert_element(tag, ns);
        }
    }

    fn end_tag_in_foreign_content(&mut self, token: &mut Token) {
        let name = tname(token).to_string();
        if name == "p" || name == "br" {
            self.pop_until_html_or_integration_point();
            self.end_tag_outside_foreign_content(token);
            return;
        }
        for index in (1..self.stack.len()).rev() {
            let element = self.stack[index];
            if self.dom.ns(element) == Some(Ns::Html) {
                self.end_tag_outside_foreign_content(token);
                break;
            }
            let element_name = self.dom.name(element).to_string();
            if element_name.to_lowercase() == name {
                tag_mut(token).name = element_name.clone();
                if let Some(closing) = self.closing.as_mut() {
                    closing.name = element_name;
                }
                self.shorten_to_length(index);
                break;
            }
        }
    }
}

fn is_hidden_input(tag: &Tag) -> bool {
    tag.attr("type").is_some_and(|value| value.to_lowercase() == "hidden")
}

fn adjust_mathml_attrs(tag: &mut Tag) {
    if let Some(attr) = tag.attrs.iter_mut().find(|attr| attr.name == "definitionurl") {
        attr.name = "definitionURL".into();
    }
}

fn adjust_svg_attrs(tag: &mut Tag) {
    for attr in &mut tag.attrs {
        if let Some(adjusted) = SVG_ATTRS.iter().find(|name| name.to_lowercase() == attr.name) {
            attr.name = (*adjusted).to_string();
        }
    }
}

fn adjust_xml_attrs(tag: &mut Tag) {
    for attr in &mut tag.attrs {
        if let Some((_, local)) = XML_ATTRS.iter().find(|(written, _)| *written == attr.name) {
            attr.name = (*local).to_string();
        }
    }
}
