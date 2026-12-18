use std::collections::HashSet;
use std::path::{Path, PathBuf};

use anyhow::Result;
use serde_json::{json, Map, Value};

use crate::config;
use crate::plugin_market::Opts;
use crate::agent_import::{MAX_FILE_BYTES, MAX_SKILL_BYTES};

const CROSS: &str = "\u{2718}";
const TICK: &str = "\u{2714}";
const WARN: &str = "\u{26a0}";
const INFO: &str = "\u{2139}";
const POINTER: &str = "\u{276f}";

const PLUGIN_FIELDS: &[&str] = &[
    "$schema", "name", "displayName", "version", "description", "author", "homepage", "repository", "license",
    "keywords", "defaultEnabled", "dependencies", "optionalDependencies", "engines", "metadata", "commands", "agents", "skills", "hooks",
    "mcpServers", "outputStyles", "lspServers", "userConfig", "channels", "settings", "icon", "monitors",
    "themes", "types", "experimental", "binaries", "capabilities", "privacyPolicyUrl", "network",
    "privacy_policy", "privacyPolicy", "supportUrl", "support", "bugs", "termsOfServiceUrl", "terms_of_service",
    "documentationUrl", "docs", "screenshots", "classification",
];

pub fn json_error(text: &str, _error: &serde_json::Error) -> String {
    format!("JSON Parse error: {}", JscJson::new(text).run().err().unwrap_or_else(|| "Unexpected EOF".into()))
}

struct JscJson<'a> {
    bytes: &'a [u8],
    at: usize,
}

impl<'a> JscJson<'a> {
    fn new(text: &'a str) -> Self {
        JscJson { bytes: text.as_bytes(), at: 0 }
    }

    fn run(mut self) -> std::result::Result<(), String> {
        self.skip();
        self.value()?;
        self.skip();
        if self.at < self.bytes.len() {
            return Err("Unable to parse JSON string".into());
        }
        Ok(())
    }

    fn skip(&mut self) {
        while self.at < self.bytes.len() && matches!(self.bytes[self.at], b' ' | b'\t' | b'\n' | b'\r') {
            self.at += 1;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.at).copied()
    }

    fn unexpected(&self) -> String {
        match self.peek() {
            None => "Unexpected EOF".into(),
            Some(byte) if byte.is_ascii_alphabetic() => {
                let end = self.bytes[self.at..].iter().position(|b| !b.is_ascii_alphanumeric()).map_or(self.bytes.len(), |n| self.at + n);
                format!("Unrecognized token '{}'", String::from_utf8_lossy(&self.bytes[self.at..end]))
            }
            Some(_) => {
                let ch = std::str::from_utf8(&self.bytes[self.at..]).ok().and_then(|rest| rest.chars().next()).unwrap_or('?');
                format!("Unrecognized token '{ch}'")
            }
        }
    }

    fn value(&mut self) -> std::result::Result<(), String> {
        match self.peek() {
            None => Err("Unexpected EOF".into()),
            Some(b'{') => self.object(),
            Some(b'[') => self.array(),
            Some(b'"') => self.string(),
            Some(b'\'') => Err("Single quotes (') are not allowed in JSON".into()),
            Some(b'-' | b'0'..=b'9') => self.number(),
            Some(byte) if byte.is_ascii_alphabetic() || byte == b'_' || byte == b'$' => {
                let end = self.bytes[self.at..]
                    .iter()
                    .position(|b| !(b.is_ascii_alphanumeric() || *b == b'_' || *b == b'$'))
                    .map_or(self.bytes.len(), |n| self.at + n);
                let word = String::from_utf8_lossy(&self.bytes[self.at..end]).into_owned();
                if matches!(word.as_str(), "true" | "false" | "null") {
                    self.at = end;
                    Ok(())
                } else {
                    Err(format!("Unexpected identifier \"{word}\""))
                }
            }
            Some(_) => Err(self.unexpected()),
        }
    }

    fn number(&mut self) -> std::result::Result<(), String> {
        let start = self.at;
        if self.peek() == Some(b'-') {
            self.at += 1;
        }
        match self.peek() {
            Some(b'0') => self.at += 1,
            Some(b'1'..=b'9') => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.at += 1;
                }
            }
            _ => {
                self.at = start;
                return Err(self.unexpected());
            }
        }
        if self.peek() == Some(b'.') {
            self.at += 1;
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.at += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.at += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.at += 1;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.at += 1;
            }
        }
        Ok(())
    }

    fn string(&mut self) -> std::result::Result<(), String> {
        self.at += 1;
        loop {
            match self.peek() {
                None => return Err("Unterminated string".into()),
                Some(b'"') => {
                    self.at += 1;
                    return Ok(());
                }
                Some(b'\\') => self.at += 2,
                Some(_) => self.at += 1,
            }
        }
    }

    fn array(&mut self) -> std::result::Result<(), String> {
        self.at += 1;
        self.skip();
        if self.peek() == Some(b']') {
            self.at += 1;
            return Ok(());
        }
        loop {
            self.skip();
            self.value()?;
            self.skip();
            match self.peek() {
                Some(b',') => {
                    self.at += 1;
                    self.skip();
                    if self.peek() == Some(b']') {
                        return Err("Unexpected comma at the end of array expression".into());
                    }
                }
                Some(b']') => {
                    self.at += 1;
                    return Ok(());
                }
                _ => return Err("Expected ']'".into()),
            }
        }
    }

    fn object(&mut self) -> std::result::Result<(), String> {
        self.at += 1;
        self.skip();
        if self.peek() == Some(b'}') {
            self.at += 1;
            return Ok(());
        }
        let mut first = true;
        loop {
            self.skip();
            match self.peek() {
                Some(b'"') => self.string()?,
                Some(b'\'') => return Err("Single quotes (') are not allowed in JSON".into()),
                _ if first => return Err("Expected '}'".into()),
                _ => return Err("Property name must be a string literal".into()),
            }
            first = false;
            self.skip();
            match self.peek() {
                Some(b':') => self.at += 1,
                None => return Err("Expected ':' before value in object property definition".into()),
                Some(_) => return Err("Expected ':' before value in object property definition".into()),
            }
            self.skip();
            self.value()?;
            self.skip();
            match self.peek() {
                Some(b',') => self.at += 1,
                Some(b'}') => {
                    self.at += 1;
                    return Ok(());
                }
                None => return Err("Expected '}'".into()),
                Some(_) => return Err("Expected '}'".into()),
            }
        }
    }
}

#[derive(Clone, Debug)]
struct Issue {
    path: String,
    message: String,
    code: Option<String>,
}

impl Issue {
    fn new(path: impl Into<String>, message: impl Into<String>) -> Issue {
        Issue { path: path.into(), message: message.into(), code: None }
    }

    fn json(&self) -> Value {
        json!({"path": self.path, "message": self.message, "code": self.code})
    }
}

struct Report {
    file: PathBuf,
    kind: &'static str,
    errors: Vec<Issue>,
    warnings: Vec<Issue>,
    notes: Vec<String>,
    manifest: Option<Value>,
}

pub(crate) const PLUGIN_AGENT_DEPRECATED: &str = "A plugin's `agent` setting is deprecated and will stop applying in a future release.";
pub(crate) const SUBAGENT_STATUS_LINE_DEPRECATED: &str = "subagentStatusLine is deprecated in favor of mods and will stop working in a future release";

fn deprecated_setting_notes(settings: Option<&Value>) -> Vec<String> {
    let Some(settings) = settings.and_then(Value::as_object) else { return Vec::new() };
    let mut notes = Vec::new();
    if settings.contains_key("agent") {
        notes.push(format!("agent: {PLUGIN_AGENT_DEPRECATED} Tell people to set `agent` in their own settings or pass --agent."));
    }
    if settings.contains_key("subagentStatusLine") {
        notes.push(format!("{SUBAGENT_STATUS_LINE_DEPRECATED}."));
    }
    notes
}

struct Finding {
    code: &'static str,
    title: &'static str,
    blocking: bool,
    severity: &'static str,
    file: String,
    field: &'static str,
    message: String,
    fix: Option<String>,
}

fn finding(code: &'static str, title: &'static str, blocking: bool, file: &str, field: &'static str, message: &str, fix: Option<&str>) -> Finding {
    Finding { code, title, blocking, severity: if blocking { "error" } else { "warning" }, file: file.to_string(), field, message: message.to_string(), fix: fix.map(str::to_string) }
}

fn readme_missing() -> Finding {
    finding(
        "README_MISSING", "README missing", true, "README.md", "",
        "This plugin has no README.md. People who install it and the directory's automated review read the README to learn what it does; the first line of a README in the plugin folder also stands in as the listing summary when plugin.json has no description.",
        Some("Add a README.md to the plugin folder describing what the plugin does, how to use it, and any setup it needs, in at least 40 words. A README at the repository root also counts for a plugin in a sub-folder."),
    )
}

fn readme_trivial(file: &str, message: &str, fix: &str) -> Finding {
    finding("README_TRIVIAL", "README too short or couldn\u{2019}t be read", true, file, "", message, Some(fix))
}

fn license_missing() -> Finding {
    finding(
        "LICENSE_MISSING", "License missing", true, "LICENSE", "",
        "This plugin has no LICENSE file and plugin.json has no `license`. The directory requires one of them.",
        Some("Add a LICENSE file to the plugin folder, or set `license` (an SPDX id) in plugin.json. A LICENSE at the repository root also counts for a plugin in a sub-folder."),
    )
}

fn icon_missing() -> Finding {
    finding(
        "ICON_MISSING", "No icon", false, ".claude-plugin/plugin.json", "icon",
        "No icon found in the plugin. The validator looked for `icon` in plugin.json and for a file at .claude-plugin/icon.png or .svg, assets/icon.png or .svg, or a similar path.",
        Some("Add a square PNG to the plugin folder at .claude-plugin/icon.png, or set `icon` in plugin.json to the path of a square PNG or JPEG in the plugin: 512 to 2048 px on each side, under 2 MB. SVG and WebP are not accepted. That file may become the listing icon only once: the first time the plugin is saved or submitted in the developer portal. Adding or changing it later does not change the icon."),
    )
}

fn manifest_not_found() -> Finding {
    Finding {
        severity: "info",
        ..finding(
            "MANIFEST_NOT_FOUND", "", false, MANIFEST_FILE, "file",
            "No .claude-plugin/plugin.json. This folder holds a skills tree (skills/<name>/SKILL.md), which Claude Code loads without a manifest, so the directory accepts it as a plugin; anything else in it (agents/, commands/, hooks/, \u{2026}) is validated and loads with it.",
            Some("Add .claude-plugin/plugin.json to choose the plugin's name, description and version yourself."),
        )
    }
}

fn manifest_bom_finding() -> Finding {
    finding(
        "MANIFEST_INVALID_JSON", "", true, MANIFEST_FILE, "json",
        "Invalid JSON syntax: JSON Parse error: Unrecognized token (UTF-8 BOM at start of file)",
        Some("Re-save the file as UTF-8 without a byte-order mark (BOM); the JSON itself may be fine."),
    )
}

fn starts_with_bom(file: &Path) -> bool {
    use std::io::Read;
    let mut head = [0u8; 3];
    std::fs::File::open(file).and_then(|mut opened| opened.read_exact(&mut head)).is_ok() && head == [0xEF, 0xBB, 0xBF]
}

const NAME_RULES: &str = "MANIFEST_NAME_FORMAT, MANIFEST_NAME_NOT_KEBAB and IDENTIFIER_NON_ASCII";

/// The note on the name a plugin folder with no plugin.json is listed under:
/// the folder's own name below a repository root, else a name this command
/// cannot know.
fn unnamed_folder_note(folder: &Path, directory: &mut Directory) {
    let name = folder.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    match repository_root(folder) {
        None => {
            directory.incomplete = true;
            let draws: Vec<&str> = [
                (!kebab(&name), "MANIFEST_NAME_NOT_KEBAB"),
                (name.chars().any(|ch| !(' '..='~').contains(&ch)), "IDENTIFIER_NON_ASCII"),
            ]
            .into_iter()
            .filter_map(|(drawn, code)| drawn.then_some(code))
            .collect();
            let outcome = if draws.is_empty() { "none of them would apply.".to_string() } else { format!("it would draw: {}.", draws.join(", ")) };
            directory.notes.push(format!(
                "No repository root was found for this folder (the search looks for a .git folder or file in it and in up to 32 parents, and stops at a .git of any other kind), so the name the directory would list it under is not known. The directory's rules for that name ({NAME_RULES}) were not checked. Submitted as a sub-folder under its present name, {}, {outcome}",
                quoted(&name)
            ));
        }
        Some(root) if root == folder => {
            directory.incomplete = true;
            directory.notes.push(format!(
                "This folder holds a .git entry, so it is its own repository root, and the directory lists it under the repository's name, which this command cannot know. The directory's rules for that name ({NAME_RULES}) were not checked."
            ));
        }
        Some(_) => directory.notes.push(format!(
            "Because this folder is below a repository root, the directory lists it under the last part of its path, {}. To change the name, rename the folder or add .claude-plugin/plugin.json with a \"name\".",
            quoted(&name)
        )),
    }
}

fn icon_invalid(path: String) -> Finding {
    Finding {
        file: path,
        ..finding(
            "ICON_INVALID", "Icon can\u{2019}t be used", false, "", "",
            "Icon file is not a usable SVG/PNG (unrecognised format, or an SVG with script, event handlers, foreignObject, animation, style or non-fragment references).",
            None,
        )
    }
}

fn kebab(name: &str) -> bool {
    regex::Regex::new(r"^[a-z0-9]+(-[a-z0-9]+)*$").expect("valid regex").is_match(name)
}

fn kind_of(value: Option<&Value>) -> &'static str {
    match value {
        None => "undefined",
        Some(Value::Null) => "null",
        Some(Value::Bool(_)) => "boolean",
        Some(Value::Number(_)) => "number",
        Some(Value::String(_)) => "string",
        Some(Value::Array(_)) => "array",
        Some(Value::Object(_)) => "object",
    }
}

fn check_requirements(value: &Value, prefix: &str, errors: &mut Vec<Issue>, warnings: &mut Vec<Issue>) {
    if let Some(engines) = value.get("engines") {
        if !engines.is_object() {
            warnings.push(Issue::new(format!("{prefix}engines"), format!("'engines' must be an object such as {{ \"claude-code\": \">=2.1.0\" }}; got {}. It will be ignored at load time.", kind_of(Some(engines)))));
        } else if let Some(range) = engines.get("claude-code") {
            if crate::plugin_market::engines::check(range).is_none() {
                let stated = range.as_str().map(|s| format!("\"{}\"", crate::plugin_market::display_text(s, 100))).unwrap_or_else(|| kind_of(Some(range)).into());
                errors.push(Issue::new(format!("{prefix}engines.claude-code"), format!("Must be a version range such as \">=2.1.0\"; got {stated}. It will be ignored at load time.")));
            }
        }
    }
    let Some(optional) = value.get("optionalDependencies") else { return };
    let path = format!("{prefix}optionalDependencies");
    let Some(entries) = optional.as_array() else {
        warnings.push(Issue::new(path, format!("'optionalDependencies' must be a list of plugin names; got {}. It will be ignored at load time.", kind_of(Some(optional)))));
        return;
    };
    for (index, entry) in entries.iter().enumerate() {
        let field = format!("{path}[{index}]");
        let Some(name) = crate::plugin_market::dependency_name(entry) else {
            warnings.push(Issue::new(field, "Must be \"name\", \"name@marketplace\", or an object with a name. It will be ignored at load time."));
            continue;
        };
        if value["dependencies"].as_array().is_some_and(|deps| deps.iter().filter_map(crate::plugin_market::dependency_name).any(|n| n == name)) {
            warnings.push(Issue::new(field, format!("\"{name}\" is also in 'dependencies', so it is required. List it once.")));
        } else if !prefix.is_empty() && entry.get("version").is_some() {
            warnings.push(Issue::new(format!("{field}.version"), "A version range is read only from the plugin's own plugin.json. It will be ignored here."));
        }
    }
}

#[derive(Clone, Copy)]
enum NameCheck<'a> {
    Off,
    Alone,
    Entry(&'a str),
}

const OWN_PLUGIN_HINT: &str = "If this is one of Anthropic's own plugins, validate the marketplace that lists it.";

fn fold_confusables(text: &str) -> String {
    const TABLE: &[(char, char)] = &[
        ('\u{0430}','a'),('\u{0435}','e'),('\u{043E}','o'),('\u{0440}','p'),('\u{0441}','c'),('\u{0443}','y'),('\u{0445}','x'),('\u{043A}','k'),('\u{0456}','i'),('\u{0458}','j'),('\u{0455}','s'),('\u{0501}','d'),('\u{051B}','q'),('\u{051D}','w'),('\u{04BB}','h'),('\u{04CF}','l'),('\u{0412}','b'),('\u{041C}','m'),('\u{041D}','h'),('\u{0422}','t'),
        ('\u{03B1}','a'),('\u{03B5}','e'),('\u{03B9}','i'),('\u{03BA}','k'),('\u{03BD}','v'),('\u{03BF}','o'),('\u{03C1}','p'),('\u{03C4}','t'),('\u{03C5}','u'),('\u{03C7}','x'),('\u{03F3}','j'),('\u{0392}','b'),('\u{0396}','z'),('\u{0397}','h'),('\u{039C}','m'),('\u{039D}','n'),('\u{03A5}','y'),
        ('\u{1D00}','a'),('\u{0299}','b'),('\u{1D04}','c'),('\u{1D05}','d'),('\u{1D07}','e'),('\u{A730}','f'),('\u{0262}','g'),('\u{029C}','h'),('\u{026A}','i'),('\u{1D0A}','j'),('\u{1D0B}','k'),('\u{029F}','l'),('\u{1D0D}','m'),('\u{0274}','n'),('\u{1D0F}','o'),('\u{1D18}','p'),('\u{0280}','r'),('\u{A731}','s'),('\u{1D1B}','t'),('\u{1D1C}','u'),('\u{1D20}','v'),('\u{1D21}','w'),('\u{028F}','y'),('\u{1D22}','z'),
        ('\u{0251}','a'),('\u{0261}','g'),('\u{0131}','i'),('\u{0475}','v'),('\u{0442}','t'),('\u{043C}','m'),
        ('\u{AB70}','d'),('\u{AB71}','r'),('\u{AB72}','t'),('\u{AB79}','y'),('\u{AB7A}','a'),('\u{AB7B}','j'),('\u{AB7C}','e'),('\u{AB83}','w'),('\u{AB87}','m'),('\u{AB8B}','h'),('\u{AB90}','g'),('\u{AB92}','h'),('\u{AB93}','z'),('\u{AB9C}','u'),('\u{AB9F}','b'),('\u{ABA2}','r'),('\u{ABA4}','w'),('\u{ABA9}','v'),('\u{ABAA}','s'),('\u{ABAE}','l'),('\u{ABAF}','c'),('\u{ABB2}','p'),('\u{ABB6}','k'),('\u{ABB7}','d'),('\u{13FC}','b'),
        ('\u{A4D0}','b'),('\u{A4D1}','p'),('\u{A4D3}','d'),('\u{A4D4}','t'),('\u{A4D6}','g'),('\u{A4D7}','k'),('\u{A4D9}','j'),('\u{A4DA}','c'),('\u{A4DC}','z'),('\u{A4DD}','f'),('\u{A4DF}','m'),('\u{A4E0}','n'),('\u{A4E1}','l'),('\u{A4E2}','s'),('\u{A4E3}','r'),('\u{A4E6}','v'),('\u{A4E7}','h'),('\u{A4EA}','w'),('\u{A4EB}','x'),('\u{A4EC}','y'),('\u{A4EE}','a'),('\u{A4F0}','e'),('\u{A4F2}','i'),('\u{A4F3}','o'),('\u{A4F4}','u'),
        ('\u{0566}','q'),('\u{0570}','h'),('\u{0578}','n'),('\u{057D}','u'),('\u{0581}','g'),('\u{0585}','o'),('\u{03F2}','c'),('\u{2CA5}','c'),('\u{0269}','i'),('\u{2C81}','a'),('\u{2C83}','b'),('\u{2C89}','e'),('\u{2C8F}','h'),('\u{2C93}','i'),('\u{2C95}','k'),('\u{2C99}','m'),('\u{2C9B}','n'),('\u{2C9F}','o'),('\u{2CA3}','p'),('\u{2CA7}','t'),('\u{2CA9}','y'),('\u{2CAD}','x'),('\u{2C8D}','z'),
    ];
    let map = |c: char| -> char {
        if let Some((_, to)) = TABLE.iter().find(|(from, _)| *from == c) { return *to; }
        TABLE.iter().find(|(from, _)| {
            let mut upper = from.to_uppercase();
            let (Some(u), None) = (upper.next(), upper.next()) else { return false };
            u == c && u != *from && !u.is_ascii_alphabetic()
        }).map_or(c, |(_, to)| *to)
    };
    let mapped: String = text.chars().map(map).collect();
    let marks = regex::Regex::new(r"\p{M}+").expect("valid regex");
    let stripped = marks.replace_all(&crate::unicode_norm::nfkd(&mapped), "").into_owned();
    crate::unicode_norm::nfkc(&stripped).chars().map(map).collect()
}

pub(crate) fn reserved_plugin_name(name: &str) -> Option<(bool, String)> {
    let unprintable = name.chars().any(|c| !(' '..='~').contains(&c));
    let read = if unprintable { fold_confusables(name) } else { name.to_string() }.to_lowercase();
    let shown = if unprintable { format!("\"{name}\" (read as \"{read}\")") } else { format!("\"{name}\"") };
    let segments: Vec<&str> = read.split(|c: char| !c.is_ascii_alphanumeric()).filter(|part| !part.is_empty()).collect();
    const LEADS: [&str; 4] = ["claude", "anthropic", "anthropics", "ccplugin"];
    const WHOLE: [&str; 5] = ["claude", "anthropic", "anthropics", "claudecode", "claudemods"];
    let longest = 10;
    let mut joined = String::new();
    let mut passes = false;
    for (index, segment) in segments.iter().enumerate() {
        joined.push_str(segment);
        let whole = index == segments.len() - 1;
        if (if whole { WHOLE.as_slice() } else { LEADS.as_slice() }).contains(&joined.as_str()) {
            passes = true;
            break;
        }
        if joined.len() > longest { break; }
    }
    let official = regex::Regex::new(r"(?i)official[^a-z0-9]*(anthropic|claude)|(?:anthropic|claude)[^a-z0-9]*official").expect("valid regex");
    if passes || official.is_match(&read) || official.is_match(&segments.concat()) {
        return Some((true, format!(
            "Plugin name {shown} is reserved: it passes as one of Anthropic's own. A third party's plugin name cannot start with \"claude-\", \"anthropic-\", \"anthropics-\", or \"cc-plugin-\", be \"claude\", \"anthropic\", \"anthropics\", \"claude-code\", or \"claude-mods\", or put \"official\" beside \"claude\" or \"anthropic\". Name it for what it does."
        )));
    }
    segments.iter().any(|segment| ["claude", "anthropic", "anthropics"].contains(segment))
        .then(|| (false, format!("Plugin name {shown} reads as one of Anthropic's own. Name it for what it does.")))
}

fn check_network(config: &Value, path: &str, remote: bool, warnings: &mut Vec<Issue>) {
    use crate::mods::register_judging::{valid_declared_host, HOST_LIST_LIMIT};
    let Some(network) = config.get("network") else { return };
    if remote {
        warnings.push(Issue::new(path, "'network' is read on stdio servers only; a remote server's host is read from its url. It will be ignored at load time."));
        return;
    }
    let Some(hosts) = network.get("hosts").and_then(Value::as_array) else {
        warnings.push(Issue::new(path, r#"'network' must be an object with a list of hosts, such as { "hosts": ["api.example.com"] }. It will be ignored at load time."#));
        return;
    };
    if hosts.len() > HOST_LIST_LIMIT {
        warnings.push(Issue::new(format!("{path}.hosts"), format!("Only the first {HOST_LIST_LIMIT} entries are read. The rest will be ignored at load time.")));
    }
    for (index, host) in hosts.iter().take(HOST_LIST_LIMIT).enumerate() {
        if !host.as_str().is_some_and(valid_declared_host) {
            warnings.push(Issue::new(format!("{path}.hosts[{index}]"), r#"Must be a host as sandbox.network.allowedDomains takes it, in plain ASCII and its usual spelling, with no scheme or path: "api.example.com", "*.example.com", "10.0.0.1", "[::1]" or "localhost", each with an optional ":port". It will be ignored at load time."#));
        }
    }
}

fn check_plugin(value: &Value, errors: &mut Vec<Issue>, warnings: &mut Vec<Issue>) -> bool {
    check_plugin_named(value, errors, warnings, NameCheck::Off)
}

fn check_plugin_named(value: &Value, errors: &mut Vec<Issue>, warnings: &mut Vec<Issue>, names: NameCheck) -> bool {
    let Some(object) = value.as_object() else {
        errors.push(Issue::new("root", "manifest must be an object"));
        return false;
    };
    let before = errors.len();
    match object.get("name") {
        Some(Value::String(name)) if name.is_empty() => errors.push(Issue::new("name", "Plugin name cannot be empty")),
        Some(Value::String(name)) if name.contains(' ') => {
            errors.push(Issue::new("name", "Plugin name cannot contain spaces. Use kebab-case (e.g., \"my-plugin\")"))
        }
        Some(Value::String(_)) => {}
        other => errors.push(Issue::new("name", format!("Invalid input: expected string, received {}", kind_of(other)))),
    }
    for field in ["version", "description", "repository", "license", "displayName"] {
        if let Some(value) = object.get(field) {
            if !value.is_string() {
                errors.push(Issue::new(field, format!("Invalid input: expected string, received {}", kind_of(Some(value)))));
            }
        }
    }
    if let Some(dependencies) = object.get("dependencies") {
        match dependencies.as_array() {
            Some(entries) => {
                for (index, entry) in entries.iter().enumerate() {
                    if !entry.is_string() {
                        errors.push(Issue::new(format!("dependencies.{index}"), format!("Invalid input: expected string, received {}", kind_of(Some(entry)))));
                    }
                }
            }
            None => errors.push(Issue::new("dependencies", format!("Invalid input: expected array, received {}", kind_of(Some(dependencies))))),
        }
    }
    check_requirements(value, "", errors, warnings);
    check_network(value, "network", false, warnings);
    if let Some(author) = object.get("author") {
        match author.as_object() {
            Some(author) => match author.get("name") {
                Some(Value::String(name)) if name.is_empty() => errors.push(Issue::new("author.name", "Author name cannot be empty")),
                Some(Value::String(_)) => {}
                other => errors.push(Issue::new("author.name", format!("Invalid input: expected string, received {}", kind_of(other)))),
            },
            None => errors.push(Issue::new("author", format!("Invalid input: expected object, received {}", kind_of(Some(author))))),
        }
    }
    for key in object.keys() {
        if !PLUGIN_FIELDS.contains(&key.as_str()) {
            warnings.push(Issue::new(key.clone(), format!("Unknown field '{key}'. Claude Code ignores it at load time.")));
        }
    }
    if errors.len() > before {
        return false;
    }
    let name = object["name"].as_str().unwrap_or("");
    if !kebab(name) {
        let unloadable = regex::Regex::new(r"[@:\s/\\\p{Cc}\p{Cf}\p{Co}\p{Cn}\x{2028}\x{2029}\p{Default_Ignorable_Code_Point}\x{2800}]").expect("valid regex");
        let listable = regex::Regex::new(r"^[A-Za-z0-9][-A-Za-z0-9._]*$").expect("valid regex");
        let accepts = if unloadable.is_match(name) {
            "Claude Code refuses a plugin with this name when it is loaded by path (such as --plugin-dir), and cannot install it from a marketplace that lists it under this name. The"
        } else if !listable.is_match(name) {
            "Claude Code cannot install it from a marketplace that lists it under this name, and the"
        } else {
            "Claude Code accepts it, but the"
        };
        warnings.push(Issue::new(
            "name",
            format!("Plugin name \"{name}\" is not kebab-case. {accepts} Claude.ai marketplace sync requires kebab-case (lowercase letters, digits, and hyphens only, e.g., \"my-plugin\")."),
        ));
    }
    let reserved = match names {
        NameCheck::Off => None,
        NameCheck::Alone => reserved_plugin_name(name).map(|(error, message)| (error, format!("{message} {OWN_PLUGIN_HINT}"))),
        NameCheck::Entry(listed) if listed != name => reserved_plugin_name(name),
        NameCheck::Entry(_) => None,
    };
    if let Some((error, message)) = reserved {
        (if error { &mut *errors } else { &mut *warnings }).push(Issue::new("name", message));
    }
    if object.get("version").and_then(Value::as_str).is_none_or(str::is_empty) {
        warnings.push(Issue::new("version", "No version specified. Consider adding a version following semver (e.g., \"1.0.0\")"));
    }
    if object.get("description").and_then(Value::as_str).is_none_or(str::is_empty) {
        warnings.push(Issue::new("description", "No description provided. Adding a description helps users understand what your plugin does"));
    }
    if object.get("author").is_none() {
        warnings.push(Issue::new("author", "No author information provided. Consider adding author details for plugin attribution"));
    }
    true
}

const MAX_COMPONENT_FILES: usize = 200;
const MAX_SCAN_ENTRIES: usize = 8192;

pub(crate) fn read_bounded(path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
    use std::io::Read;
    let metadata = std::fs::metadata(path)?;
    if !metadata.is_file() {
        return Err(std::io::Error::other("path is not a regular file"));
    }
    if metadata.len() > limit {
        return Err(std::io::Error::other(format!("file exceeds the {limit} byte read budget")));
    }
    let file = std::fs::File::open(path)?;
    let metadata = file.metadata()?;
    if !metadata.is_file() || metadata.len() > limit {
        return Err(std::io::Error::other("file is not regular or exceeds the read budget"));
    }
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    if bytes.len() as u64 > limit {
        return Err(std::io::Error::other(format!("file exceeds the {limit} byte read budget")));
    }
    Ok(bytes)
}

#[derive(Default)]
struct ScanBudget {
    files: usize,
    entries: usize,
    bytes: u64,
}

impl ScanBudget {
    fn read(&mut self, path: &Path, limit: u64) -> std::io::Result<Vec<u8>> {
        let bytes = read_bounded(path, limit.min(MAX_FILE_BYTES - self.bytes))?;
        self.bytes += bytes.len() as u64;
        Ok(bytes)
    }
}

fn parse_json(text: &str) -> std::result::Result<Value, Issue> {
    serde_json::from_str(text).map_err(|error| {
        if error.to_string().starts_with("recursion limit exceeded") {
            Issue::new("file", "JSON nesting exceeds the parser's resource limit; the file was not fully checked.")
        } else {
            Issue::new("json", format!("Invalid JSON syntax: {}", json_error(text, &error)))
        }
    })
}

fn read_json(path: &Path, kind: &'static str) -> std::result::Result<Value, Issue> {
    let text = match read_bounded(path, MAX_FILE_BYTES).and_then(|bytes| String::from_utf8(bytes).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))) {
        Ok(text) => text,
        Err(error) => {
            let message = match error.kind() {
                std::io::ErrorKind::NotFound => format!("File not found: {}", path.display()),
                std::io::ErrorKind::IsADirectory => format!("Path is not a file: {}", path.display()),
                _ => format!("Failed to read file: {error}"),
            };
            return Err(Issue::new("file", message));
        }
    };
    // A plugin manifest's byte-order mark is a directory finding
    // (`manifest_bom_finding`), not a reason to skip its schema checks.
    let text = text.as_str();
    parse_json(if kind == "plugin" { text.strip_prefix('\u{feff}').unwrap_or(text) } else { text })
}

fn validate_plugin_file(path: &Path) -> Report {
    validate_plugin_file_as(path, NameCheck::Alone)
}

fn validate_plugin_file_as(path: &Path, names: NameCheck) -> Report {
    let mut report = Report { file: path.to_path_buf(), kind: "plugin", errors: Vec::new(), warnings: Vec::new(), notes: Vec::new(), manifest: None };
    match read_json(path, "plugin") {
        Ok(value) => {
            // Schema errors still leave the directory checks to run.
            check_plugin_named(&value, &mut report.errors, &mut report.warnings, names);
            report.notes = deprecated_setting_notes(value.get("settings")).into_iter().map(|note| format!("settings.{note}")).collect();
            report.manifest = Some(value).filter(Value::is_object);
        }
        Err(issue) => report.errors.push(issue),
    }
    report
}

pub(crate) enum MarketplaceSourceIssue {
    Unsupported,
    PathType(&'static str),
    ArchiveUrl,
}

impl MarketplaceSourceIssue {
    pub(crate) fn install_failure(self) -> (String, &'static str) {
        match self {
            Self::Unsupported => (
                "This plugin uses a source type your Claude Code version does not support. Update Claude Code and try again.".into(),
                "error_unknown",
            ),
            Self::PathType(kind) => (
                format!("This plugin's marketplace entry is invalid: source.path: Invalid input: expected string, received {kind}"),
                "error_validation",
            ),
            Self::ArchiveUrl => (
                format!("This plugin's marketplace entry is invalid: source.url: {ARCHIVE_URL_MESSAGE}"),
                "error_validation",
            ),
        }
    }
}

const ARCHIVE_URL_MESSAGE: &str = "Archive URLs must use https:// and must not point at a loopback, link-local, or cloud-metadata host";

pub(crate) fn archive_address_allowed(address: std::net::IpAddr) -> bool {
    match address {
        std::net::IpAddr::V4(ip) => !ip.is_loopback() && !ip.is_link_local() && !ip.is_unspecified(),
        std::net::IpAddr::V6(ip) => {
            !ip.is_loopback() && !ip.is_unicast_link_local() && !ip.is_unspecified()
                && ip.to_ipv4_mapped().is_none_or(|ip| archive_address_allowed(ip.into()))
        }
    }
}

pub(crate) fn archive_url_allowed(url: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url) else { return false };
    url.scheme() == "https" && url.host_str().is_some_and(|host| !crate::permissions::local_hosts::loopback_or_metadata(host))
}

pub(crate) fn check_marketplace_source(source: &Value) -> std::result::Result<(), MarketplaceSourceIssue> {
    match source.get("source").and_then(Value::as_str) {
        Some("git") => Err(MarketplaceSourceIssue::Unsupported),
        Some("git-subdir") if !source.get("path").is_some_and(Value::is_string) => {
            Err(MarketplaceSourceIssue::PathType(kind_of(source.get("path"))))
        }
        Some("archive") if !source["url"].as_str().is_some_and(archive_url_allowed) => Err(MarketplaceSourceIssue::ArchiveUrl),
        _ => Ok(()),
    }
}

fn validate_marketplace_file(path: &Path) -> Report {
    let mut report = Report { file: path.to_path_buf(), kind: "marketplace", errors: Vec::new(), warnings: Vec::new(), notes: Vec::new(), manifest: None };
    let value = match read_json(path, "marketplace") {
        Ok(value) => value,
        Err(issue) => {
            report.errors.push(issue);
            return report;
        }
    };
    if !value.is_object() {
        report.errors.push(Issue::new("root", "manifest must be an object"));
        return report;
    }
    let root = path.parent().and_then(Path::parent).unwrap_or(Path::new("/"));
    let mut issues = Vec::new();
    let mut walked = Vec::new();
    let mut head = Vec::new();
    if !value.get("name").is_some_and(Value::is_string) {
        issues.push(Issue::new("name", format!("Invalid input: expected string, received {}", kind_of(value.get("name")))));
    }
    if !value.get("owner").is_some_and(Value::is_object) {
        issues.push(Issue::new("owner", format!("Invalid input: expected object, received {}", kind_of(value.get("owner")))));
    }
    let plugins = value.get("plugins").and_then(Value::as_array).cloned();
    if plugins.is_none() {
        issues.push(Issue::new("plugins", format!("Invalid input: expected array, received {}", kind_of(value.get("plugins")))));
    }
    if let Some(name) = value.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
        let recordable = crate::plugin_market::id_part(name);
        if !recordable {
            walked.push(unrecordable("name", format!("Claude Code cannot install plugins from marketplace \"{}\".", shown(name, 64)), "Change the marketplace's \"name\".", name));
        }
        if DESKTOP_RESERVED_MARKETPLACES.contains(&name.to_lowercase().as_str()) {
            head.push(Issue::new("name", format!("Marketplace name \"{name}\" is reserved in Claude Desktop. Claude Code accepts it, but the Claude Desktop managed marketplace sync (allowedPluginMarketplaces) will reject the whole marketplace.")));
        } else if !desktop_name(name) {
            head.push(Issue::new("name", desktop_refusal("Marketplace", name, recordable, "reject the whole marketplace")));
        }
    }
    let official_market = value.get("name").and_then(Value::as_str)
        .is_some_and(|name| crate::plugin_market::RESERVED_MARKETPLACES.contains(&name.to_lowercase().as_str()));
    for (index, plugin) in plugins.iter().flatten().enumerate() {
        if let Some(name) = plugin.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()) {
            let recordable = crate::plugin_market::id_part(name);
            if !recordable {
                walked.push(unrecordable(&format!("plugins[{index}].name"), format!("Claude Code cannot install plugin \"{}\".", shown(name, 64)), "Change this entry's \"name\".", name));
            }
            if !desktop_name(name) {
                head.push(Issue::new(format!("plugins[{index}].name"), desktop_refusal("Plugin", name, recordable, "drop this entry")));
            }
            if let Some((error, message)) = reserved_plugin_name(name).filter(|_| !official_market) {
                let issue = Issue::new(format!("plugins[{index}].name"), message);
                if error { walked.push(issue) } else { head.push(issue) }
            }
        }
        check_requirements(plugin, &format!("plugins[{index}]."), &mut walked, &mut head);
        if let Some(source) = plugin.get("source") {
            if let Err(issue) = check_marketplace_source(source) {
                match issue {
                    MarketplaceSourceIssue::ArchiveUrl => issues.push(Issue::new(format!("plugins.{index}.source.url"), ARCHIVE_URL_MESSAGE)),
                    _ => issues.push(Issue::new(format!("plugins.{index}.source"), "Invalid input")),
                }
                continue;
            }
        }
        let Some(source) = plugin.get("source").and_then(Value::as_str) else { continue };
        if !(source == "." || source.starts_with("./")) {
            continue;
        }
        let folder = root.join(source);
        let manifest = folder.join(".claude-plugin").join("plugin.json");
        if !manifest.is_file() {
            continue;
        }
        let listed = plugin.get("name").and_then(Value::as_str).unwrap_or("");
        let nested = validate_plugin_file_as(&manifest, NameCheck::Entry(listed));
        let prefix = format!("plugins[{index}] plugin.json \u{2192} ");
        report.errors.extend(nested.errors.into_iter().map(|issue| Issue { path: format!("{prefix}{}", issue.path), ..issue }));
        report.warnings.extend(nested.warnings.into_iter().map(|issue| Issue { path: format!("{prefix}{}", issue.path), ..issue }));
    }
    issues.append(&mut walked);
    if let Some(list) = &plugins {
        let mut counts: std::collections::HashMap<&str, usize> = std::collections::HashMap::new();
        for plugin in list {
            if let Some(name) = plugin.get("name").and_then(Value::as_str) {
                *counts.entry(name).or_default() += 1;
            }
        }
        for (index, plugin) in list.iter().enumerate() {
            let Some(name) = plugin.get("name").and_then(Value::as_str) else { continue };
            if counts.get(name).copied().unwrap_or(0) > 1 {
                issues.push(Issue::new(
                    format!("plugins[{index}].name"),
                    format!("Duplicate plugin name \"{name}\" found in marketplace"),
                ));
            }
        }
    }
    let mut ordered = issues;
    ordered.extend(report.errors);
    report.errors = ordered;
    let described = |value: Option<&Value>| value.and_then(Value::as_str).is_some_and(|text| !text.is_empty());
    if report.errors.is_empty() && !described(value.get("description")) && !described(value.pointer("/metadata/description")) {
        head.push(Issue::new("description", "No marketplace description provided. Adding a description helps users understand what this marketplace offers"));
    }
    head.append(&mut report.warnings);
    report.warnings = head;
    report
}

const DESKTOP_RESERVED_MARKETPLACES: [&str; 3] = ["org", "org-provisioned", "unknown"];

fn desktop_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphanumeric())
        && name.len() <= 128
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
}

fn desktop_refusal(kind: &str, name: &str, recordable: bool, outcome: &str) -> String {
    format!(
        "{kind} name \"{name}\" is not accepted by Claude Desktop (letters, digits, \".\", \"_\", \"-\"; must start alphanumeric; max 128 chars). {}Claude Desktop managed marketplace sync (allowedPluginMarketplaces) will {outcome}.{}",
        if recordable { "Claude Code accepts it, but the " } else { "The " },
        hidden_note(name),
    )
}

fn unrecordable(path: &str, lead: String, change: &str, name: &str) -> Issue {
    Issue {
        path: path.to_string(),
        message: format!("{lead} {} {change}{}", crate::plugin_market::ID_PART_RULE, hidden_note(name)),
        code: Some("UNRECORDABLE_NAME".into()),
    }
}

fn hidden_note(name: &str) -> &'static str {
    if shown(name, name.encode_utf16().count()) == name { "" } else { " The name holds a character that is not shown here." }
}

fn shown(text: &str, max: usize) -> String {
    static INVISIBLE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"[\p{Cf}\p{Co}\p{Cn}\x{200B}-\x{200F}\x{202A}-\x{202E}\x{2066}-\x{2069}\x{FEFF}\x{E000}-\x{F8FF}]").expect("invisible pattern")
    });
    static CONTROLS: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"[\x00-\x08\x0E-\x1F\x7F-\x{9F}]").expect("control pattern"));
    static BLANKS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\s+").expect("blank pattern"));
    let mut visible = text.to_string();
    for _ in 0..10 {
        let next = INVISIBLE.replace_all(&visible, "").into_owned();
        if next == visible {
            break;
        }
        visible = next;
    }
    let total = visible.encode_utf16().count();
    let cut = if total <= max {
        visible
    } else {
        let mut kept = String::new();
        let mut units = 0;
        for ch in visible.chars() {
            units += ch.len_utf16();
            if units > max {
                break;
            }
            kept.push(ch);
        }
        let rest = total - kept.encode_utf16().count();
        format!("{kept}\u{2026} [+{rest} chars]")
    };
    let cleaned = CONTROLS.replace_all(&cut, "");
    BLANKS.replace_all(&cleaned, " ").trim().to_string()
}

#[derive(Default)]
struct Directory {
    findings: Vec<Finding>,
    undecided: Vec<&'static str>,
    notes: Vec<String>,
    incomplete: bool,
    remote_service_seen: bool,
    privacy_url: Option<String>,
    privacy_from_readme: bool,
}

fn plugin_path(root: &Path, relative: &str) -> Option<PathBuf> {
    let path = Path::new(relative);
    if path.is_absolute() || path.components().any(|part| matches!(part, std::path::Component::ParentDir)) {
        return None;
    }
    let full = root.join(path);
    let real_root = crate::platform::canonicalize(root).ok()?;
    let mut ancestor = full.as_path();
    loop {
        match std::fs::symlink_metadata(ancestor) {
            Ok(_) => break,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => ancestor = ancestor.parent()?,
            Err(_) => return None,
        }
    }
    if !crate::platform::canonicalize(ancestor).ok()?.starts_with(real_root) {
        return None;
    }
    Some(full.components().collect())
}

fn repository_root(folder: &Path) -> Option<&Path> {
    folder.ancestors().find(|path| path.join(".git").is_dir() || path.join(".git").is_file())
}

fn license_file(folder: &Path, limit: usize) -> std::io::Result<Option<String>> {
    const NAMES: &[&str] = &["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING", "COPYING.md", "LICENSE-MIT", "LICENSE-APACHE"];
    let mut entries = std::fs::read_dir(folder)?;
    let mut error = None;
    for _ in 0..limit {
        let Some(entry) = entries.next() else {
            return error.map_or(Ok(None), Err);
        };
        let entry = match entry {
            Ok(entry) => entry,
            Err(err) => {
                error.get_or_insert(err);
                continue;
            }
        };
        let Some(filename) = entry.file_name().to_str().filter(|filename| NAMES.iter().any(|name| filename.eq_ignore_ascii_case(name))).map(str::to_string) else {
            continue;
        };
        match entry.file_type() {
            Ok(kind) if kind.is_file() => return Ok(Some(filename)),
            Ok(_) => {}
            Err(err) => { error.get_or_insert(err); }
        }
    }
    if entries.next().is_some() {
        return Err(std::io::Error::other("license directory entry limit exceeded"));
    }
    error.map_or(Ok(None), Err)
}

enum License {
    Settled,
    FromRoot(String),
    Missing,
}

fn check_license(folder: &Path, root: Option<&Path>, directory: &mut Directory, limit: usize) -> License {
    let local = license_file(folder, limit);
    if matches!(local, Ok(Some(_))) {
        return License::Settled;
    }
    let fallback = root.map(|root| (root, license_file(root, limit)));
    match (local, fallback) {
        (Ok(None), Some((_, Ok(Some(name))))) => License::FromRoot(name),
        (Err(_), Some((root, Ok(Some(_))))) => {
            directory.notes.push(format!("LICENSE was found at the repository root, {}. The plugin folder could not be checked completely.", root.display()));
            License::Settled
        }
        (local, fallback) => match local.err().or_else(|| fallback.and_then(|(_, result)| result.err())) {
            Some(error) => {
                directory.undecided("LICENSE_UNREAD");
                directory.notes.push(format!("License files could not be checked completely: {error}"));
                License::Settled
            }
            None => {
                directory.findings.push(license_missing());
                License::Missing
            }
        },
    }
}

const MANIFEST_FILE: &str = ".claude-plugin/plugin.json";

const README_NAMES: [&str; 7] = ["README.md", "readme.md", "Readme.md", "README.markdown", "README", "README.txt", "docs/README.md"];
const ROOT_README_NAMES: [&str; 6] = ["README", "README.markdown", "README.md", "README.txt", "Readme.md", "readme.md"];
const README_LIMIT: u64 = 1_048_576;
const README_WORDS: usize = 40;
const README_RENDER_BYTES: usize = 262_144;

#[derive(Clone, Copy)]
enum Unread {
    TooLarge,
    Unreadable,
}

struct Readme {
    display: &'static str,
    text: String,
    unread: Option<Unread>,
    from_root: bool,
}

fn directory_findings(folder: &Path, manifest: &Value) -> Directory {
    let mut directory = Directory::default();
    if let Some(name) = manifest.get("name").and_then(Value::as_str).filter(|name| name.chars().any(|ch| !(' '..='~').contains(&ch))) {
        directory.findings.push(finding("IDENTIFIER_NON_ASCII", "", true, MANIFEST_FILE, "name",
            &format!("Plugin name {} contains non-ASCII characters; directory names must be printable ASCII.", quoted(name)), None));
    }
    let root = repository_root(folder).filter(|root| *root != folder);
    let local = find_readme(folder, &README_NAMES, false);
    let link = if local.is_none() { readme_link(folder) } else { None };
    let readme = local.or_else(|| if link.is_some() { None } else { find_readme(root?, &ROOT_README_NAMES, true) });
    if let Some(link) = link {
        directory.notes.push(format!("{link} in this folder is a symbolic link. These checks do not follow links and the directory drops them, so it does not count as the plugin's README, and a README at the repository root does not stand in for it. Replace the link with a regular file."));
    }
    match &readme {
        None => directory.findings.push(readme_missing()),
        Some(readme) => readme_findings(readme, &mut directory.findings),
    }
    let license = if manifest.get("license").and_then(Value::as_str).is_none_or(str::is_empty) {
        check_license(folder, root, &mut directory, MAX_SCAN_ENTRIES)
    } else {
        License::Settled
    };
    if let Some(root) = root {
        let mut sentences = Vec::new();
        let used: Vec<String> = readme.as_ref().filter(|readme| readme.from_root).map(|readme| readme.display.to_string())
            .into_iter()
            .chain(match &license { License::FromRoot(name) => Some(name.clone()), _ => None })
            .collect();
        if !used.is_empty() {
            sentences.push(format!("{} {} taken from it, because this plugin folder has none of its own.", used.join(" and "), if used.len() == 1 { "was" } else { "were" }));
        }
        let missing: Vec<&str> = [(readme.is_none() && link.is_none(), "README"), (matches!(license, License::Missing), "license file")]
            .into_iter()
            .filter_map(|(missing, name)| missing.then_some(name))
            .collect();
        if !missing.is_empty() {
            sentences.push(format!("No {} that counts (a regular file with one of the file names the plugin directory accepts) was found there either.", missing.join(" or ")));
        }
        if !sentences.is_empty() {
            directory.notes.push(format!("The repository root was taken to be {}, the nearest parent folder with a .git folder or file. {} For a plugin submitted from a git repository, the repository root is the top folder of that repository, with only what is committed there, so check that the folder named above is that top folder.", root.display(), sentences.join(" ")));
        }
    }
    icon_findings(folder, manifest, &mut directory.findings);
    let readme_text = readme.as_ref().filter(|readme| readme.unread.is_none()).map(|readme| readme.text.as_str());
    (directory.privacy_url, directory.privacy_from_readme) = listing_links(manifest, readme_text, &mut directory.findings);
    directory
}

fn listed(folder: &Path, relative: &str) -> Option<(PathBuf, std::fs::FileType)> {
    let segments = normal_segments(relative);
    if segments.is_empty() || segments.contains(&"..") {
        return None;
    }
    let mut path = folder.to_path_buf();
    let mut kind: Option<std::fs::FileType> = None;
    for segment in segments {
        if kind.is_some_and(|kind| !kind.is_dir()) {
            return None;
        }
        let entry = std::fs::read_dir(&path).ok()?.filter_map(std::result::Result::ok)
            .find(|entry| entry.file_name().as_os_str() == std::ffi::OsStr::new(segment))?;
        kind = Some(entry.file_type().ok()?);
        path.push(segment);
    }
    Some((path, kind?))
}

fn listed_file(folder: &Path, relative: &str) -> Option<PathBuf> {
    listed(folder, relative).filter(|(_, kind)| kind.is_file()).map(|(path, _)| path)
}

fn normal_segments(path: &str) -> Vec<&str> {
    let absolute = path.starts_with('/');
    let mut segments: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => {}
            ".." if segments.last().is_some_and(|last| *last != "..") => {
                segments.pop();
            }
            ".." if absolute => {}
            other => segments.push(other),
        }
    }
    segments
}

fn read_listed(path: &Path, limit: u64) -> std::result::Result<Vec<u8>, Unread> {
    if std::fs::symlink_metadata(path).is_ok_and(|metadata| metadata.len() > limit) {
        return Err(Unread::TooLarge);
    }
    read_bounded(path, limit).map_err(|_| Unread::Unreadable)
}

fn find_readme(folder: &Path, names: &[&'static str], from_root: bool) -> Option<Readme> {
    names.iter().find_map(|name| {
        let read = read_listed(&listed_file(folder, name)?, README_LIMIT);
        Some(Readme {
            display: *name,
            text: read.as_ref().map(|bytes| String::from_utf8_lossy(bytes).into_owned()).unwrap_or_default(),
            unread: read.err(),
            from_root,
        })
    })
}

fn readme_link(folder: &Path) -> Option<&'static str> {
    README_NAMES.into_iter().find(|name| listed(folder, name).is_some_and(|(_, kind)| kind.is_symlink()))
}

fn readme_findings(readme: &Readme, findings: &mut Vec<Finding>) {
    let subject = if readme.from_root { "The repository-root README (this plugin folder has none of its own)" } else { "README" };
    match readme.unread {
        Some(Unread::TooLarge) => findings.push(readme_trivial(readme.display,
            &format!("{subject} is larger than the 1 MiB size limit and was not read, so the listing has no usable description."),
            "Cut the README to under 1 MiB; move long reference material into other files and link to them.")),
        Some(Unread::Unreadable) => findings.push(readme_trivial(readme.display,
            &format!("{subject} was found but could not be opened or read, so the listing has no usable description."),
            "Check that the README is an ordinary, readable file and submit again.")),
        None => {
            let words = readme_words(&readme.text);
            if words < README_WORDS {
                findings.push(readme_trivial(readme.display,
                    &format!("{subject} has {words} words; at least {README_WORDS} are required so the listing has a usable description."),
                    &format!("Add a few sentences on what the plugin does, how to use it and any setup it needs: at least {README_WORDS} words in all.")));
            }
            if let Some((why, fix)) = readme_not_rendered(&readme.text) {
                findings.push(Finding {
                    file: readme.display.to_string(),
                    fix: Some(fix.to_string()),
                    ..finding("README_NOT_RENDERED", "README not shown in the listing preview", false, "", "", &format!("README was not rendered for the listing preview: {why}."), None)
                });
            }
        }
    }
}

fn readme_space(ch: char) -> bool {
    matches!(ch, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{85}' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}' | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}')
}

fn readme_words(text: &str) -> usize {
    let url = regex::Regex::new(r#"https?://[^ \t\n\x0c\r)<>"']+"#).expect("valid regex");
    let mut fenced = false;
    let mut words = 0;
    for line in text.split('\n') {
        let body = line.trim_start_matches(readme_space);
        if body.starts_with("```") || body.starts_with("~~~") {
            fenced = !fenced;
            continue;
        }
        if fenced {
            continue;
        }
        let units: Vec<u16> = line.encode_utf16().collect();
        let mut kept = Vec::with_capacity(units.len());
        let mut at = 0;
        for link in markdown_links(&units) {
            kept.extend_from_slice(&units[at..link.start]);
            kept.extend_from_slice(&units[link.start + 1..link.close]);
            at = link.end;
        }
        kept.extend_from_slice(&units[at..]);
        words += url.replace_all(&String::from_utf16_lossy(&kept), "").split(readme_space).filter(|word| !word.is_empty()).count();
    }
    words
}

struct Link {
    start: usize,
    close: usize,
    end: usize,
}

fn markdown_links(line: &[u16]) -> Vec<Link> {
    let find = |from: usize, ch: u8| line.get(from..).and_then(|rest| rest.iter().position(|unit| *unit == u16::from(ch))).map(|at| at + from);
    let starts = |at: usize, prefix: &str| prefix.bytes().enumerate().all(|(index, byte)| line.get(at + index) == Some(&u16::from(byte)));
    let stops = |unit: u16| b") \t\n\x0c\r".iter().any(|byte| unit == u16::from(*byte));
    // A label longer than 80 UTF-16 units still counts while it holds at most
    // 80 characters outside low surrogates; past 160 units it never does.
    let short = |from: usize, to: usize| {
        let length = to - from;
        length <= 80 || (length <= 160 && line[from..to].iter().filter(|unit| !(0xdc00..=0xdfff).contains(*unit)).count() <= 80)
    };
    let mut links = Vec::new();
    let mut scanned: Option<(usize, usize)> = None;
    let mut close: Option<usize> = None;
    let mut open = find(0, b'[');
    while let Some(start) = open {
        if close.is_none_or(|close| close <= start) {
            close = find(start + 1, b']');
        }
        let Some(label_end) = close else { break };
        let url = label_end + 2;
        let scheme = if starts(url, "https://") { 8 } else if starts(url, "http://") { 7 } else { 0 };
        if line.get(label_end + 1) == Some(&u16::from(b'(')) && scheme > 0 && short(start + 1, label_end) {
            let stop = match scanned {
                Some((from, stop)) if url >= from && url < stop => stop,
                _ => {
                    let mut stop = url;
                    while stop < line.len() && !stops(line[stop]) {
                        stop += 1;
                    }
                    scanned = Some((url, stop));
                    stop
                }
            };
            if line.get(stop) == Some(&u16::from(b')')) && stop > url + scheme {
                links.push(Link { start, close: label_end, end: stop + 1 });
                open = find(stop + 1, b'[');
                continue;
            }
        }
        open = find(start + 1, b'[');
    }
    links
}

fn readme_not_rendered(text: &str) -> Option<(String, &'static str)> {
    if text.len() > README_RENDER_BYTES {
        return Some((format!("README is larger than {README_RENDER_BYTES} bytes"),
            "Shorten the README to under 256 KiB, for example by moving long reference material to other files; its text is still counted and read."));
    }
    let why = render_refusal(text)?;
    Some((why.to_string(), "Use less of what the message names: square brackets, emphasis or code markers, quote or list markers stacked on one line, or deep indentation. The README's text is still counted and read."))
}

fn render_refusal(text: &str) -> Option<&'static str> {
    if text.chars().filter(|ch| matches!(ch, '[' | ']')).count() > 40_000 {
        return Some("more than 40000 square brackets");
    }
    let (mut marks, mut runs) = (0, 0);
    let mut previous = None;
    for ch in text.chars() {
        if matches!(ch, '*' | '_' | '~' | '`') {
            marks += 1;
            if marks > 100_000 {
                return Some("more than 100000 emphasis / code delimiter characters");
            }
            if previous != Some(ch) {
                runs += 1;
                if runs > 20_000 {
                    return Some("more than 20000 emphasis / code delimiter runs");
                }
            }
        }
        previous = Some(ch);
    }
    for line in text.split('\n') {
        let indent: usize = line.chars().map_while(|ch| match ch { ' ' => Some(1), '\t' => Some(4), _ => None }).sum();
        if indent > 128 {
            return Some("a line indented more than 128 columns");
        }
        if nesting(line) > 32 {
            return Some("blockquotes / lists nested more than 32 deep on one line");
        }
    }
    None
}

fn nesting(line: &str) -> usize {
    let trimmed = line.trim_matches([' ', '\t']);
    if let Some(last) = trimmed.chars().last().filter(|last| matches!(*last, '-' | '*' | '_')) {
        if trimmed.chars().all(|ch| ch == last || ch == ' ' || ch == '\t') {
            return 0;
        }
    }
    let bytes = line.as_bytes();
    let blank = |at: usize| matches!(bytes.get(at), Some(b' ' | b'\t'));
    let mut depth = 0;
    let mut at = 0;
    while at < bytes.len() {
        let mut marker = at;
        for _ in 0..3 {
            if !blank(marker) {
                break;
            }
            marker += 1;
        }
        let Some(&first) = bytes.get(marker) else { break };
        if first == b'>' {
            marker += if blank(marker + 1) { 2 } else { 1 };
        } else if matches!(first, b'-' | b'+' | b'*') && blank(marker + 1) {
            marker += 2;
        } else if first.is_ascii_digit() {
            let mut end = marker;
            while end - marker < 9 && bytes.get(end).is_some_and(u8::is_ascii_digit) {
                end += 1;
            }
            if !matches!(bytes.get(end), Some(b'.' | b')')) || !blank(end + 1) {
                return depth;
            }
            marker = end + 2;
        } else {
            return depth;
        }
        depth += 1;
        at = marker;
    }
    depth
}

fn quoted(text: &str) -> String {
    let printable = regex::Regex::new(r"^[\p{L}\p{M}\p{N}\p{P}\p{S} ]$").expect("valid regex");
    let mut out = String::from("\"");
    for ch in text.chars() {
        let code = u32::from(ch);
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{7}' => out.push_str("\\a"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{b}' => out.push_str("\\v"),
            _ if printable.is_match(ch.encode_utf8(&mut [0; 4])) => out.push(ch),
            _ if code < 32 || code == 127 => out.push_str(&format!("\\x{code:02x}")),
            _ if code > 0xffff => out.push_str(&format!("\\U{code:08x}")),
            _ => out.push_str(&format!("\\u{code:04x}")),
        }
    }
    out.push('"');
    out
}

fn clean(text: &str, limit: usize) -> String {
    let mut out = String::new();
    let mut count = 0;
    let mut spaced = false;
    for ch in text.chars() {
        if count >= limit {
            out.push_str("\u{2026}[truncated]");
            break;
        }
        if matches!(ch, '\n' | '\r' | '\t' | '\u{2028}' | '\u{2029}') {
            if !spaced {
                out.push(' ');
                count += 1;
            }
            spaced = true;
            continue;
        }
        if ch.is_control() {
            continue;
        }
        spaced = ch == ' ';
        out.push(ch);
        count += 1;
    }
    out.trim_matches(readme_space).to_string()
}

const ICON_CANDIDATES: [&str; 10] = [
    ".claude-plugin/icon.svg", ".claude-plugin/icon.png", "icon.svg", "icon.png", "assets/icon.svg",
    "assets/icon.png", "assets/logo.svg", "assets/logo.png", "images/icon.png", "images/icon.svg",
];
const ICON_LIMIT: u64 = 2_097_152;

fn listing_text(manifest: &Value, key: &str) -> String {
    listing_clean(manifest.get(key).and_then(Value::as_str).unwrap_or(""))
}

fn listing_clean(text: &str) -> String {
    text.replace(['\u{115f}', '\u{1160}', '\u{3164}', '\u{ffa0}', '\u{2800}'], " ").trim_matches(crate::agent_import::is_js_space).to_string()
}

fn icon_findings(folder: &Path, manifest: &Value, findings: &mut Vec<Finding>) {
    let raw = manifest.get("icon").and_then(Value::as_str).unwrap_or("");
    let icon = listing_text(manifest, "icon");
    let icon = icon.as_str();
    let scheme = regex::Regex::new(r"^[A-Za-z][A-Za-z0-9+.-]*:").expect("valid regex");
    let is_url = icon.contains("://") || icon.starts_with("//") || scheme.is_match(icon);
    let is_path = !icon.is_empty() && !is_url;
    if is_path && climbs(icon) {
        findings.push(finding("PATH_TRAVERSAL", "Path climbs out of the plugin", true, MANIFEST_FILE, "icon",
            &format!("Path contains \"..\" which could be a path traversal attempt: {}", clean(icon, 200)),
            Some("Reference the file by its plain plugin-relative path (./servers.json).")));
    } else if is_path && icon.chars().any(|ch| matches!(ch, '"' | '\'' | '<' | '>' | '\\' | '`' | '&' | '\u{0}'..=' ' | '\u{7f}')) {
        findings.push(finding("LISTING_URL_SCHEME", "Listing link or icon path not accepted", false, MANIFEST_FILE, "icon",
            &format!("manifest `icon` path {} contains characters that are not allowed in a listing path (quotes, angle brackets, backslash, backtick, whitespace or control characters); it was dropped from the listing preview.", quoted(&clean(icon, 120))),
            Some("Use a plain relative path to a file inside the plugin.")));
    } else if is_url && !listing_url_accepted(icon, false) {
        findings.push(finding("LISTING_URL_SCHEME", "Listing link or icon path not accepted", false, MANIFEST_FILE, "icon",
            &format!("manifest `icon` URL {} is not https://; it was dropped from the listing preview.", quoted(&clean(icon, 120))),
            Some("Use an https:// URL or a file inside the plugin.")));
    }
    let candidate = ICON_CANDIDATES.into_iter().find_map(|name| listed_file(folder, name).map(|path| (name, read_listed(&path, ICON_LIMIT).ok())));
    if candidate.is_none() && raw.trim_matches(readme_space).is_empty() {
        findings.push(icon_missing());
        return;
    }
    if let Some((name, bytes)) = &candidate {
        if !usable_icon(name, bytes.as_deref()) {
            findings.push(icon_invalid(name.to_string()));
        }
    }
    if icon.is_empty() || is_url {
        return;
    }
    let relative = icon.strip_prefix("./").unwrap_or(icon);
    let inside = !relative.starts_with('/') && normal_segments(relative).first().is_none_or(|first| *first != "..");
    match inside.then(|| listed_file(folder, relative)).flatten() {
        None => findings.push(finding("ICON_INVALID", "Icon can\u{2019}t be used", false, MANIFEST_FILE, "icon",
            &format!("manifest `icon` points at {}, which is not a file in the plugin.", quoted(icon)), None)),
        Some(path) => {
            if !usable_icon(relative, read_listed(&path, ICON_LIMIT).ok().as_deref()) {
                findings.push(icon_invalid(relative.to_string()));
            }
        }
    }
}

fn climbs(path: &str) -> bool {
    let encoded = regex::Regex::new(r"%([0-9a-fA-F]{2})").expect("valid regex");
    let mut current = path.to_string();
    for round in 0..=3 {
        if current.replace('\\', "/").contains("..") || current.to_ascii_lowercase().contains("%2e") {
            return true;
        }
        let decoded = encoded.replace_all(&current, |captures: &regex::Captures| {
            char::from(u8::from_str_radix(&captures[1], 16).expect("two hex digits")).to_string()
        }).into_owned();
        if round == 3 || decoded == current {
            break;
        }
        current = decoded;
    }
    false
}

fn listing_url_accepted(url: &str, mailto: bool) -> bool {
    if url.is_empty() || url.chars().any(|ch| matches!(ch, '"' | '\'' | '<' | '>' | '\\' | '\u{0}'..=' ' | '\u{7f}')) {
        return false;
    }
    if url.get(..7).is_some_and(|scheme| scheme.eq_ignore_ascii_case("mailto:")) {
        let address = url[7..].split(['?', '#']).next().unwrap_or("");
        return mailto && !address.is_empty() && !address.starts_with('/') && address.contains('@');
    }
    if !url.get(..8).is_some_and(|scheme| scheme.eq_ignore_ascii_case("https://")) {
        return false;
    }
    let rest = &url[8..];
    let host = &rest[..rest.find(|ch: char| matches!(ch, '/' | '?' | '#')).unwrap_or(rest.len())];
    let hash = url.find('#');
    let before_hash = hash.map_or(url, |at| &url[..at]);
    let path = format!("{}{}", before_hash.find('?').map_or(before_hash, |at| &before_hash[..at]), hash.map_or("", |at| &url[at..]));
    let bad_escape = path.match_indices('%').any(|(at, _)| !path.get(at + 1..at + 3).is_some_and(|hex| hex.chars().all(|ch| ch.is_ascii_hexdigit())));
    let low_escape = regex::Regex::new(r"%[0-7][0-9A-Fa-f]").expect("valid regex");
    if host.is_empty() || host.contains(|ch: char| matches!(ch, '@' | '`' | '{' | '}')) || bad_escape || low_escape.is_match(host) {
        return false;
    }
    reqwest::Url::parse(url).is_ok_and(|parsed| parsed.host_str().is_some_and(|host| !host.is_empty()))
}

fn listing_links(manifest: &Value, readme: Option<&str>, findings: &mut Vec<Finding>) -> (Option<String>, bool) {
    const GROUPS: [(&[&str], Option<&str>, bool); 6] = [
        (&["homepage"], None, false),
        (&["repository"], None, false),
        (&["privacyPolicyUrl", "privacy_policy", "privacyPolicy"], Some(r"(?i)privacy"), false),
        (&["supportUrl", "support", "bugs"], Some(r"(?i)(?-u:\b)(support|issues|bug reports?|contact)(?-u:\b)"), true),
        (&["termsOfServiceUrl", "terms_of_service"], Some(r"(?i)(?-u:\b)(terms of service|terms of use|terms)(?-u:\b)"), false),
        (&["documentationUrl", "docs"], Some(r"(?i)(?-u:\b)(documentation|docs)(?-u:\b)"), false),
    ];
    let mut privacy = (None, false);
    for (index, (keys, topic, mailto)) in GROUPS.into_iter().enumerate() {
        let key = keys.iter().copied().find(|key| !listing_text(manifest, key).is_empty());
        let mut url = key.map(|key| listing_text(manifest, key)).unwrap_or_default();
        let from_readme = url.is_empty() && topic.is_some() && readme.is_some();
        if let (true, Some(topic), Some(readme)) = (from_readme, topic, readme) {
            url = listing_clean(&readme_topic_link(readme, &regex::Regex::new(topic).expect("valid regex")));
        }
        if url.is_empty() {
            continue;
        }
        let field = key.unwrap_or(keys[0]);
        let accepted = listing_url_accepted(&url, mailto);
        if !accepted {
            let scheme = if mailto { "https:// or mailto:" } else { "https://" };
            findings.push(finding("LISTING_URL_SCHEME", "Listing link or icon path not accepted", false,
                if from_readme { "README.md" } else { MANIFEST_FILE }, if from_readme { "" } else { field },
                &format!("{field} {} is not {scheme}; it was dropped from the listing preview.", quoted(&clean(&url, 120))),
                Some(&format!("Use an {scheme} URL."))));
        }
        if index == 2 && accepted {
            privacy = (Some(url), from_readme);
        }
    }
    privacy
}

struct ReadmeLink {
    start: usize,
    end: usize,
    text: String,
    url: String,
}

fn link_url_end(units: &[u16], from: usize) -> usize {
    let mut at = from;
    while at < units.len() && !matches!(units[at], 0x29 | 0x20 | 0x09 | 0x0a | 0x0c | 0x0d) {
        at += 1;
    }
    at
}

fn web_scheme_len(units: &[u16], at: usize) -> usize {
    let starts = |prefix: &str| prefix.encode_utf16().enumerate().all(|(offset, unit)| units.get(at + offset) == Some(&unit));
    if starts("https://") { 8 } else if starts("http://") { 7 } else { 0 }
}

fn unit_index(units: &[u16], unit: u8, from: usize) -> Option<usize> {
    units.get(from..)?.iter().position(|&candidate| candidate == u16::from(unit)).map(|at| at + from)
}

fn readme_links(units: &[u16]) -> Vec<ReadmeLink> {
    let label_fits = |from: usize, to: usize| {
        let width = to - from;
        width <= 80 || (width <= 160 && units[from..to].iter().filter(|&&unit| !(0xdc00..=0xdfff).contains(&unit)).count() <= 80)
    };
    let mut links = Vec::new();
    let (mut seen_from, mut seen_end, mut close) = (None::<usize>, 0, None::<usize>);
    let mut open = unit_index(units, b'[', 0);
    while let Some(at) = open {
        if close.is_none_or(|close| close <= at) {
            close = unit_index(units, b']', at + 1);
        }
        let Some(shut) = close else { break };
        let from = shut + 2;
        let scheme = web_scheme_len(units, from);
        if units.get(shut + 1) == Some(&0x28) && scheme > 0 && label_fits(at + 1, shut) {
            if seen_from.is_none_or(|seen| from < seen || from >= seen_end) {
                seen_from = Some(from);
                seen_end = link_url_end(units, from);
            }
            if units.get(seen_end) == Some(&0x29) && seen_end > from + scheme {
                links.push(ReadmeLink {
                    start: at,
                    end: seen_end + 1,
                    text: String::from_utf16_lossy(&units[at + 1..shut]),
                    url: String::from_utf16_lossy(&units[from..seen_end]),
                });
                open = unit_index(units, b'[', seen_end + 1);
                continue;
            }
        }
        open = unit_index(units, b'[', at + 1);
    }
    links
}

fn readme_topic_link(text: &str, topic: &regex::Regex) -> String {
    let bare = regex::Regex::new(r#"https?://[^ \t\n\x0c\r)<>"']+"#).expect("valid regex");
    for line in text.split('\n') {
        if !topic.is_match(line) {
            continue;
        }
        let units: Vec<u16> = line.encode_utf16().collect();
        let links = readme_links(&units);
        if let Some(link) = links.iter().find(|link| topic.is_match(&link.text) || topic.is_match(&link.url)).or(links.first()) {
            let badge = link.text.starts_with("![") || (link.start >= 2 && units[link.start - 2..link.start] == [0x5b, 0x21]);
            let outer = || {
                let from = link.end + 2;
                let scheme = web_scheme_len(&units, from);
                if units.get(link.end) != Some(&0x5d) || units.get(link.end + 1) != Some(&0x28) || scheme == 0 {
                    return None;
                }
                let end = link_url_end(&units, from);
                (units.get(end) == Some(&0x29) && end > from + scheme).then(|| String::from_utf16_lossy(&units[from..end]))
            };
            return badge.then(outer).flatten().unwrap_or_else(|| link.url.clone());
        }
        if let Some(found) = bare.find(line) {
            return found.as_str().to_string();
        }
    }
    String::new()
}

fn privacy_finding(readme_url: Option<&str>) -> Finding {
    let mut result = finding("PRIVACY_URL_MISSING", "No privacy policy URL", false,
        ".claude-plugin/plugin.json", "privacyPolicyUrl",
        "This plugin connects to a remote MCP server or HTTP hook but declares no privacy policy URL (plugin.json `privacyPolicyUrl`, or a 'Privacy' link in README).",
        Some("Set `privacyPolicyUrl` in plugin.json."));
    if let Some(url) = readme_url {
        result.title = "";
        result.severity = "info";
        result.fix = None;
        result.message = format!("Privacy policy URL taken from README ({}); set `privacyPolicyUrl` in plugin.json to make it explicit.", clean(url, 1000));
    }
    result
}

fn usable_icon(name: &str, bytes: Option<&[u8]>) -> bool {
    let Some(bytes) = bytes.filter(|bytes| bytes.len() >= 12) else { return false };
    let file = name.rsplit('/').next().unwrap_or(name);
    match file.rfind('.').map(|at| file[at..].to_ascii_lowercase()).as_deref() {
        Some(".png") => bytes.starts_with(b"\x89PNG\r\n\x1a\n"),
        Some(".jpg" | ".jpeg") => bytes.starts_with(&[0xff, 0xd8, 0xff]),
        Some(".webp") => bytes.starts_with(b"RIFF") && &bytes[8..12] == b"WEBP",
        Some(".svg") => {
            let text = String::from_utf8_lossy(bytes);
            let lower = text.to_lowercase();
            let head: Vec<u16> = lower.encode_utf16().take(1024).collect();
            let visible = without_comments(&lower);
            let refused = regex::Regex::new(r#"(?i)<\s*(?:script|foreignobject|animate|animatemotion|animatetransform|set|discard|style|iframe|embed|object)\b|\son[a-z]+\s*=|href\s*=\s*(?:["']\s*)?[^"'#\s>]"#).expect("valid regex");
            String::from_utf16_lossy(&head).contains("<svg") && !visible.contains("<!doctype") && !visible.contains("<!entity")
                && !refused.is_match(&text) && !lower.contains("javascript:") && !lower.contains("@import")
        }
        _ => false,
    }
}

fn without_comments(text: &str) -> String {
    let mut out = String::new();
    let mut rest = text;
    while let Some(open) = rest.find("<!--") {
        out.push_str(&rest[..open]);
        match rest[open + 4..].find("-->") {
            Some(close) => rest = &rest[open + 4 + close + 3..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

const OS_METADATA_NOTE: &str = "System files: this command reads the folder on disk. A plugin submitted from a git repository holds only what is committed there. For each file a finding names, run `git ls-files <file>`. If it prints nothing, the file is not committed and so is not submitted with the plugin; add its name to .gitignore. If it prints the file, remove it as the finding says. In CI, run --profile directory --strict on a fresh checkout; --strict also fails on the directory's other warnings.";
const OS_METADATA_MESSAGE: &str = "This is a macOS or Windows system file (.DS_Store, Thumbs.db, desktop.ini, or anything under __MACOSX), not part of your plugin. The directory cannot scan or list a plugin that contains one. Remove it from the repository (git rm --cached the file, commit and push, and add the name to .gitignore), then validate again.";

fn os_metadata(folder: &Path, directory: &mut Directory) {
    const ENTRIES: usize = 20_000;
    const DEPTH: usize = 32;
    const SHOWN: usize = 20;
    let mut found: Vec<String> = Vec::new();
    let mut unlisted: Vec<String> = Vec::new();
    let mut pending = vec![(String::new(), 0usize)];
    let mut seen = 0usize;
    let mut stopped = false;
    while let Some((relative, depth)) = pending.pop() {
        let entries: Vec<std::fs::DirEntry> = match std::fs::read_dir(folder.join(&relative)) {
            Ok(entries) => entries.filter_map(std::result::Result::ok).collect(),
            Err(error) => {
                if !matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) {
                    unlisted.push(if relative.is_empty() { ".".to_string() } else { relative.clone() });
                }
                Vec::new()
            }
        };
        let in_macosx = format!("/{relative}/").contains("/__MACOSX/");
        for entry in entries {
            seen += 1;
            if seen > ENTRIES {
                stopped = true;
                break;
            }
            let name = entry.file_name().to_string_lossy().into_owned();
            let path = if relative.is_empty() { name.clone() } else { format!("{relative}/{name}") };
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                if name == ".git" && relative.is_empty() {
                    continue;
                }
                if depth + 1 > DEPTH {
                    stopped = true;
                    continue;
                }
                pending.push((path, depth + 1));
            } else if kind.is_file() && (matches!(name.as_str(), ".DS_Store" | "Thumbs.db" | "desktop.ini") || in_macosx) {
                found.push(path);
            }
        }
        if seen > ENTRIES {
            break;
        }
    }
    if stopped {
        directory.notes.push(format!("Looked for macOS and Windows system files in the first {ENTRIES} entries and {DEPTH} folder levels of the plugin only; the rest was not checked."));
    }
    if !unlisted.is_empty() {
        let one = unlisted.len() == 1;
        let shown: Vec<String> = unlisted.iter().take(3).map(|path| clean(path, 100)).collect();
        let more = if unlisted.len() > 3 { format!(" and {} more", unlisted.len() - 3) } else { String::new() };
        directory.notes.push(format!("Could not list {}{more} inside the plugin, so what is under {} was not searched for macOS and Windows system files. Check that {} can be read, and validate again.",
            shown.join(", "), if one { "it" } else { "them" }, if one { "the folder" } else { "each folder" }));
    }
    found.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    if !found.is_empty() {
        directory.notes.push(OS_METADATA_NOTE.to_string());
    }
    for path in found.iter().take(SHOWN) {
        directory.findings.push(finding("ARCHIVE_OS_METADATA_FILE", "macOS or Windows system file in the plugin", false, path, "", OS_METADATA_MESSAGE, None));
    }
    if found.len() > SHOWN {
        directory.findings.push(finding("ARCHIVE_OS_METADATA_FILE", "macOS or Windows system file in the plugin", false, "", "",
            &format!("{} more macOS or Windows system files (.DS_Store, Thumbs.db, desktop.ini, __MACOSX) are inside a plugin; remove every one from the repository, then validate again.", found.len() - SHOWN), None));
    }
    if stopped || !unlisted.is_empty() {
        directory.incomplete = true;
    }
}

struct Advice {
    file: String,
    message: String,
    install_line: String,
}

const PLUGIN_ADVICE_TAIL: &str = "Validate the folder that holds its marketplace.json to have <owner>/<repo> filled in, and the name its marketplace lists it under.";
const MARKETPLACE_ADVICE_TAIL: &str = "In it, replace <owner>/<repo> with the repository that holds the marketplace.";

fn readme_advice(folder: &Path, manifest: &Value) -> Vec<Advice> {
    manifest.get("name").and_then(Value::as_str).map_or_else(Vec::new, |name| named_readme_advice(folder, name, PLUGIN_ADVICE_TAIL))
}

/// Advice for each plugin a marketplace lists from a folder beside it, under
/// the name the marketplace lists it under.
fn marketplace_readme_advice(file: &Path) -> Vec<Advice> {
    let root = file.parent().and_then(Path::parent).unwrap_or(Path::new("/"));
    let Some(text) = read_bounded(file, MAX_FILE_BYTES).ok().and_then(|bytes| String::from_utf8(bytes).ok()) else {
        return Vec::new();
    };
    let Ok(value) = serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(&text)) else {
        return Vec::new();
    };
    value.get("plugins").and_then(Value::as_array).into_iter().flatten()
        .filter_map(|plugin| {
            let name = plugin.get("name").and_then(Value::as_str)?;
            let source = plugin.get("source").and_then(Value::as_str).filter(|source| *source == "." || source.starts_with("./"))?;
            let folder = normalize(&root.join(source));
            folder_state(&folder).filter(|real| *real).map(|_| named_readme_advice(&folder, name, MARKETPLACE_ADVICE_TAIL))
        })
        .flatten()
        .collect()
}

fn named_readme_advice(folder: &Path, name: &str, tail: &str) -> Vec<Advice> {
    let installable = regex::Regex::new(r"^[A-Za-z0-9][-A-Za-z0-9._]*$").expect("valid regex");
    if !(name.encode_utf16().count() <= 128 && installable.is_match(name)) {
        return Vec::new();
    }
    let readme_name = regex::Regex::new(r"(?i)^readme(\.[a-z0-9.-]+)?$").expect("valid regex");
    let mut names: Vec<String> = std::fs::read_dir(folder).into_iter().flatten().flatten()
        .filter(|entry| entry.file_type().is_ok_and(|kind| kind.is_file()))
        .filter_map(|entry| entry.file_name().into_string().ok())
        .filter(|name| readme_name.is_match(name))
        .collect();
    names.sort_by(|left, right| left.encode_utf16().cmp(right.encode_utf16()));
    let Some(file) = names.iter().find(|name| name.to_lowercase() == "readme.md").or(names.first()).map(|name| folder.join(name)) else {
        return Vec::new();
    };
    let Ok(bytes) = std::fs::read(&file) else { return Vec::new() };
    let (by_name, by_source) = install_lines(&String::from_utf8_lossy(&bytes));
    if by_name.iter().any(|candidate| candidate == name) || by_source.iter().any(|candidate| *candidate == trim_marks(name)) {
        return Vec::new();
    }
    vec![Advice {
        file: file.display().to_string(),
        message: format!("This README has no line that installs \"{name}\" from a marketplace. Add the install line, which works in one step on Claude Code 2.1.275 or later. {tail}"),
        install_line: format!("/plugin install {name} --marketplace <owner>/<repo>"),
    }]
}

fn trim_marks(text: &str) -> &str {
    text.trim_matches(|ch: char| "`'\"()<>[]*.,;:!?".contains(ch))
}

fn install_lines(text: &str) -> (Vec<String>, Vec<String>) {
    let command = regex::Regex::new(r"plugin[ \t]+(?:install|i)[ \t]+").expect("valid regex");
    let marketplace_value = regex::Regex::new(r"^[^-<>][^<>]*$").expect("valid regex");
    let (mut by_name, mut by_source) = (Vec::new(), Vec::new());
    for line in text.split('\n') {
        for segment in command.split(line).skip(1) {
            let tokens: Vec<&str> = segment.split(|ch: char| ch.is_whitespace() || ch == '\u{feff}').map(trim_marks).filter(|token| !token.is_empty()).collect();
            let names_marketplace = tokens.iter().enumerate().any(|(index, token)| match token.strip_prefix("--marketplace=") {
                Some(value) => !value.is_empty() && !value.contains(['<', '>']),
                None => *token == "--marketplace" && tokens.get(index + 1).is_some_and(|next| marketplace_value.is_match(next)),
            });
            if names_marketplace {
                const VALUED: [&str; 6] = ["--marketplace", "--scope", "-s", "--config", "--accept-command", "--registry"];
                let source = tokens.iter().enumerate()
                    .find(|(index, token)| !token.starts_with('-') && !index.checked_sub(1).is_some_and(|previous| VALUED.contains(&tokens[previous])))
                    .map_or("", |(_, token)| *token);
                by_source.push(source.to_string());
            }
            let qualified = tokens.iter().find(|token| token.rfind('@').is_some_and(|at| at > 0)).copied().unwrap_or("");
            let name = match qualified.find('@') {
                Some(at) if at > 0 && qualified.len() > at + 1 && !qualified.contains(['<', '>']) => &qualified[..at],
                _ => "",
            };
            by_name.push(name.to_string());
        }
    }
    (by_name, by_source)
}

struct Content {
    report: Report,
    notes: Vec<String>,
    gating_hooks: Vec<Value>,
    modules: Option<Value>,
}

impl Content {
    fn new(file: PathBuf, kind: &'static str) -> Self {
        Self {
            report: Report { file, kind, errors: Vec::new(), warnings: Vec::new(), notes: Vec::new(), manifest: None },
            notes: Vec::new(), gating_hooks: Vec::new(), modules: None,
        }
    }

    fn json(&self) -> Value {
        let mut made = json!({
            "file": self.report.file.display().to_string(), "type": self.report.kind,
            "errors": self.report.errors.iter().map(Issue::json).collect::<Vec<_>>(),
            "warnings": self.report.warnings.iter().map(Issue::json).collect::<Vec<_>>(),
            "notes": self.notes, "gatingHooks": self.gating_hooks, "wasm": [], "modules": [],
        });
        if let Some(modules) = &self.modules {
            made["modules"] = modules.clone();
        }
        made
    }

    fn has_diagnostics(&self) -> bool {
        !self.report.errors.is_empty() || !self.report.warnings.is_empty() || !self.notes.is_empty() || !self.gating_hooks.is_empty()
    }
}

impl Directory {
    fn undecided(&mut self, code: &'static str) {
        self.incomplete = true;
        if !self.undecided.contains(&code) {
            self.undecided.push(code);
        }
    }

    fn failure(&self, profile: bool) -> Option<String> {
        if !profile {
            return None;
        }
        let rules: Vec<_> = self.undecided.iter().copied().filter(|rule| *rule != "PRIVACY_URL_MISSING").collect();
        if !rules.is_empty() {
            let reason = if rules.contains(&"LICENSE_UNREAD") {
                "some directory checks could not be completed"
            } else {
                "MCP or hooks files were not checked or could not be used"
            };
            return Some(format!("--profile directory: {} could not be decided, because {reason}: {}",
                if rules.len() == 1 { "a plugin directory rule" } else { "plugin directory rules" }, rules.join(", ")));
        }
        self.findings.iter().any(|finding| finding.blocking)
            .then(|| "--profile directory: the plugin directory would refuse a submission of this plugin".to_string())
    }
}

const PRIVACY_UNDECIDED: &str = "No remote service was seen in what these checks could read, and plugin.json sets no privacy policy URL that they accept, so the directory's privacy warning (PRIVACY_URL_MISSING) cannot be ruled out until the file named above can be read in full. Fix that first, or set `privacyPolicyUrl` in plugin.json if the plugin connects to a remote service.";
const BIN_NOTE: &str = "Claude Code loads plugins with files in bin/, but claude.ai refuses them. To publish there, move the files elsewhere and run them by path.";
const PROFILE_UNDECIDED: &str = "--profile directory fails this run because one or more rules could not be decided. The notes under \"About these checks\" (directory.notes in --json) name the files and say what to do.";

fn markdown_content(file: PathBuf, kind: &'static str, directory: &mut Directory, budget: &mut ScanBudget) -> Content {
    let mut content = Content::new(file, kind);
    if budget.files >= MAX_COMPONENT_FILES {
        directory.undecided("COMPONENT_FILES_UNREAD");
        content.report.errors.push(Issue::new("file", "The 200 component file budget was exhausted; this file and remaining component files were not checked."));
        return content;
    }
    budget.files += 1;
    let limit = if kind == "agent" { MAX_FILE_BYTES } else { MAX_SKILL_BYTES };
    let text = match budget.read(&content.report.file, limit) {
        Ok(bytes) => String::from_utf8(bytes).unwrap_or_else(|error| String::from_utf8_lossy(error.as_bytes()).into_owned()),
        Err(error) => {
            content.report.errors.push(Issue::new("file", format!("Failed to read file: {error}")));
            directory.undecided("COMPONENT_FILES_UNREAD");
            return content;
        }
    };
    let parsed = crate::agent_import::frontmatter::parse(&text);
    if parsed.error {
        content.report.errors.push(Issue::new("frontmatter", "Could not parse YAML frontmatter within the parser's resource limits."));
        directory.undecided("COMPONENT_FILES_UNREAD");
        return content;
    }
    if !parsed.matched {
        content.report.warnings.push(Issue::new("frontmatter", "No frontmatter block found. Add YAML frontmatter between --- delimiters at the top of the file to set description and other metadata."));
        return content;
    }
    match parsed.frontmatter.get("description") {
        None => content.report.warnings.push(Issue::new("description", format!("No description in frontmatter. A description helps users and Claude understand when to use this {kind}."))),
        Some(value) if !value.is_string() => content.report.errors.push(Issue::new("description", format!("description must be a string, got {}. At runtime this value is dropped.", kind_of(Some(value))))),
        _ => {}
    }
    if kind == "agent" {
        if let Some(value) = parsed.frontmatter.get("name").filter(|value| !value.is_string()) {
            content.report.errors.push(Issue::new("name", format!("name must be a string, got {}.", kind_of(Some(value)))));
        }
    }
    content
}

fn markdown_files(folder: &Path, root: &Path, kind: &'static str, depth: usize, contents: &mut Vec<Content>, directory: &mut Directory, budget: &mut ScanBudget) {
    if depth > 32 {
        directory.undecided("COMPONENT_FILES_UNREAD");
        directory.notes.push(format!("{} exceeds the component directory depth limit; its remaining files were not checked.", folder.display()));
        return;
    }
    let entries = match std::fs::read_dir(folder) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => {
            directory.undecided("COMPONENT_FILES_UNREAD");
            directory.notes.push(format!("{} could not be listed: {error}", folder.display()));
            return;
        }
    };
    let mut paths = Vec::new();
    for entry in entries {
        if budget.entries >= MAX_SCAN_ENTRIES || budget.files >= MAX_COMPONENT_FILES {
            directory.undecided("COMPONENT_FILES_UNREAD");
            directory.notes.push(format!("{} was not fully listed because the component collection budget was exhausted.", folder.display()));
            break;
        }
        budget.entries += 1;
        match entry {
            Ok(entry) => paths.push(entry.path()),
            Err(error) => {
                directory.undecided("COMPONENT_FILES_UNREAD");
                directory.notes.push(format!("{} contains an unreadable entry: {error}", folder.display()));
            }
        }
    }
    paths.sort();
    for path in paths {
        if budget.files >= MAX_COMPONENT_FILES {
            directory.undecided("COMPONENT_FILES_UNREAD");
            directory.notes.push(format!("{} and remaining entries were not checked because the 200 component file budget was exhausted.", path.display()));
            break;
        }
        let Ok(relative) = path.strip_prefix(root) else { continue };
        let Some(path) = plugin_path(root, &relative.to_string_lossy()) else {
            directory.undecided("COMPONENT_FILES_UNREAD");
            directory.notes.push(format!("{} is outside the plugin; it was not read.", path.display()));
            continue;
        };
        let Ok(metadata) = std::fs::symlink_metadata(&path) else {
            directory.undecided("COMPONENT_FILES_UNREAD");
            continue;
        };
        if metadata.file_type().is_symlink() {
            directory.undecided("COMPONENT_FILES_UNREAD");
            directory.notes.push(format!("{} is a symbolic link; its contents were not scanned.", path.display()));
        } else if metadata.is_dir() {
            markdown_files(&path, root, kind, depth + 1, contents, directory, budget);
        } else if metadata.is_file() && if kind == "skill" { path.file_name().is_some_and(|name| name == "SKILL.md") } else { path.extension().is_some_and(|extension| extension == "md") } {
            let content = markdown_content(path, kind, directory, budget);
            if content.has_diagnostics() {
                contents.push(content);
            }
        }
    }
}

const COMPONENT_FOLDERS: [(&str, &str); 3] = [("skills", "skill"), ("agents", "agent"), ("commands", "command")];
const MIB: u64 = 1_048_576;

fn folder_state(path: &Path) -> Option<bool> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() {
        return Some(false);
    }
    meta.is_dir().then_some(true)
}

fn counted(count: usize, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

fn folder_warning(path: &Path, kind: &'static str, message: String) -> Content {
    let mut content = Content::new(path.to_path_buf(), kind);
    content.report.warnings.push(Issue::new("directory", message));
    content
}

fn component_files(folder: &Path, skill: bool) -> (Vec<PathBuf>, usize) {
    let Ok(entries) = std::fs::read_dir(folder) else { return (Vec::new(), 0) };
    let mut entries: Vec<_> = entries.flatten().collect();
    entries.sort_by_key(|entry| entry.file_name());
    let mut files = Vec::new();
    let mut links = 0;
    for entry in entries {
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_symlink() {
            links += 1;
        } else if kind.is_dir() {
            if skill {
                files.push(entry.path().join("SKILL.md"));
            } else {
                let (more, skipped) = component_files(&entry.path(), false);
                files.extend(more);
                links += skipped;
            }
        } else if !skill && kind.is_file() && entry.file_name().to_string_lossy().to_lowercase().ends_with(".md") {
            files.push(entry.path());
        }
    }
    (files, links)
}

#[derive(Default)]
struct ComponentScan {
    results: Vec<Content>,
    scanned: usize,
    skipped: usize,
}

fn scan_component_folders(folders: &[(&'static str, PathBuf)], linked: &[(&'static str, PathBuf)], scope: &str) -> ComponentScan {
    let mut scan = ComponentScan { skipped: linked.len(), ..ComponentScan::default() };
    for &(kind, ref folder) in linked {
        scan.results.push(folder_warning(folder, kind, if scope == "plugin" {
            "This directory is a symlink, so the validator read nothing in it. An installed plugin loads it only if it points inside the plugin's installed folder, or, for a plugin read in place from a local marketplace folder, inside that folder; a project's .claude/skills plugin, only if it points inside the folder holding that .claude. Otherwise replace the link with a copy of the folder. To check its files, validate the folder it points to.".into()
        } else {
            "This directory is a symlink and nothing in it was read \u{2014} component directories are read without following symlinks. A session loading this project does follow it, so validate the real directory separately.".into()
        }));
    }
    let mut directory = Directory::default();
    let mut budget = ScanBudget::default();
    for &(kind, ref folder) in folders {
        let (files, links) = component_files(folder, kind == "skill");
        let counts_links = scope == "project" || kind == "skill";
        let links = if counts_links { links } else { 0 };
        let (mut not_regular, mut too_large) = (0usize, 0usize);
        for file in files {
            let meta = match std::fs::symlink_metadata(&file) {
                Ok(meta) => meta,
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => {
                    let mut content = Content::new(file, kind);
                    content.report.errors.push(Issue::new("file", format!("Failed to read: {}", crate::plugin_market::display_text(&error.to_string(), 200))));
                    scan.results.push(content);
                    continue;
                }
            };
            if !meta.is_file() {
                if counts_links {
                    not_regular += 1;
                }
                continue;
            }
            if meta.len() > MIB {
                too_large += 1;
                continue;
            }
            scan.scanned += 1;
            let mut content = markdown_content(file, kind, &mut directory, &mut budget);
            if scope == "project" && kind == "agent" {
                content.report.warnings.retain(|issue| issue.path != "frontmatter");
            }
            if !content.report.errors.is_empty() || !content.report.warnings.is_empty() {
                scan.results.push(content);
            }
        }
        scan.skipped += links + not_regular + too_large;
        let follow = if scope == "plugin" {
            "A session started with --plugin-dir on this plugin follows a symlink here. An installed plugin follows one only if it points inside the plugin's installed folder, or, for a plugin read in place from a local marketplace folder, inside that folder; a project's .claude/skills plugin, only if it points inside the folder holding that .claude. To check what a symlink points to, validate that path."
        } else {
            "A session loading this directory does follow them, so validate the real paths separately."
        };
        if links > 0 {
            scan.results.push(folder_warning(folder, kind, format!(
                "{} here {} {} and {} not read \u{2014} components are read without following symlinks. {follow}",
                counted(links, "entry", "entries"), if links == 1 { "is" } else { "are" }, if links == 1 { "a symlink" } else { "symlinks" }, if links == 1 { "was" } else { "were" }
            )));
        }
        if not_regular > 0 {
            scan.results.push(folder_warning(folder, kind, format!(
                "{} here {} not read \u{2014} the path is not a regular file (a symlink, a FIFO, a directory). {}{follow}",
                counted(not_regular, "component", "components"), if not_regular == 1 { "was" } else { "were" },
                if scope == "plugin" { "A FIFO or a directory is never read. " } else { "" }
            )));
        }
        if too_large > 0 {
            scan.results.push(folder_warning(folder, kind, format!(
                "{} here {} larger than {MIB} bytes and {} not validated.",
                counted(too_large, "file", "files"), if too_large == 1 { "is" } else { "are" }, if too_large == 1 { "was" } else { "were" }
            )));
        }
    }
    scan
}

fn component_folders(dir: &Path) -> (Vec<(&'static str, PathBuf)>, Vec<(&'static str, PathBuf)>) {
    let mut real = Vec::new();
    let mut linked = Vec::new();
    for (folder, kind) in COMPONENT_FOLDERS {
        let path = dir.join(folder);
        match folder_state(&path) {
            Some(true) => real.push((kind, path)),
            Some(false) => linked.push((kind, path)),
            None => {}
        }
    }
    (real, linked)
}

/// A plugin folder with no plugin.json: a real folder holding a real
/// `skills/<name>/SKILL.md` file, none of them a symbolic link.
fn skills_tree_folder(dir: &Path) -> bool {
    if folder_state(dir) != Some(true) || std::fs::symlink_metadata(dir.join(".claude-plugin").join("plugin.json")).is_ok() {
        return false;
    }
    let skills = dir.join("skills");
    folder_state(&skills) == Some(true)
        && std::fs::read_dir(&skills).into_iter().flatten().flatten().any(|entry| {
            let skill = entry.path();
            folder_state(&skill) == Some(true) && std::fs::symlink_metadata(skill.join("SKILL.md")).is_ok_and(|meta| meta.is_file())
        })
}

fn plugin_like(dir: &Path) -> bool {
    if folder_state(&dir.join(".claude-plugin")) == Some(true) {
        return true;
    }
    match folder_state(&dir.join("skills")) {
        Some(false) => true,
        Some(true) => component_files(&dir.join("skills"), true).0.iter().any(|file| file.exists()),
        None => false,
    }
}

fn components_in(dir: &Path) -> Option<Vec<Content>> {
    let name = dir.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    if let Some(&(_, kind)) = COMPONENT_FOLDERS.iter().find(|(folder, _)| *folder == name) {
        let parent = dir.parent().unwrap_or(dir);
        let linked = if parent.file_name().is_some_and(|name| name == ".claude") && folder_state(parent) != Some(true) {
            Some("The enclosing .claude directory is a link (a symlink or a Windows junction).")
        } else if folder_state(dir) != Some(true) {
            Some("This path is a link (a symlink or a Windows junction).")
        } else {
            None
        };
        if let Some(reason) = linked {
            let mut content = Content::new(dir.to_path_buf(), kind);
            content.report.errors.push(Issue::new("directory", format!(
                "{reason} Component directories are read without following links, so nothing here was validated. Pass the real directory instead."
            )));
            return Some(vec![content]);
        }
        return Some(scan_component_folders(&[(kind, dir.to_path_buf())], &[], "project").results);
    }
    let dot_claude = dir.join(".claude");
    let is_dot_claude = name == ".claude";
    let state = folder_state(&dot_claude);
    let own = if is_dot_claude || plugin_like(dir) { component_folders(dir) } else { (Vec::new(), Vec::new()) };
    let project = if state == Some(true) { component_folders(&dot_claude) } else { (Vec::new(), Vec::new()) };
    let first = scan_component_folders(&own.0, &own.1, if is_dot_claude { "project" } else { "plugin" });
    let second = scan_component_folders(&project.0, &project.1, "project");
    let scanned = first.scanned + second.scanned;
    let skipped = first.skipped + second.skipped;
    let mut results: Vec<Content> = first.results.into_iter().chain(second.results).collect();
    if state == Some(false) {
        results.push(folder_warning(&dot_claude, "plugin", "This directory is a link (a symlink or a Windows junction) and nothing in it was read \u{2014} .claude is read without following links. A session loading this project does follow it, so validate the real directory separately.".into()));
    }
    (scanned > 0 || skipped > 0 || !results.is_empty()).then_some(results)
}

fn config_content(root: &Path, file: PathBuf, kind: &'static str, manifest: &Value, declared: &HashSet<String>, directory: &mut Directory, budget: &mut ScanBudget) -> Content {
    let mut content = Content::new(file, kind);
    let relative = content.report.file.strip_prefix(root).unwrap_or(&content.report.file).display().to_string();
    if !content.report.file.is_file() {
        content.report.errors.push(Issue::new("file", format!("Path is not a file: {}", content.report.file.display())));
        directory.undecided(if kind == "hooks" { "HOOKS_FILE_UNREAD" } else { "MCP_FILE_UNREAD" });
        return content;
    }
    let text = budget.read(&content.report.file, MAX_FILE_BYTES)
        .and_then(|bytes| String::from_utf8(bytes).map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error)));
    let value = match text.map_err(|error| Issue::new("file", format!("Failed to read file: {error}")))
        .and_then(|text| parse_json(&text)) {
        Ok(value) => value,
        Err(mut issue) => {
            let code = if issue.path == "file" {
                if kind == "hooks" { "HOOKS_FILE_UNREAD" } else { "MCP_FILE_UNREAD" }
            } else if kind == "hooks" { "HOOKS_JSON_INVALID" } else { "MCPJSON_UNPARSEABLE" };
            if issue.path == "json" {
                issue.message.push_str(if kind == "hooks" { ". At runtime this breaks the entire plugin load." } else { ". The plugin loader logs this at debug level and loads no servers from the file." });
                directory.notes.push(format!("{relative} is not valid JSON. The directory refuses a plugin with such a file ({code}). Fix the JSON."));
            } else {
                directory.notes.push(format!("{relative} could not be read. {}", issue.message));
            }
            content.report.errors.push(issue);
            directory.undecided(code);
            return content;
        }
    };
    if !value.is_object() {
        if kind == "mcp" {
            directory.findings.push(finding("MCPJSON_UNPARSEABLE", "", true, &relative, "root", "MCP config must be a JSON object ({\"mcpServers\": {...}} or a bare {name: config} map).", None));
        } else {
            content.report.errors.push(Issue::new("root", format!("Invalid input: expected object, received {}", kind_of(Some(&value)))));
            directory.undecided("HOOKS_SCHEMA_INVALID");
            directory.notes.push(format!("{relative} is read as a hooks file and is not a JSON object. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Write it as {{\"hooks\": {{}}}}, with the hook events inside the inner braces."));
        }
        return content;
    }
    if kind == "mcp" {
        check_mcp_servers(&value, &mut content, declared, directory, None);
    }
    if kind == "hooks" {
        let modules = value.get("modules");
        let hooks = value.get("hooks");
        let modules_valid = modules.is_none_or(|modules| modules.as_array().is_some_and(|modules| {
            modules.len() <= 1 && modules.iter().all(Value::is_string)
        }));
        let wrapper_error = if !modules_valid {
            Some(("modules".to_string(), "hooks.json `modules` names one hooks module per plugin; a second entry is refused".to_string(), "HOOKS_SCHEMA_INVALID", format!("{relative} has a \"modules\" that is not a list of at most one string. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Write \"modules\" as a list that holds the path of one hooks module, or remove it.")))
        } else if value.get("description").is_some_and(|description| !description.is_string()) {
            Some(("description".to_string(), "hooks.json `description` must be a string.".to_string(), "HOOKS_SCHEMA_INVALID", format!("{relative} has a \"description\" that is not a string. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Make \"description\" a string, or remove it.")))
        } else if value.get("surface").is_some() {
            Some(("surface".to_string(), "hooks.json must not contain `surface`.".to_string(), "HOOKS_SCHEMA_INVALID", format!("{relative} has a \"surface\" key. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Remove \"surface\" from the hooks file.")))
        } else if hooks.is_none() && !modules.and_then(Value::as_array).is_some_and(|modules| !modules.is_empty()) {
            Some(("hooks".to_string(), "hooks.json must contain `hooks` or a nonempty `modules` list.".to_string(), "HOOKS_MISSING_WRAPPER", format!("{relative} is read as a hooks file and has no \"hooks\" key. The directory refuses a plugin with such a file (HOOKS_MISSING_WRAPPER). If it is meant to hold hooks, put the hook events under a \"hooks\" key, or write {{\"hooks\": {{}}}} if there are none.")))
        } else if hooks.is_some_and(|hooks| !hooks.is_object()) {
            Some(("hooks".to_string(), format!("Invalid input: expected object, received {}", kind_of(hooks)), "HOOKS_SCHEMA_INVALID", format!("{relative} has a \"hooks\" that is not an object. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Make \"hooks\" an object that maps each hook event to a list.")))
        } else if let Some((event, _)) = hooks.and_then(Value::as_object).and_then(|hooks| {
            hooks.iter().find(|(event, value)| crate::plugin_hooks::EVENTS.contains(&event.as_str()) && !value.is_array())
        }) {
            Some((format!("hooks.{event}"), "Hook event must be an array.".to_string(), "HOOKS_SCHEMA_INVALID", format!("{relative} has a hook event ({event}) whose value is not a list. The directory refuses a plugin with such a file (HOOKS_SCHEMA_INVALID). Give that event a list of matchers.")))
        } else {
            None
        };
        if let Some((path, message, code, note)) = &wrapper_error {
            if !path.starts_with("hooks.") {
                content.report.errors.push(Issue::new(path.clone(), message.clone()));
            }
            directory.undecided(code);
            directory.notes.push(note.clone());
        }
        if wrapper_error.as_ref().is_some_and(|(path, _, _, _)| path != "hooks")
            && hooks.is_some_and(|hooks| !hooks.is_object() && !hooks.is_null()) {
            content.report.errors.push(Issue::new("hooks", format!("Invalid input: expected object, received {}", kind_of(hooks))));
        }
        if modules.filter(|_| modules_valid).and_then(Value::as_array).and_then(|modules| modules.first()).and_then(Value::as_str).is_some() {
            if wrapper_error.is_none() {
                directory.incomplete = true;
                directory.notes.push(format!("{relative} names a hooks module (a code file listed under `modules`). The plugin directory has rules of its own for such code, and these checks apply none of them, so passing here does not mean the directory accepts the plugin. The developer portal's own validation applies those rules."));
            }
        }
        if let Some(hooks) = value.get("hooks").and_then(Value::as_object).filter(|hooks| !hooks.is_empty()) {
            directory.remote_service_seen |= hooks.values().any(|event| event.as_array().is_some_and(|groups| {
                groups.iter().any(|group| group.get("hooks").and_then(Value::as_array).is_some_and(|entries| {
                    entries.iter().any(|hook| hook.get("type").and_then(Value::as_str) == Some("http")
                        && hook.get("url").and_then(Value::as_str).is_some_and(|url| !url.is_empty()))
                }))
            }));
            for (event, groups) in hooks {
                let reason = if !crate::plugin_hooks::EVENTS.contains(&event.as_str()) {
                    "unknown hook event".to_string()
                } else if !groups.is_array() {
                    format!("must be an array of matchers; received {}", kind_of(Some(groups)))
                } else {
                    continue;
                };
                content.report.warnings.push(Issue::new("hooks", format!("hooks.{event}: {reason}; entry ignored at runtime")));
            }
            if wrapper_error.is_none() && crate::plugin_hooks::inline_hooks(value["hooks"].clone()).is_err() {
                directory.undecided("HOOKS_SCHEMA_INVALID");
            }
        }
        if wrapper_error.is_none() {
            module_report(root, manifest, &value, &mut content);
        }
    }
    content
}

fn note_list(prefix: &str, items: &[String], suffix: &str) -> Vec<String> {
    let room = 700usize.saturating_sub(prefix.encode_utf16().count() + suffix.encode_utf16().count());
    let mut lines: Vec<String> = Vec::new();
    for item in items {
        match lines.last_mut() {
            Some(line) if line.encode_utf16().count() + item.encode_utf16().count() + 2 <= room => {
                line.push_str(", ");
                line.push_str(item);
            }
            _ => lines.push(item.clone()),
        }
    }
    lines.into_iter().map(|line| format!("{prefix}: {line}{suffix}")).collect()
}

fn matcher_quoted(text: &str) -> String {
    let units: Vec<u16> = text.encode_utf16().collect();
    let kept = String::from_utf16_lossy(&units[..units.len().min(120)]);
    let mut out = String::from("\"");
    for ch in kept.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ' '..='~' => out.push(ch),
            _ => {
                let mut buffer = [0u16; 2];
                for unit in ch.encode_utf16(&mut buffer) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    // Runs of blanks keep their first and spell the rest.
    let mut spaced = String::new();
    let mut run = 0;
    for ch in out.chars() {
        if ch == ' ' {
            spaced.push_str(if run == 0 { " " } else { "\\u0020" });
            run += 1;
        } else {
            run = 0;
            spaced.push(ch);
        }
    }
    let rest = units.len() - units.len().min(120);
    if rest == 0 { spaced } else { format!("{spaced}[+{rest} chars]") }
}

fn matcher_word(text: &str) -> String {
    let bare = text.encode_utf16().count() <= 120
        && !["true", "false", "null", "undefined", "NaN", "Infinity"].contains(&text)
        && !text.starts_with(|ch: char| ch == '-' || ch.is_ascii_digit())
        && !text.is_empty()
        && text.chars().all(|ch| ch.is_ascii_alphanumeric() || "_:@*!$#-".contains(ch));
    if bare { text.to_string() } else { matcher_quoted(text) }
}

fn js_number(value: f64) -> String {
    if value.is_finite() && value.fract() == 0.0 && value.abs() < 1e21 { format!("{}", value as i64) } else { value.to_string() }
}

fn matcher_shown(read: &crate::mods::scan::Read) -> String {
    use crate::mods::scan::Read;
    match read {
        Read::Str(text) => matcher_word(text),
        Read::Num(number) => js_number(*number),
        Read::Bool(flag) => flag.to_string(),
        Read::Null => "null".to_string(),
        Read::Regex { source, flags } => format!("/{}/{flags}", matcher_quoted(source)),
        Read::List(items) => items.iter().map(matcher_shown).collect::<Vec<_>>().join("|"),
        Read::Loop(values) => {
            let mut shown: Vec<String> = Vec::new();
            for value in values.iter().map(matcher_shown) {
                if !shown.contains(&value) {
                    shown.push(value);
                }
            }
            shown.join("|")
        }
        Read::Object(properties) => format!("{{{}}}", matcher_properties(properties)),
        Read::Unread => "?".to_string(),
    }
}

fn matcher_properties(properties: &[(Option<String>, Option<crate::mods::scan::Read>)]) -> String {
    let unread = properties.iter().rposition(|(key, _)| key.is_none());
    properties.iter().enumerate().filter(|(index, (key, _))| !key.as_ref().is_some_and(|key| properties[index + 1..].iter().any(|(later, _)| later.as_ref() == Some(key))))
        .map(|(index, (key, value))| {
            let name = key.as_deref().map_or_else(|| "?".to_string(), matcher_word);
            if key.is_some() && unread.is_some_and(|unread| index < unread) {
                return format!("{name}=?");
            }
            match value {
                None => "...?".to_string(),
                Some(crate::mods::scan::Read::Object(inner)) => format!("{name}{}", matcher_nested(inner)),
                Some(value) => format!("{name}={}", matcher_shown(value)),
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn matcher_nested(properties: &[(Option<String>, Option<crate::mods::scan::Read>)]) -> String {
    if let [(Some(key), Some(crate::mods::scan::Read::Object(inner)))] = properties {
        return format!(".{}{}", matcher_word(key), matcher_nested(inner));
    }
    format!(" has {{{}}}", matcher_properties(properties))
}

fn matcher_json(read: Option<&crate::mods::scan::Read>) -> Value {
    use crate::mods::scan::Read;
    let Some(read) = read else { return json!({"has": {}}) };
    match read {
        Read::Str(text) if text.encode_utf16().count() <= 65536 => json!({"is": text}),
        Read::Num(number) if number.is_finite() => json!({"is": number}),
        Read::Bool(flag) => json!({"is": flag}),
        Read::Null => json!({"is": null}),
        Read::Regex { source, flags } => json!({"regex": source, "flags": flags}),
        Read::List(items) | Read::Loop(items) => json!({"anyOf": items.iter().map(|item| matcher_json(Some(item))).collect::<Vec<_>>()}),
        Read::Object(properties) => {
            let mut has = serde_json::Map::new();
            for (key, value) in properties {
                match (key, value) {
                    (Some(key), Some(value)) if key != "__proto__" => {
                        has.insert(key.clone(), matcher_json(Some(value)));
                    }
                    _ => return Value::Null,
                }
            }
            json!({"has": has})
        }
        _ => Value::Null,
    }
}

fn matcher_may_match(read: &crate::mods::scan::Read, target: &Value) -> bool {
    use crate::mods::scan::Read;
    let texts: Vec<Option<&str>> = match target {
        Value::Array(items) => items.iter().map(Value::as_str).collect(),
        Value::Null => vec![None],
        other => vec![other.as_str()],
    };
    match read {
        Read::Unread | Read::Regex { .. } => true,
        Read::Str(text) => texts.iter().any(|target| target.is_some_and(|target| target == text)),
        Read::List(items) | Read::Loop(items) => items.iter().any(|item| matcher_may_match(item, target)),
        Read::Null => texts.contains(&None),
        _ => false,
    }
}

const PLUGIN_PINNED: [&str; 6] = ["ui.render", "ui.key", "ui.press", "ui.focus", "ui.input", "ui.select"];

fn pattern_selects(pattern: &str, event: &str) -> bool {
    let (negated, body) = pattern.strip_prefix('!').map_or((false, pattern), |body| (true, body));
    let hit = body == "*" || body.strip_suffix(".*").map_or(body == event, |prefix| event.strip_prefix(prefix).is_some_and(|rest| rest.starts_with('.')));
    hit != negated
}

fn default_keys(pattern: &str, matcher: Option<&crate::mods::scan::Read>) -> Vec<&'static str> {
    use crate::mods::scan::Read;
    let properties = match matcher {
        None => None,
        Some(Read::Object(properties)) => Some(properties.as_slice()),
        Some(_) => return Vec::new(),
    };
    let is_glob = pattern == "*" || pattern.ends_with(".*") || pattern.starts_with('!');
    if properties.is_none() && is_glob {
        return Vec::new();
    }
    let named = |key: &str| properties.is_some_and(|properties| properties.iter().any(|(name, _)| name.as_deref() == Some(key)));
    let component_listed = !named("component") || properties.is_some_and(|properties| properties.iter().any(|(name, value)| name.as_deref() == Some("component")
        && value.as_ref().is_some_and(|value| matches!(value, Read::Loop(_)) || matcher_may_match(value, &json!(["AbovePrompt", "Annotation", "BesidePrompt", "ContextMenu", "Pane", "Underlay"])))));
    let pinned = PLUGIN_PINNED.iter().any(|event| pattern_selects(pattern, event) && (*event != "ui.render" || component_listed));
    ["plugin", "component"].into_iter().filter(|key| pinned && !named(key)).collect()
}

fn takes_enter(pattern: &str, matcher: Option<&crate::mods::scan::Read>) -> bool {
    use crate::mods::scan::Read;
    if pattern != "ui.key" {
        return false;
    }
    let Some(matcher) = matcher else { return true };
    let Read::Object(properties) = matcher else { return matches!(matcher, Read::Unread | Read::Regex { .. }) };
    let target = [("component", json!("Prompt")), ("requestId", json!("site:prompt")), ("plugin", Value::Null), ("key", json!(["return", "enter"]))];
    target.iter().all(|(key, value)| {
        let held = properties.iter().filter(|(name, _)| name.as_deref() == Some(*key)).last();
        match held {
            None => true,
            // A plugin named as "*" hears every plugin's, none included.
            Some((_, Some(Read::Str(every)))) if *key == "plugin" && every == "*" => true,
            Some((_, Some(read))) => matcher_may_match(read, value),
            Some((_, None)) => true,
        }
    })
}

const SURFACES: [&str; 4] = ["terminal", "desktop", "mobile", "vscode"];

const RAISED_ON: [(&str, &[&str]); 31] = [
    ("AskUserQuestion", &SURFACES), ("Ask", &["terminal"]), ("UserMessage", &SURFACES), ("AssistantMessage", &SURFACES),
    ("Annotation", &["terminal", "desktop", "mobile"]), ("CodeBlock", &["terminal"]), ("ToolUse", &SURFACES), ("ToolResult", &SURFACES),
    ("ToolGroup", &SURFACES), ("ToolProgress", &["terminal"]), ("CommandOutput", &SURFACES), ("Spinner", &["terminal", "desktop", "vscode"]),
    ("TurnDuration", &["terminal"]), ("InfoNotice", &["terminal"]), ("Welcome", &["terminal"]), ("SessionMode", &["terminal", "desktop"]),
    ("PromptHint", &["terminal", "desktop", "mobile"]), ("StatusLine", &["terminal"]), ("Placeholder", &["terminal"]), ("AbovePrompt", &SURFACES),
    ("AbovePromptList", &SURFACES), ("BesidePrompt", &["terminal", "desktop"]), ("BesidePromptList", &["terminal", "desktop"]), ("AgentRow", &SURFACES),
    ("CommandRow", &["terminal", "desktop"]), ("ContextMenu", &["desktop"]), ("Pane", &SURFACES), ("Placed", &SURFACES),
    ("Backdrop", &["desktop", "mobile"]), ("Underlay", &["terminal"]), ("UnderlayList", &["terminal"]),
];

enum Evaluated {
    Any,
    Str(String),
    Other,
    List(Vec<Evaluated>),
    Object(Vec<(String, Evaluated)>),
}

impl Evaluated {
    fn of(read: &crate::mods::scan::Read) -> Evaluated {
        use crate::mods::scan::Read;
        match read {
            Read::Unread | Read::Regex { .. } | Read::Loop(_) => Evaluated::Any,
            Read::Str(text) => Evaluated::Str(text.clone()),
            Read::Num(_) | Read::Bool(_) | Read::Null => Evaluated::Other,
            Read::List(items) => Evaluated::List(items.iter().map(Evaluated::of).collect()),
            Read::Object(properties) => {
                let mut fields: Vec<(String, Evaluated)> = Vec::new();
                for (key, value) in properties {
                    let (Some(key), Some(value)) = (key, value) else { return Evaluated::Any };
                    fields.retain(|(name, _)| name != key);
                    fields.push((key.clone(), Evaluated::of(value)));
                }
                Evaluated::Object(fields)
            }
        }
    }

    fn field(&self, key: &str) -> Option<&Evaluated> {
        match self {
            Evaluated::Object(fields) => fields.iter().find(|(name, _)| name == key).map(|(_, value)| value),
            _ => None,
        }
    }

    fn matches(&self, target: &str) -> bool {
        match self {
            Evaluated::Any => true,
            Evaluated::Str(text) => text == target,
            Evaluated::List(items) => items.iter().any(|item| item.matches(target)),
            Evaluated::Other | Evaluated::Object(_) => false,
        }
    }

    fn takes(&self, key: &str, target: &str) -> bool {
        match self {
            Evaluated::List(items) => items.iter().any(|item| item.takes(key, target)),
            Evaluated::Object(_) => self.field(key).is_none_or(|value| value.matches(target)),
            _ => true,
        }
    }

    fn names(&self, key: &str) -> Option<Vec<&str>> {
        match self.field(key)? {
            Evaluated::Str(text) => Some(vec![text.as_str()]),
            Evaluated::List(items) if !items.is_empty() => items.iter().map(|item| match item {
                Evaluated::Str(text) => Some(text.as_str()),
                _ => None,
            }).collect(),
            _ => None,
        }
    }
}

fn own_component(name: &str) -> bool {
    name.len() <= 64
        && name.chars().next().is_some_and(|first| first.is_ascii_lowercase())
        && name.chars().all(|ch| ch.is_ascii_alphanumeric())
        && !["constructor", "hasOwnProperty", "isPrototypeOf", "propertyIsEnumerable", "toLocaleString", "toString", "valueOf"].contains(&name)
}

fn unknown_names(names: &[&str], known: &[&str], noun: &str) -> Vec<String> {
    let mut seen = std::collections::HashSet::new();
    names.iter().copied().filter(|name| seen.insert(*name) && !known.contains(name)).map(|name| {
        let target: Vec<_> = name.encode_utf16().collect();
        let closest = known.iter()
            .map(|candidate| (*candidate, crate::suggestion::distance(&target, candidate.encode_utf16(), 2, true)))
            .min_by_key(|(_, distance)| *distance)
            .filter(|(_, distance)| *distance <= 2);
        let hint = match closest {
            Some((nearest, _)) => format!(" (did you mean {nearest}?)"),
            None if noun == "component" && own_component(name) => " (a plugin's own takes plugin too)".to_string(),
            None => String::new(),
        };
        format!("no {noun} is named {name}{hint}")
    }).collect()
}

fn raised_on(surfaces: &[&str]) -> String {
    if SURFACES.iter().all(|surface| surfaces.contains(surface)) {
        "every attached surface".to_string()
    } else if let [only] = surfaces {
        format!("the {only} surface only")
    } else {
        let (last, rest) = surfaces.split_last().expect("a component is raised somewhere");
        format!("the {} and {last} surfaces only", rest.join(", "))
    }
}

fn render_matcher_problem(matcher: &crate::mods::scan::Read) -> Option<String> {
    let evaluated = Evaluated::of(matcher);
    let matchers: Vec<Evaluated> = match evaluated {
        Evaluated::List(items) => items,
        single => vec![single],
    };
    let matchers: Vec<Evaluated> = matchers.into_iter().map(|matcher| match matcher {
        Evaluated::Object(mut fields) if fields.iter().any(|(name, value)| name == "component" && match value {
            Evaluated::Str(text) => text == "*",
            Evaluated::List(items) => items.iter().any(|item| matches!(item, Evaluated::Str(text) if text == "*")),
            _ => false,
        }) => {
            for (name, value) in &mut fields {
                if name == "component" {
                    *value = Evaluated::Other;
                }
            }
            Evaluated::Object(fields)
        }
        other => other,
    }).collect();
    let mut engines: Vec<&str> = Vec::new();
    let mut surfaces: Vec<&str> = Vec::new();
    let mut never_raised = true;
    for matcher in &matchers {
        let components = matcher.names("component").unwrap_or_default();
        let with_plugin = matcher.field("plugin").is_some();
        let kept: Vec<&str> = components.iter().copied().filter(|name| !with_plugin || !own_component(name)).collect();
        // A plugin's own component may be raised anywhere.
        let raises_own = with_plugin && kept.len() < components.len();
        engines.extend(&kept);
        surfaces.extend(matcher.names("surface").unwrap_or_default());
        let reaches = |component: &str, surface: &str| raises_own && matcher.takes("surface", surface)
            || matcher.takes("component", component) && matcher.takes("surface", surface);
        if RAISED_ON.iter().any(|(component, on)| on.iter().any(|surface| reaches(component, surface))) {
            never_raised = false;
        }
    }
    let components: Vec<&str> = RAISED_ON.iter().map(|(component, _)| *component).filter(|component| engines.contains(component)).collect();
    let named_surfaces: Vec<&str> = SURFACES.iter().copied().filter(|surface| surfaces.contains(surface)).collect();
    let mut lines = unknown_names(&engines, &RAISED_ON.map(|(component, _)| component), "component");
    lines.extend(unknown_names(&surfaces, &SURFACES, "surface"));
    if never_raised && !components.is_empty() && !named_surfaces.is_empty() {
        let raised = components.iter().map(|component| {
            let on = RAISED_ON.iter().find(|(name, _)| name == component).map(|(_, on)| *on).unwrap_or_default();
            format!("{component} is raised on {}", raised_on(on))
        }).collect::<Vec<_>>().join(", ");
        lines.push(format!("{raised}; this hook names {}", named_surfaces.join(", ")));
    }
    (!lines.is_empty()).then(|| format!("{}{}", lines.join("; "), if never_raised { ", so it never runs" } else { "" }))
}

pub(crate) fn noun_shown(name: &str) -> String {
    let plain = name.chars().next().is_some_and(|first| first.is_ascii_alphabetic() || first == '_' || first == '$')
        && name.chars().all(|ch| ch.is_ascii_alphanumeric() || ch == '_' || ch == '$')
        && name != "nothing" && name != "everything";
    let spelled = if plain {
        name.to_string()
    } else {
        let mut out = String::from("\"");
        for ch in name.chars() {
            match ch {
                '"' | '\\' => {
                    out.push('\\');
                    out.push(ch);
                }
                ' '..='~' => out.push(ch),
                _ => {
                    let mut buffer = [0u16; 2];
                    for unit in ch.encode_utf16(&mut buffer) {
                        out.push_str(&format!("\\u{unit:04x}"));
                    }
                }
            }
        }
        out.push('"');
        out
    };
    let total = spelled.encode_utf16().count();
    if total <= 100 {
        return spelled;
    }
    let kept: String = spelled.chars().scan(0, |units, ch| {
        *units += ch.len_utf16();
        (*units <= 100).then_some(ch)
    }).collect();
    let cut = format!("{kept}\u{2026} [+{} chars]", total - kept.encode_utf16().count());
    if spelled.starts_with('"') { format!("{cut}\"") } else { cut }
}

const STAFF_CALLS: [&str; 6] = ["ui.browse", "ui.title", "ui.verbs", "session.awake", "turn.background", "turn.recache"];
const REGISTERING_CALLS: [&str; 3] = ["agent.register", "command.register", "tool.register"];

fn module_report(root: &Path, manifest: &Value, value: &Value, content: &mut Content) {
    let Some(entries) = value.get("modules").and_then(Value::as_array) else {
        content.modules = Some(json!([]));
        return;
    };
    let hooks_dir = content.report.file.parent().map_or_else(|| root.join("hooks"), Path::to_path_buf);
    let plugin = root.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let mut reports = Vec::new();
    for entry in entries.iter().filter_map(Value::as_str) {
        let path = normalize(&hooks_dir.join(entry));
        let Ok(inside) = path.strip_prefix(root) else {
            content.report.errors.push(Issue::new(format!("modules.{entry}"), "The module path leaves the plugin directory"));
            continue;
        };
        let spec = match inside.strip_prefix("hooks") {
            Ok(rest) => format!("./{}", rest.display()),
            Err(_) => format!("../{}", inside.display()),
        };
        let scan = crate::hooks_module_scan::scan(&plugin, root, &spec).and_then(|scanned| {
            let mut scan = crate::mods::scan::scan_files(&plugin, &scanned.files)?;
            if let Some(error) = scan.validation_error.take() {
                return Err(error);
            }
            Ok((scan, crate::hooks_engine_form::engine_form(&plugin, &scanned.files)))
        });
        let (scan, form) = match scan {
            Ok(scan) => scan,
            Err(error) => {
                content.report.errors.push(Issue::new(format!("modules.{entry}"), shown(&error, 400)));
                continue;
            }
        };
        let (mut notes, warnings, report, gating) = module_notes(entry, &scan, form.as_ref());
        let owner = manifest.get("name").and_then(Value::as_str).unwrap_or(&plugin);
        let mut external = Vec::new();
        for (name, key) in scan.state_reads.union(&scan.state_writes) {
            if name != owner {
                external.push(format!("{name}.{key}"));
            } else if manifest.get("types").is_none() {
                content.report.errors.push(Issue::new(format!("modules.{entry}"), format!(
                    "{name}.{key} is not declared: the manifest's types contract must name it in interface PluginState {{ {name}: {{ {key}: ... }} }}"
                )));
            }
        }
        for (name, key) in &scan.state_writes {
            if name != owner {
                content.report.errors.push(Issue::new(format!("modules.{entry}"), format!(
                    "$.state.set refers to {name}.{key}, which {name} owns: only a value's owner writes it (to change what is written, hook {name}'s state.set and rewrite e.value)"
                )));
            }
        }
        notes.extend(note_list("state of other plugins, not checked (run validate in a session with them enabled)", &external, ""));
        content.notes.extend(notes.into_iter().map(|note| format!("{} {note}", shown(entry, 200))));
        content.report.warnings.extend(warnings);
        content.gating_hooks.extend(gating);
        match &form {
            Some(crate::hooks_engine_form::EngineForm::Outside(outside)) => {
                content.report.errors.push(Issue::new(format!("modules.{entry}"), engine_form_refusal(outside, root)));
            }
            Some(crate::hooks_engine_form::EngineForm::InForm(form)) => {
                content.report.errors.extend(form.refused.iter().map(|refused| Issue::new(format!("modules.{entry}"),
                    format!("engine.create adds {refused} (the fold refuses this and unloads the module)"))));
            }
            None => {}
        }
        reports.push(report);
    }
    content.modules = Some(if reports.len() == entries.len() { Value::Array(reports) } else { Value::Null });
}

fn engine_form_refusal(outside: &crate::hooks_engine_form::Outside, root: &Path) -> String {
    let relative = outside.file.strip_prefix(root).ok().filter(|relative| !relative.as_os_str().is_empty()).unwrap_or(&outside.file);
    let at = match (outside.line, &outside.excerpt) {
        (None, _) => String::new(),
        (Some(line), None) => format!(":{line}"),
        (Some(line), Some(excerpt)) => format!(", compiled line {line} `{}`", shown(excerpt, 300)),
    };
    format!("{}{at}: any method this module adds to $ may stream, and this engine.create hook is outside its form: {}. Spell it one way: on('engine.create', async ($, e, next) => {{ const {{ fs, process, ...beneath }} = await next(e); /* any statements that don't return */ return {{ ...beneath, voice: voiceOf() }} }}). Validate lists what a hook in this form does if it registers and doesn't throw. It can't say what this module adds to or withholds from $.",
        shown(&relative.display().to_string(), 300), shown(&outside.part, 300))
}

const TYPE_REPORT: &str = "claude-plugin-validate-types ";
const TYPE_CHECK_MS: u64 = 60_000;
const TYPE_CHECK_BYTES: u64 = 2_147_483_648;
const TYPE_ANSWER_BYTES: usize = 4_194_304;
const TYPE_CHECK_ENV: [&str; 30] = [
    "PATH", "HOME", "USERPROFILE", "SystemRoot", "TMPDIR", "TEMP", "TMP", "LANG", "LC_ALL", "TERM", "NO_COLOR", "FORCE_COLOR", "USER_TYPE",
    "CLAUDE_CONFIG_DIR", "NODE_ENV", "CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "DISABLE_GROWTHBOOK", "DISABLE_TELEMETRY", "DO_NOT_TRACK",
    "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "CLAUDE_CODE_GB_DISK_CACHE_WHEN_TELEMETRY_OFF", "CLAUDE_CODE_PROVIDER_MANAGED_BY_HOST",
    "CLAUDE_CODE_CUSTOM_OAUTH_URL", "CLAUDE_INTERNAL_FC_OVERRIDES", "CLAUDE_CODE_USE_BEDROCK", "CLAUDE_CODE_USE_FOUNDRY",
    "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD", "CLAUDE_CODE_USE_MANTLE", "CLAUDE_CODE_USE_VERTEX",
];

type TypeChecker = Box<dyn Fn(&Path, &Path) -> Value>;

thread_local! {
    static TYPE_CHECKER: std::cell::RefCell<Option<TypeChecker>> = const { std::cell::RefCell::new(None) };
}

fn type_check(root: &Path, hooks_file: &Path, spec: &str, contents: &mut Vec<Content>) {
    let entry = normalize(&hooks_file.parent().unwrap_or(root).join(spec));
    let mut warnings = Vec::new();
    let mut notes = Vec::new();
    let mut files: Vec<Content> = Vec::new();
    if let Some(unchecked) = unchecked_types(root) {
        notes.push(format!("{} {unchecked}", shown(spec, 200)));
    } else {
        let answer = TYPE_CHECKER.with(|held| held.borrow().as_ref().map(|run| run(root, &entry)));
        let Some(answer) = answer.or_else(|| (!cfg!(test)).then(|| type_check_child(root, &entry))) else { return };
        if answer["kind"] == "findings" {
            for finding in answer["findings"].as_array().into_iter().flatten() {
                let message = shown(finding["message"].as_str().unwrap_or_default(), 1000);
                let Some(at) = finding.get("at").filter(|at| at.is_object()) else {
                    warnings.push(Issue::new(shown(&format!("modules.{spec}"), 200), message));
                    continue;
                };
                let file = root.join(shown(at["file"].as_str().unwrap_or_default(), 256));
                let issue = Issue::new(format!("line {}, column {}", at["line"], at["column"]), message);
                match files.iter_mut().find(|content| content.report.file == file) {
                    Some(content) => content.report.warnings.push(issue),
                    None => {
                        let mut content = Content::new(file, "hooks");
                        content.report.warnings.push(issue);
                        files.push(content);
                    }
                }
            }
            let left_out: Vec<String> = answer["leftOut"].as_array().into_iter().flatten()
                .map(|left| format!("{}, {}", left["name"].as_str().unwrap_or_default(), left["reason"].as_str().unwrap_or_default())).collect();
            if !left_out.is_empty() {
                notes.push(shown(&format!("not read: {}", left_out.join("; ")), 420));
            }
        } else {
            warnings.push(Issue::new(shown(&format!("modules.{spec}"), 200), shown(&unchecked_message(&answer), 420)));
        }
    }
    if !warnings.is_empty() || !notes.is_empty() {
        match contents.iter_mut().find(|content| content.report.kind == "hooks" && content.report.file == hooks_file) {
            Some(content) => {
                content.report.warnings.extend(warnings);
                content.notes.extend(notes);
            }
            None => {
                let mut content = Content::new(hooks_file.to_path_buf(), "hooks");
                content.report.warnings = warnings;
                content.notes = notes;
                contents.push(content);
            }
        }
    }
    contents.extend(files);
}

fn unchecked_types(root: &Path) -> Option<&'static str> {
    let text = std::fs::read_to_string(root.join(".claude-plugin").join("plugin.json")).ok()?;
    let dependencies = serde_json::from_str::<Value>(&text).ok()?.get("dependencies").cloned()?;
    match dependencies {
        Value::Array(list) if list.is_empty() => None,
        Value::Array(_) => Some("types: not checked (the mod names dependencies, whose contracts are laid as links out of the mod's folder; validate reads nothing outside it)"),
        _ => Some("types: not checked (the manifest's dependencies are not a list of plugins, so the contracts the mod is typed against are not known)"),
    }
}

fn unchecked_message(answer: &Value) -> String {
    let message = || answer["message"].as_str().unwrap_or_default().to_string();
    match answer["kind"].as_str().unwrap_or_default() {
        "refused" | "threw" => format!("not type-checked: {}", message()),
        "past-limit" if answer["limit"] == "time" => format!("not type-checked: the check ran past its limit of {} s", TYPE_CHECK_MS / 1000),
        "past-limit" => format!("not type-checked: the check ran past its limit of {} MiB", TYPE_CHECK_BYTES / 1_048_576),
        "no-runtime" => "not type-checked: this runtime cannot run the check".to_string(),
        _ => "not type-checked: the check ended without an answer".to_string(),
    }
}

fn type_answer(stdout: &str, timed_out: bool) -> Value {
    let answers: Vec<Value> = stdout.split('\n').filter_map(|line| line.strip_prefix(TYPE_REPORT))
        .filter_map(|text| serde_json::from_str::<Value>(text).ok())
        .filter(type_answer_shaped)
        .collect();
    answers.iter().find(|answer| answer["kind"] != "past-limit").or(answers.first()).cloned()
        .unwrap_or_else(|| if timed_out { json!({"kind": "past-limit", "limit": "time"}) } else { json!({"kind": "no-answer"}) })
}

fn type_answer_shaped(answer: &Value) -> bool {
    let text = |value: &Value| value.is_string();
    match answer["kind"].as_str() {
        Some("findings") => answer["findings"].as_array().is_some_and(|findings| findings.iter().all(|finding| {
            text(&finding["message"]) && match finding.get("at") {
                None => true,
                Some(at) => text(&at["file"]) && at["line"].is_number() && at["column"].is_number(),
            }
        })) && answer["leftOut"].as_array().is_some_and(|left| left.iter().all(|left| text(&left["name"]) && text(&left["reason"]))),
        Some("refused" | "threw") => text(&answer["message"]),
        Some("past-limit") => answer["limit"] == "memory",
        Some("no-runtime") => true,
        _ => false,
    }
}

fn type_check_child(root: &Path, entry: &Path) -> Value {
    use std::io::Read;
    let Ok(exe) = std::env::current_exe() else { return json!({"kind": "no-answer"}) };
    let mut command = crate::platform::command(exe);
    command.args(["plugin", "validate", "--module"]).arg(entry).arg(root).arg(TYPE_CHECK_BYTES.to_string())
        .env_clear()
        .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::null());
    command.envs(TYPE_CHECK_ENV.iter().filter_map(|name| std::env::var_os(name).map(|value| (*name, value))));
    if std::env::var_os("CLAUDE_CODE_MCP_SERVE_CHILD").is_some() {
        command.env("CLAUDE_CODE_MCP_SERVE_CHILD", "1");
    }
    let Ok(mut child) = command.spawn() else { return json!({"kind": "no-answer"}) };
    let Some(mut stdout) = child.stdout.take() else { return json!({"kind": "no-answer"}) };
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        let _ = (&mut stdout).take(TYPE_ANSWER_BYTES as u64).read_to_end(&mut out);
        out
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(TYPE_CHECK_MS);
    let mut timed_out = false;
    loop {
        match child.try_wait() {
            Ok(Some(_)) | Err(_) => break,
            Ok(None) if std::time::Instant::now() >= deadline => {
                timed_out = true;
                let _ = child.kill();
                let _ = child.wait();
                break;
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    }
    let out = reader.join().unwrap_or_default();
    type_answer(&String::from_utf8_lossy(&out), timed_out)
}

const MAY_DENY: [&str; 25] = [
    "tool.call", "tool.check", "tool.judge", "tool.run", "tool.offer", "agent.offer", "agent.spawn", "agent.report",
    "prompt.submit", "prompt.mention", "command.run", "config.set", "telemetry.log", "telemetry.mark", "vcs.isolate",
    "vcs.status", "vcs.release", "plugin.register", "session.receive", "session.append", "session.send",
    "session.compact", "session.load", "ui.scroll", "ui.focus",
];

fn gating_site(pattern: &str) -> bool {
    let glob = pattern == "*" || pattern.ends_with(".*") || pattern.starts_with('!');
    let selected: Vec<String> = if glob {
        crate::plugin_hooks::EVENTS.iter().map(|event| format!("classic.{event}"))
            .chain(crate::mods::HOOK_EVENTS.iter().map(|event| event.to_string()))
            .filter(|event| pattern_selects(pattern, event))
            .collect()
    } else {
        vec![pattern.to_string()]
    };
    selected.is_empty()
        || own_event(&pattern.replacen('*', "_", 1))
        || selected.iter().any(|event| !crate::mods::HOOK_EVENTS.contains(&event.as_str()) || MAY_DENY.contains(&event.as_str()))
}

fn own_event(event: &str) -> bool {
    static OWN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        let part = r"[[\p{ID_Start}$_]&&\P{Default_Ignorable_Code_Point}][[\p{ID_Continue}$]&&\P{Default_Ignorable_Code_Point}]*";
        regex::Regex::new(&format!(r"^{part}\.{part}$")).expect("static pattern")
    });
    OWN.is_match(event) && event.split_once('.').is_some_and(|(noun, _)| !CORE_NOUNS.contains(&noun))
        && !crate::mods::HOOK_EVENTS.contains(&event)
}

const CORE_NOUNS: [&str; 24] = [
    "ui", "theme", "model", "audio", "mcp", "session", "turn", "prompt", "tool", "command", "config", "telemetry",
    "agent", "fs", "store", "state", "clock", "http", "process", "settings", "env", "vcs", "wasm", "plugin",
];

fn module_notes(entry: &str, scan: &crate::mods::scan::ModuleScan, form: Option<&crate::hooks_engine_form::EngineForm>) -> (Vec<String>, Vec<Issue>, Value, Vec<Value>) {
    let mut events: Vec<String> = Vec::new();
    for hook in &scan.hooks {
        if !events.contains(&hook.pattern) {
            events.push(hook.pattern.clone());
        }
    }
    let hears = |event: &str| events.iter().any(|pattern| pattern_selects(pattern, event));
    let mut calls: std::collections::BTreeSet<String> = scan.calls.clone();
    for call in &scan.calls {
        let beneath: &[&str] = match call.as_str() {
            "fs.copy" | "fs.rename" => &["fs.read", "fs.write"],
            "fs.remove" => &["fs.write"],
            "http.stream" => &["http.fetch"],
            "model.stream" => &["model.complete"],
            "ui.browse" => &["process.run"],
            "process.open" | "process.send" | "process.end" | "process.read" | "process.signal" | "process.close" => &["process.spawn"],
            _ => &[],
        };
        calls.extend(beneath.iter().map(|call| call.to_string()));
    }
    let calls: Vec<String> = calls.into_iter().collect();
    let spelled = |noun: &str| -> Vec<String> { scan.registers.get(noun).map(|names| names.iter().cloned().collect()).unwrap_or_default() };
    let read = !scan.registers.is_empty();
    let unread: Vec<String> = REGISTERING_CALLS.iter().filter(|call| {
        let noun = call.split('.').next().unwrap_or_default();
        scan.unread_registers.contains(noun) || (**call != "tool.register" && hears(call)) || (calls.iter().any(|made| made == *call) && (!read || hears("engine.create")))
    }).map(|call| call.to_string()).collect();
    let spelled_hook = |hook: &crate::mods::scan::Hook| match &hook.matcher {
        None => hook.pattern.clone(),
        Some(matcher) => format!("{}{}", hook.pattern, matcher_shown(matcher)),
    };
    let mut shown_hooks: Vec<String> = scan.hooks.iter().map(|hook| {
        let spelled = spelled_hook(hook);
        let keys = default_keys(&hook.pattern, hook.matcher.as_ref());
        if keys.is_empty() { spelled } else { format!("{spelled} (default matcher key: {})", keys.join(", ")) }
    }).collect();
    if shown_hooks.is_empty() {
        shown_hooks.push("nothing".to_string());
    }
    let mut notes = note_list("hooks", &shown_hooks, "");
    let gating: Vec<&crate::mods::scan::Hook> = scan.hooks.iter().filter(|hook| gating_site(&hook.pattern)).collect();
    notes.extend(gating.iter().map(|hook| format!("gating hook {} .catch: {}", if hook.has_catch { "with" } else { "without" }, spelled_hook(hook))));
    if hears("command.register") {
        notes.push("may have a command, its own or another plugin's, answer with no plugin name".to_string());
    }
    let mut on_dollar: Vec<String> = calls.iter().map(|call| format!("$.{call}")).collect();
    if on_dollar.is_empty() {
        on_dollar.push("nothing on $".to_string());
    }
    notes.extend(note_list("calls", &on_dollar, ""));
    for noun in ["command", "tool", "agent"] {
        notes.extend(note_list(&format!("spelled at $.{noun}.register"), &spelled(noun), ""));
    }
    notes.extend(note_list("may register what it does not spell at", &unread.iter().map(|call| format!("$.{call}")).collect::<Vec<_>>(), ""));
    let mut accesses = |label: &str, names: Vec<String>| {
        if names.is_empty() {
            notes.push(format!("{label}: nothing"));
        } else {
            notes.extend(note_list(label, &names, ""));
        }
    };
    if !scan.env_reads.is_empty() || !scan.env_writes.is_empty() {
        accesses("env writes", scan.env_writes.iter().cloned().collect());
        accesses("env reads", scan.env_reads.iter().cloned().collect());
    }
    if !scan.state_reads.is_empty() || !scan.state_writes.is_empty() {
        for (label, keys) in [("state writes", &scan.state_writes), ("state reads", &scan.state_reads)] {
            accesses(label, keys.iter().map(|(plugin, key)| format!("{plugin}.{key}")).collect());
        }
    }
    if hears("ui.toast") {
        notes.push("may draw a footer line with no plugin name".to_string());
    }
    if scan.hooks.iter().any(|hook| takes_enter(&hook.pattern, hook.matcher.as_ref())) {
        notes.push("may take Enter in the prompt box".to_string());
    }
    let core: Vec<&str> = ["ui", "theme", "model", "audio", "mcp", "session", "turn", "prompt", "tool", "command", "config", "telemetry", "agent", "fs",
        "store", "state", "clock", "http", "process", "settings", "env", "vcs", "wasm", "plugin"].to_vec();
    let nouns = match form {
        None => json!({"adds": [], "addsUnlessThere": [], "withholds": [], "replaces": []}),
        Some(crate::hooks_engine_form::EngineForm::Outside(_)) => Value::Null,
        Some(crate::hooks_engine_form::EngineForm::InForm(form)) => {
            let adds: Vec<&String> = form.added.iter().filter(|noun| !core.contains(&noun.as_str())).collect();
            let replaces: Vec<&String> = form.added.iter().filter(|noun| core.contains(&noun.as_str())).collect();
            let withholds = match &form.withheld {
                crate::hooks_engine_form::Withheld::Everything => json!("everything"),
                crate::hooks_engine_form::Withheld::Nouns(withheld) => json!(withheld.iter().filter(|noun| *noun != "plugin").collect::<Vec<_>>()),
            };
            let mut made = json!({"adds": adds, "addsUnlessThere": form.added_unless_there, "withholds": withholds, "replaces": replaces});
            if !form.streams.is_empty() {
                made["streams"] = json!(form.streams);
            }
            made
        }
    };
    if events.iter().any(|event| event == "engine.create") && !nouns.is_null() {
        let names = |key: &str| -> Vec<String> { nouns[key].as_array().map(|items| items.iter().filter_map(Value::as_str).map(noun_shown).collect()).unwrap_or_default() };
        let (adds, unless) = (names("adds"), names("addsUnlessThere"));
        if adds.is_empty() && unless.is_empty() {
            notes.push("adds to $: nothing".to_string());
        } else {
            notes.extend(note_list("adds to $", &adds, ""));
        }
        notes.extend(note_list("adds to $ unless it's there", &unless, ""));
        let streams: Vec<String> = names_of(&nouns["streams"]).iter().map(|stream| {
            let (noun, method) = stream.rsplit_once('.').unwrap_or((stream.as_str(), ""));
            format!("{}.{}", noun_shown(noun), if method == "*" { "* (may: written elsewhere)".to_string() } else { noun_shown(method) })
        }).collect();
        notes.extend(note_list("streams on $", &streams, ""));
        let withholds = if nouns["withholds"] == "everything" { vec!["everything beneath it".to_string()] } else { names("withholds") };
        if withholds.is_empty() {
            notes.push("withholds from $: nothing".to_string());
        } else {
            notes.extend(note_list("withholds from $", &withholds, " (in the user or builtin tier, the fold refuses this and unloads the module)"));
        }
        notes.extend(note_list("replaces on $", &names("replaces"), " (the fold refuses this and unloads the module)"));
    }
    let mut warnings: Vec<Issue> = scan.hooks.iter().filter(|hook| hook.pattern == "ui.render").filter_map(|hook| {
        let matcher = hook.matcher.as_ref()?;
        let problem = render_matcher_problem(matcher)?;
        Some(Issue::new(format!("modules.{entry}"), format!("{problem} (on {}{})", hook.pattern, matcher_shown(matcher))))
    }).collect();
    warnings.extend(calls.iter().filter(|call| STAFF_CALLS.contains(&call.as_str()))
        .map(|call| Issue::new(format!("modules.{entry}"), format!("$.{call} is not a call of this build"))));
    let report = json!({
        "module": entry,
        "uses": {
            "events": events, "calls": calls,
            "env": {"reads": scan.env_reads, "writes": scan.env_writes}, "state": scan.state(),
            "hosts": scan.hosts(),
            "registers": {"command": spelled("command"), "tool": spelled("tool"), "agent": spelled("agent"), "unread": unread},
        },
        "hooks": scan.hooks.iter().map(|hook| json!({
            "pattern": hook.pattern, "matcher": matcher_json(hook.matcher.as_ref()),
            "defaultKeys": default_keys(&hook.pattern, hook.matcher.as_ref()), "isGate": gating_site(&hook.pattern), "hasCatch": hook.has_catch,
        })).collect::<Vec<_>>(),
        "nextTo": [], "telemetry": [], "clients": [], "breaksPromptCache": false,
        "nouns": nouns, "shaders": [],
    });
    let gating_hooks = gating.iter().map(|hook| json!({"module": entry, "pattern": hook.pattern, "hook": spelled_hook(hook), "hasCatch": hook.has_catch})).collect();
    (notes, warnings, report, gating_hooks)
}

fn names_of(value: &Value) -> Vec<String> {
    value.as_array().map(|items| items.iter().filter_map(Value::as_str).map(str::to_string).collect()).unwrap_or_default()
}

fn declared_options(manifest: &Value) -> HashSet<String> {
    let mut keys = HashSet::new();
    if let Some(options) = manifest.get("userConfig").and_then(Value::as_object) {
        keys.extend(options.keys().cloned());
    }
    for channel in manifest.get("channels").and_then(Value::as_array).into_iter().flatten() {
        if let Some(options) = channel.get("userConfig").and_then(Value::as_object) {
            keys.extend(options.keys().cloned());
        }
    }
    keys
}

fn user_config_references(text: &str) -> Vec<String> {
    static OPTION: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.([^}]+)\}").expect("static regex"));
    OPTION.captures_iter(text).map(|captures| captures[1].to_string()).collect()
}

fn server_strings(server: &Value) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let remote = matches!(server.get("type").and_then(Value::as_str), Some("http" | "streamable-http" | "sse" | "ws"));
    if !remote {
        if let Some(command) = server.get("command").and_then(Value::as_str) {
            out.push(("command".to_string(), command.to_string()));
        }
        if let Some(args) = server.get("args").and_then(Value::as_array) {
            for (index, arg) in args.iter().enumerate() {
                if let Some(arg) = arg.as_str() {
                    out.push((format!("args[{index}]"), arg.to_string()));
                }
            }
        }
        if let Some(env) = server.get("env").and_then(Value::as_object) {
            for (key, value) in env {
                if let Some(value) = value.as_str() {
                    out.push((format!("env.{key}"), value.to_string()));
                }
            }
        }
    } else {
        for field in ["url", "headersHelper"] {
            if let Some(value) = server.get(field).and_then(Value::as_str) {
                out.push((field.to_string(), value.to_string()));
            }
        }
        if let Some(headers) = server.get("headers").and_then(Value::as_object) {
            for (key, value) in headers {
                if let Some(value) = value.as_str() {
                    out.push((format!("headers.{key}"), value.to_string()));
                }
            }
        }
    }
    out
}

fn check_option_references(prefix: &str, server: &Value, declared: &HashSet<String>, content: &mut Content) {
    for (field, value) in server_strings(server) {
        let references = user_config_references(&value);
        if references.is_empty() {
            continue;
        }
        let path = format!("{prefix}.{}", field.chars().take(64).collect::<String>());
        if field == "headersHelper" {
            content.report.errors.push(Issue::new(
                path,
                "headersHelper references ${user_config.*}. Options are never substituted into headersHelper: the plugin loader refuses the server when the plugin declares any options (the value would be spliced into a shell command), and otherwise the literal text reaches the shell. Read the value inside the helper script instead (for example from a variable set in the server's \"env\" block).",
            ));
            continue;
        }
        for key in references {
            if declared.contains(&key) {
                continue;
            }
            let key = key.chars().take(64).collect::<String>();
            content.report.errors.push(Issue::new(
                path.clone(),
                format!("references ${{user_config.{key}}}, which plugin.json does not declare under \"userConfig\" (or in this server's \"channels\" entry), so on a fresh install it cannot resolve: the loader drops the server or passes the literal text through. Declare the option or fix the key."),
            ));
        }
    }
}

fn check_mcp_servers(value: &Value, content: &mut Content, declared: &HashSet<String>, directory: &mut Directory, mut manifest_warnings: Option<&mut Vec<Issue>>) {
    if let Some(servers) = value.get("mcpServers").unwrap_or(value).as_object() {
        for (name, server) in servers {
            check_option_references(&format!("mcpServers.{name}"), server, declared, content);
            match serde_json::from_value::<crate::mcp::ServerConfig>(server.clone()) {
                Ok(config) => {
                    let type_error = match config.kind.as_deref() {
                        None if config.url.is_some() && config.command.is_none() => Some("server has a \"url\" but no \"type\". Remote servers must set \"type\" to \"http\" (or \"sse\" / \"ws\"); without it the entry is parsed as a stdio server, fails for lacking \"command\", and is silently dropped at load.".to_string()),
                        Some(kind) if !matches!(kind, "stdio" | "http" | "sse" | "ws" | "streamable-http") => Some(format!("unknown server type \"{kind}\" — expected \"stdio\" (or no type) for a local command, or \"http\", \"sse\", \"ws\" for a remote server. The plugin loader silently drops this server at load.")),
                        _ => None,
                    };
                    if let Some(error) = type_error {
                        content.report.errors.push(Issue::new(format!("mcpServers.{name}.type"), error));
                        directory.undecided("MCPJSON_UNPARSEABLE");
                    } else if matches!(config.kind.as_deref(), Some("http" | "sse" | "streamable-http")) && config.url.as_deref().is_some_and(|url| !url.is_empty()) {
                        directory.remote_service_seen = true;
                    }
                    let remote = matches!(config.kind.as_deref(), Some("http" | "streamable-http" | "sse" | "ws"));
                    if server.get("network").is_some() {
                        let warnings = manifest_warnings.as_deref_mut().unwrap_or(&mut content.report.warnings);
                        check_network(server, &format!("mcpServers.{name}.network"), remote, warnings);
                    }
                    if let Some(warning) = config.url.as_deref().filter(|url| remote && !url.trim().is_empty()).and_then(insecure_url) {
                        content.report.warnings.push(Issue::new(format!("mcpServers.{name}.url"), warning));
                    }
                }
                Err(error) => {
                    content.report.errors.push(Issue::new(format!("mcpServers.{name}"), format!("Invalid MCP server configuration: {error}")));
                    directory.undecided("MCPJSON_UNPARSEABLE");
                }
            }
        }
    } else {
        directory.undecided("MCPJSON_UNPARSEABLE");
        content.report.errors.push(Issue::new("mcpServers", "MCP servers must be a JSON object."));
    }
}

fn insecure_url(url: &str) -> Option<String> {
    static PLACEHOLDER: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{[^}$]+\}").expect("placeholder pattern"));
    let probe = |host: &str, fallback: &str| {
        reqwest::Url::parse(&PLACEHOLDER.replace_all(url, host)).or_else(|_| reqwest::Url::parse(&PLACEHOLDER.replace_all(url, fallback))).ok()
    };
    let (first, second) = (probe("probe-a.invalid", "1")?, probe("probe-b.invalid", "2")?);
    let host = first.host_str().unwrap_or("").to_string();
    if host != second.host_str().unwrap_or("") {
        return None;
    }
    let (scheme, secure) = match first.scheme() {
        "http" => ("http", "https"),
        "ws" => ("ws", "wss"),
        _ => return None,
    };
    if matches!(host.as_str(), "localhost" | "127.0.0.1" | "::1" | "[::1]") || host.ends_with(".localhost") {
        return None;
    }
    Some(format!("url uses {scheme}:// to a non-loopback host \u{2014} requests, headers and any credentials travel in cleartext. Use {secure}://; plugin directories may reject insecure remote server urls."))
}

fn read_monitor_file(path: &Path, budget: &mut ScanBudget) -> Option<Vec<Value>> {
    let bytes = budget.read(path, MAX_FILE_BYTES).ok()?;
    let text = String::from_utf8(bytes).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    value.as_array().cloned()
}

fn check_monitors(root: &Path, manifest: &Value, declared: &HashSet<String>, budget: &mut ScanBudget) -> Content {
    let mut content = Content::new(root.join(".claude-plugin").join("plugin.json"), "monitors");
    let manifest_monitors = manifest
        .get("experimental")
        .and_then(|value| value.get("monitors"))
        .filter(|value| !value.is_null())
        .or_else(|| manifest.get("monitors").filter(|value| !value.is_null()));
    let monitors: Vec<Value> = match manifest_monitors {
        Some(Value::Array(items)) => items.clone(),
        Some(Value::String(relative)) => {
            let Some(path) = plugin_path(root, relative) else { return content };
            let Some(items) = read_monitor_file(&path, budget) else { return content };
            content.report.file = path;
            items
        }
        None => {
            let Some(path) = plugin_path(root, "monitors/monitors.json") else { return content };
            let Some(items) = read_monitor_file(&path, budget) else { return content };
            content.report.file = path;
            items
        }
        Some(_) => return content,
    };
    let plugin = manifest.get("name").and_then(Value::as_str).unwrap_or("").to_string();
    for (index, monitor) in monitors.iter().enumerate() {
        let Some(command) = monitor.get("command").and_then(Value::as_str) else { continue };
        if declared.is_empty() || user_config_references(command).is_empty() {
            continue;
        }
        let name = monitor.get("name").and_then(Value::as_str).filter(|name| !name.is_empty()).map(str::to_string).unwrap_or_else(|| format!("#{}", index + 1));
        content.report.errors.push(Issue::new(
            format!("monitors.{name}.command"),
            format!("Monitor \"{name}\" from plugin {plugin} references ${{user_config.*}} in its command. The substituted value would be passed to a shell. Monitor commands cannot safely reference ${{user_config.*}}; have the monitor script read the value from a config file or prompt instead."),
        ));
    }
    content
}

fn scan_contents(root: &Path, report: &mut Report, directory: &mut Directory) -> Vec<Content> {
    let mut contents = Vec::new();
    let mut budget = ScanBudget::default();
    let Some(manifest) = report.manifest.as_ref() else { return contents };
    let declared = declared_options(manifest);
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            let lower = name.to_lowercase();
            if !entry.file_type().is_ok_and(|kind| kind.is_file()) || !matches!(lower.as_str(), "claude.md" | "claude.local.md") {
                continue;
            }
            let advice = if lower == "claude.local.md" { "Remove it from the plugin root." } else { "To ship context with your plugin, use a skill (skills/<name>/SKILL.md) instead." };
            let mut content = Content::new(root.join(&name), "plugin");
            content.report.warnings.push(Issue::new("root", format!("{name} at the plugin root is not loaded as project context. {advice}")));
            contents.push(content);
        }
    }
    for (folder, kind) in [("skills", "skill"), ("agents", "agent"), ("commands", "command")] {
        let standard = plugin_path(root, folder);
        if let Some(folder) = &standard {
            markdown_files(folder, root, kind, 0, &mut contents, directory, &mut budget);
        } else {
            directory.undecided("COMPONENT_FILES_UNREAD");
        }
        let entries: &[Value] = match manifest.get(folder) {
            Some(Value::Array(entries)) => entries,
            Some(entry) => std::slice::from_ref(entry),
            None => &[],
        };
        for entry in entries {
            if budget.entries >= MAX_SCAN_ENTRIES {
                directory.undecided("COMPONENT_FILES_UNREAD");
                directory.notes.push(format!("Remaining plugin.json {folder} paths were not checked because the component collection budget was exhausted."));
                break;
            }
            budget.entries += 1;
            let Some(relative) = entry.as_str() else {
                directory.undecided("COMPONENT_FILES_UNREAD");
                directory.notes.push(format!("plugin.json's {folder} entry is not a path; its component contents were not checked."));
                continue;
            };
            if crate::plugin_containment::into_mcpb_cache(root, &normalize(&root.join(relative))) {
                report.errors.push(Issue::new(folder, format!("Path not loaded: {relative}: {}", crate::plugin_containment::INTO_MCPB_CACHE)));
                continue;
            }
            let Some(path) = plugin_path(root, relative) else {
                report.errors.push(Issue::new(folder, format!("Path must stay inside the plugin: {relative}")));
                directory.undecided("COMPONENT_FILES_UNREAD");
                continue;
            };
            if !path.exists() {
                report.errors.push(Issue::new(folder, format!("Path not found: {relative}")));
            } else if folder == "skills" && !path.is_dir() {
                let at = Path::new(relative);
                let parent = at.parent().map(|parent| parent.to_string_lossy().into_owned()).filter(|parent| !parent.is_empty()).unwrap_or_else(|| ".".into());
                let named_skill = at.file_name().is_some_and(|name| name.to_string_lossy().to_lowercase() == "skill.md");
                let hint = match (named_skill, parent.as_str()) {
                    (false, _) => String::new(),
                    (true, ".") => " \u{2014} point to the plugin root '.' instead".into(),
                    (true, parent) => format!(" \u{2014} point to the parent directory '{parent}' instead"),
                };
                report.errors.push(Issue::new(folder, format!("Path is a file; skills entries must be directories containing SKILL.md{hint}: {relative}")));
            } else if standard.as_ref().is_some_and(|standard| path.starts_with(standard)) {
                continue;
            } else if path.is_dir() {
                markdown_files(&path, root, kind, 0, &mut contents, directory, &mut budget);
            } else if path.is_file() {
                let content = markdown_content(path, kind, directory, &mut budget);
                if content.has_diagnostics() {
                    contents.push(content);
                }
            } else {
                directory.undecided("COMPONENT_FILES_UNREAD");
                directory.notes.push(format!("{relative} is not a regular component file or folder; it was not read."));
            }
        }
    }
    for (field, kind, standard) in [("mcpServers", "mcp", ".mcp.json"), ("hooks", "hooks", "hooks/hooks.json")] {
        let field_value = manifest.get(field);
        let entries: &[Value] = match field_value {
            Some(Value::Array(entries)) => entries,
            Some(entry) => std::slice::from_ref(entry),
            None => &[],
        };
        let mut files = Vec::new();
        match std::fs::symlink_metadata(root.join(standard)) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && plugin_path(root, standard).is_some() => {}
            _ => match plugin_path(root, standard) {
                Some(path) => files.push(path),
                None => {
                    let path = root.join(standard);
                    let mut content = Content::new(path, kind);
                    content.report.errors.push(Issue::new("file", "Default configuration could not be resolved safely inside the plugin; it was not read."));
                    directory.undecided(if kind == "hooks" { "HOOKS_FILE_UNREAD" } else { "MCP_FILE_UNREAD" });
                    contents.push(content);
                }
            },
        }
        let mut listed = Vec::new();
        for (index, entry) in entries.iter().enumerate() {
            if index >= MAX_COMPONENT_FILES {
                directory.undecided(if kind == "hooks" { "HOOKS_FILE_UNREAD" } else { "MCP_FILE_UNREAD" });
                directory.notes.push(format!("The remaining {} plugin.json {field} entries were not examined because the configuration collection budget was exhausted.", entries.len() - index));
                break;
            }
            let Some(relative) = entry.as_str() else {
                if !entry.is_object() {
                    report.errors.push(Issue::new(field, format!("Invalid input: expected string or object, received {}", kind_of(Some(entry)))));
                } else if kind == "hooks" {
                    match crate::plugin_hooks::inline_hooks(entry.clone()) {
                        Ok(Some(hooks)) => directory.remote_service_seen |= crate::mods::register_judging::hook_entries(&hooks).iter().any(|hook| hook["type"] == "http"),
                        Ok(None) => {}
                        Err(_) => directory.undecided("HOOKS_SCHEMA_INVALID"),
                    }
                } else if kind == "mcp" {
                    let mut content = Content::new(report.file.clone(), kind);
                    check_mcp_servers(entry, &mut content, &declared, directory, Some(&mut report.warnings));
                    if content.has_diagnostics() {
                        contents.push(content);
                    }
                }
                continue;
            };
            if crate::plugin_containment::into_mcpb_cache(root, &normalize(&root.join(relative))) {
                report.errors.push(Issue::new(field, format!("Path not loaded: {relative}: {}", crate::plugin_containment::INTO_MCPB_CACHE)));
                continue;
            }
            let Some(path) = plugin_path(root, relative) else {
                report.errors.push(Issue::new(field, format!("Path must stay inside the plugin: {relative}")));
                directory.undecided(if kind == "hooks" { "HOOKS_FILE_UNREAD" } else { "MCP_FILE_UNREAD" });
                continue;
            };
            if !path.exists() {
                report.errors.push(Issue::new(if kind == "hooks" || manifest.get(field).is_some_and(Value::is_array) { format!("{field}[{index}]") } else { field.to_string() },
                    format!("Path not found: {relative}. {}", if kind == "hooks" { "The runtime loader will report this as a load failure." } else { "The plugin loader skips a missing MCP servers file without reporting it, so none of its servers will load." })));
                continue;
            }
            listed.push((relative.strip_prefix("./").unwrap_or(relative).to_string(), path));
        }
        let mut omitted = Vec::new();
        for (relative, path) in &listed {
            if files.contains(path) {
                continue;
            }
            if files.len() < 16 {
                files.push(path.clone());
            } else {
                omitted.push(relative.as_str());
            }
        }
        if !omitted.is_empty() {
            let codes: &[&'static str] = if kind == "hooks" { &["HOOKS_FILE_UNREAD", "PRIVACY_URL_MISSING"] } else { &["MCP_FILE_UNREAD", "MCPJSON_UNPARSEABLE", "PRIVACY_URL_MISSING"] };
            for code in codes {
                directory.undecided(code);
            }
            directory.notes.push(format!("These checks read at most 16 of the files that plugin.json lists for MCP servers and 16 of those it lists for hooks. Not checked at all: {} listed for {} ({}). For the files left out these directory rules are undecided: {}. List at most 16 files of each kind, or --profile directory fails the run; and set `privacyPolicyUrl` in plugin.json if the plugin connects to a remote service.",
                omitted.len(), if kind == "hooks" { "hooks" } else { "MCP servers" }, omitted.join(", "), codes.join(", ")));
            if kind == "mcp" {
                let mut content = Content::new(report.file.clone(), kind);
                content.report.warnings.push(Issue::new("directory", format!("plugin.json names more than 16 MCP server files; {} file past that limit were not examined. The plugin loader reads them all, so validate those files separately.", omitted.len())));
                contents.push(content);
            }
        }
        let mut naming = 0;
        let mut typed = None;
        for path in files {
            let content = config_content(root, path, kind, manifest, &declared, directory, &mut budget);
            let specs = if kind == "hooks" && content.modules.is_some() { hooks_file_modules(&content.report.file).unwrap_or_default() } else { Vec::new() };
            if !specs.is_empty() {
                naming += 1;
            }
            if content.report.errors.is_empty() {
                if let Some(spec) = specs.iter().rev().find(|spec| [".ts", ".tsx", ".mts", ".cts"].iter().any(|suffix| spec.ends_with(suffix))) {
                    typed = Some((content.report.file.clone(), spec.clone()));
                }
            }
            if content.has_diagnostics() {
                contents.push(content);
            }
        }
        if let (1, Some((hooks_file, spec))) = (naming, typed) {
            type_check(root, &hooks_file, &spec, &mut contents);
        }
    }
    let content = check_monitors(root, manifest, &declared, &mut budget);
    if content.has_diagnostics() {
        contents.push(content);
    }
    let settings_notes = std::fs::read_to_string(root.join("settings.json")).ok()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok())
        .map(|settings| deprecated_setting_notes(Some(&settings)))
        .unwrap_or_default();
    if !settings_notes.is_empty() {
        let mut content = Content::new(PathBuf::from("settings.json"), "plugin");
        content.notes = settings_notes;
        contents.push(content);
    }
    if let Ok(entries) = std::fs::read_dir(root) {
        for entry in entries.flatten().filter(|e| e.file_name().eq_ignore_ascii_case("bin")) {
            let listed = match entry.file_type() {
                Ok(kind) if kind.is_dir() => std::fs::read_dir(entry.path()).is_ok_and(|files| files.flatten().any(|f| {
                    !matches!(f.file_name().to_str(), Some(".DS_Store" | "Thumbs.db" | "desktop.ini" | "__MACOSX"))
                })),
                Ok(kind) => kind.is_symlink(),
                Err(_) => true,
            };
            if listed {
                let mut bin = Content::new(root.join("bin"), "plugin");
                bin.notes.push(BIN_NOTE.to_string());
                contents.push(bin);
                break;
            }
        }
    }
    // A collection-limit refusal keeps privacy undecided even if an earlier file was remote.
    if !directory.undecided.contains(&"PRIVACY_URL_MISSING") {
        if directory.remote_service_seen && (directory.privacy_url.is_none() || directory.privacy_from_readme) {
            let readme_url = directory.privacy_url.clone().filter(|_| directory.privacy_from_readme);
            directory.findings.push(privacy_finding(readme_url.as_deref()));
        } else if !directory.remote_service_seen && directory.privacy_url.is_none()
            && directory.undecided.iter().any(|rule| *rule != "LICENSE_UNREAD") {
            directory.undecided("PRIVACY_URL_MISSING");
            directory.notes.push(PRIVACY_UNDECIDED.to_string());
        }
    }
    contents
}

use crate::util::counted as plural;

fn print_issues(heading: &str, issues: &[Issue], lead: &str) {
    println!("{heading}\n");
    for issue in issues {
        if issue.path.is_empty() {
            println!("  {lead} {}", issue.message);
        } else {
            println!("  {lead} {}: {}", issue.path, issue.message);
        }
    }
    println!();
}

struct Checked {
    report: Report,
    contents: Vec<Content>,
    folder: Option<PathBuf>,
    findings: Option<Directory>,
    advice: Vec<Advice>,
    directory_failure: Option<String>,
    has_errors: bool,
    has_warnings: bool,
    components: bool,
    profile_note: Option<String>,
    plugin_root: Option<PathBuf>,
}

const PROFILE_FOLDER: &str = "one with .claude-plugin/plugin.json, or one with no plugin.json and a skills/<name>/SKILL.md; a symbolic link in place of the folder, of skills, of <name> or of SKILL.md does not count, and SKILL.md must be a file";

fn check(target: PathBuf, profile: Option<&str>) -> Checked {
    if target.is_dir()
        && !target.join(".claude-plugin").join("marketplace.json").is_file()
        && !target.join(".claude-plugin").join("plugin.json").is_file()
    {
        let skills_tree = skills_tree_folder(&target);
        if let Some(contents) = components_in(&target).or_else(|| skills_tree.then(Vec::new)) {
            let has_errors = contents.iter().any(|content| !content.report.errors.is_empty());
            let has_warnings = contents.iter().any(|content| !content.report.warnings.is_empty());
            if skills_tree {
                // The directory accepts a skills tree as a plugin, so its
                // checks run with no manifest and the folder's name.
                let mut directory = directory_findings(&target, &json!({}));
                directory.findings.push(manifest_not_found());
                unnamed_folder_note(&target, &mut directory);
                settle_directory(&target, &mut directory, profile);
                let directory_failure = directory.failure(profile == Some("directory"));
                let has_warnings = has_warnings
                    || (profile == Some("directory") && directory.findings.iter().any(|finding| finding.severity == "warning"));
                return Checked {
                    report: Report { file: target.clone(), kind: "plugin", errors: Vec::new(), warnings: Vec::new(), notes: Vec::new(), manifest: None },
                    contents,
                    folder: Some(target),
                    findings: Some(directory),
                    advice: Vec::new(),
                    directory_failure,
                    has_errors,
                    has_warnings,
                    components: true,
                    profile_note: None,
                    plugin_root: None,
                };
            }
            let (directory_failure, profile_note) = if profile == Some("directory") {
                (
                    Some("--profile directory needs a plugin folder".to_string()),
                    Some(format!("--profile directory needs a plugin folder ({PROFILE_FOLDER}). None of the plugin directory's rules were checked.")),
                )
            } else {
                (None, None)
            };
            return Checked {
                report: Report { file: target, kind: "plugin", errors: Vec::new(), warnings: Vec::new(), notes: Vec::new(), manifest: None },
                contents,
                folder: None,
                findings: None,
                advice: Vec::new(),
                directory_failure,
                has_errors,
                has_warnings,
                components: true,
                profile_note,
                plugin_root: None,
            };
        }
    }
    let mut report = if target.is_dir() {
        let marketplace = target.join(".claude-plugin").join("marketplace.json");
        let plugin = target.join(".claude-plugin").join("plugin.json");
        if marketplace.is_file() {
            validate_marketplace_file(&marketplace)
        } else if plugin.is_file() {
            validate_plugin_file(&plugin)
        } else {
            Report {
                file: target.clone(),
                kind: "plugin",
                errors: vec![Issue::new(
                    "directory",
                    "No manifest found in directory. Expected .claude-plugin/marketplace.json or .claude-plugin/plugin.json",
                )],
                warnings: Vec::new(),
                notes: Vec::new(),
                manifest: None,
            }
        }
    } else if target.file_name().is_some_and(|name| name == "marketplace.json") {
        validate_marketplace_file(&target)
    } else {
        validate_plugin_file(&target)
    };
    let folder = report.file.parent().and_then(Path::parent).map(Path::to_path_buf);
    let mut findings = match (&report.manifest, &folder) {
        (Some(manifest), Some(folder)) if report.kind == "plugin" => Some(directory_findings(folder, manifest)),
        _ => None,
    };
    if let Some(directory) = findings.as_mut().filter(|_| starts_with_bom(&report.file)) {
        directory.findings.insert(0, manifest_bom_finding());
    }
    let contents = match (&folder, &mut findings) {
        (Some(folder), Some(directory)) => scan_contents(folder, &mut report, directory),
        _ => Vec::new(),
    };
    let in_manifest_folder = report.file.parent().and_then(Path::file_name).is_some_and(|name| name == ".claude-plugin");
    let plugin_root = folder.clone().filter(|folder| {
        in_manifest_folder
            && match report.kind {
                "plugin" => true,
                "marketplace" => target == *folder && std::fs::symlink_metadata(folder.join(".claude-plugin").join("plugin.json")).is_ok(),
                _ => false,
            }
    });
    let clean = report.errors.is_empty() && contents.iter().all(|content| content.report.errors.is_empty());
    let advice = match (&report.manifest, &folder) {
        (Some(manifest), Some(folder)) if report.kind == "plugin" && in_manifest_folder && clean => readme_advice(folder, manifest),
        (_, Some(folder)) if report.kind == "marketplace" && in_manifest_folder && clean && target == *folder => marketplace_readme_advice(&report.file),
        _ => Vec::new(),
    };
    if let (Some(folder), Some(directory)) = (&folder, &mut findings) {
        settle_directory(folder, directory, profile);
    }
    let directory_failure = findings.as_ref().and_then(|directory| directory.failure(profile == Some("directory")));
    let has_errors = !report.errors.is_empty() || contents.iter().any(|content| !content.report.errors.is_empty());
    let has_warnings = !report.warnings.is_empty() || contents.iter().any(|content| !content.report.warnings.is_empty())
        || (profile == Some("directory") && findings.as_ref().is_some_and(|directory| directory.findings.iter().any(|finding| finding.severity == "warning")));
    Checked { report, contents, folder, findings, advice, directory_failure, has_errors, has_warnings, components: false, profile_note: None, plugin_root }
}

/// Adds the system-file scan, drops repeated findings, orders them refused,
/// warning, note, and says why `--profile directory` fails an undecided run.
fn settle_directory(folder: &Path, directory: &mut Directory, profile: Option<&str>) {
    os_metadata(folder, directory);
    let mut seen = std::collections::HashSet::new();
    directory.findings.retain(|finding| seen.insert((finding.code, finding.file.clone(), finding.field, finding.message.clone())));
    directory.findings.sort_by_key(|finding| if finding.blocking { 0 } else if finding.severity == "info" { 2 } else { 1 });
    if profile == Some("directory") && !directory.undecided.is_empty() {
        directory.notes.push(PROFILE_UNDECIDED.to_string());
    }
}

fn directory_report(findings: &Directory, folder: &Path, profile: Option<&str>, lead: &str) -> Vec<String> {
    let mut out = vec![
        format!(
            "Plugin directory checks for {}. The plugin directory is the catalog that plugins are submitted to; this is a subset of what it runs.",
            folder.display()
        ),
        String::new(),
    ];
    let refused: Vec<_> = findings.findings.iter().filter(|finding| finding.blocking).collect();
    let advisory: Vec<_> = findings.findings.iter().filter(|finding| finding.severity == "warning").collect();
    let informational: Vec<_> = findings.findings.iter().filter(|finding| finding.severity == "info").collect();
    let show = |out: &mut Vec<String>, finding: &Finding| {
        let place = [finding.file.as_str(), finding.field].into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" ");
        let place = if place.is_empty() { place } else { format!("{place}: ") };
        let label = if finding.title.is_empty() { finding.code.to_string() } else { format!("{} ({})", finding.title, finding.code) };
        out.push(format!("  {lead} {place}{label}. {}", finding.message));
        if let Some(fix) = &finding.fix {
            out.push(format!("    Fix: {fix}"));
        }
    };
    let group = |out: &mut Vec<String>, heading: String, group: &[&Finding]| {
        if group.is_empty() {
            return;
        }
        out.push(heading);
        out.push(String::new());
        group.iter().for_each(|finding| show(out, finding));
        out.push(String::new());
    };
    group(&mut out, format!("{CROSS} Found {} the plugin directory refuses a submission for:", plural(refused.len(), "problem", "problems")), &refused);
    group(&mut out, format!("{WARN} Found {}:", plural(advisory.len(), "plugin directory warning", "plugin directory warnings")), &advisory);
    group(&mut out, format!("{INFO} Found {}:", plural(informational.len(), "plugin directory note", "plugin directory notes")), &informational);
    if !findings.notes.is_empty() {
        out.push("About these checks:".into());
        out.push(String::new());
        out.extend(findings.notes.iter().map(|note| format!("  {lead} {note}")));
        out.push(String::new());
    }
    if findings.findings.is_empty() {
        if findings.incomplete {
            out.push("These checks found nothing to report in what they looked at. The notes above say what they did not look at or apply.".into());
        } else {
            out.push(format!("{TICK} These checks found nothing to report"));
        }
        out.push(String::new());
    } else if profile != Some("directory") {
        let advice = if refused.is_empty() { "" } else { " To fail on problems the directory refuses a submission for, run this command with --profile directory." };
        out.push(format!("These plugin directory checks do not change the result below.{advice}"));
        out.push(String::new());
    }
    out.push("The directory also runs a safety scan and a policy review that this command does not.".into());
    out.push(String::new());
    out
}

fn advice_report(advice: &[Advice], lead: &str) -> Vec<String> {
    if advice.is_empty() {
        return Vec::new();
    }
    let mut out = vec!["\u{2139} Advice (does not change the verdict):".to_string(), String::new()];
    for item in advice {
        out.push(format!("  {lead} {}: {}", item.file, item.message));
        out.push(format!("      {}", item.install_line));
    }
    out.push(String::new());
    out
}

const LIST_TEXT_LIMIT: usize = 131_072;
const LIST_TIME_LIMIT: std::time::Duration = std::time::Duration::from_secs(10);
const MARKETPLACE_LIMIT: u64 = 5_242_880;
const SERVER_OPTION_FIELDS: [&str; 5] = ["env", "headers", "url", "settings", "initializationOptions"];
const HOST_ONLY_TYPES: [&str; 4] = ["sdk", "sse-ide", "ws-ide", "claudeai-proxy"];

#[derive(Debug, PartialEq)]
struct NotReadInFull;
type Listed<T> = std::result::Result<T, NotReadInFull>;

fn unread_if(unread: bool) -> Listed<()> {
    if unread { Err(NotReadInFull) } else { Ok(()) }
}

fn units(text: &str) -> usize {
    text.encode_utf16().count()
}

fn truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(flag) => *flag,
        Value::Number(number) => number.as_f64().is_some_and(|number| number != 0.0),
        Value::String(text) => !text.is_empty(),
        _ => true,
    }
}

fn item_lead(terminal: bool) -> &'static str {
    if terminal { "\u{2022}" } else { POINTER }
}

fn on_terminal() -> bool {
    use std::io::IsTerminal;
    std::io::stdout().is_terminal() && std::io::stderr().is_terminal()
}

struct ListBudget {
    deadline: std::time::Instant,
    used: usize,
}

impl ListBudget {
    fn new() -> Self {
        Self { deadline: std::time::Instant::now() + LIST_TIME_LIMIT, used: 0 }
    }

    fn take(&mut self, value: &Value) -> Listed<()> {
        unread_if(std::time::Instant::now() > self.deadline)?;
        self.walk("", value)
    }

    fn walk(&mut self, key: &str, value: &Value) -> Listed<()> {
        static ODD: std::sync::LazyLock<regex::Regex> =
            std::sync::LazyLock::new(|| regex::Regex::new(r"[\p{Co}\p{Zs}\x{2800}]").expect("odd pattern"));
        let text = value.as_str().unwrap_or(" ");
        self.used += units(key) + units(text);
        unread_if(self.used > LIST_TEXT_LIMIT)?;
        unread_if(ODD.replace_all(&crate::mods::dev_mods::escape_invisible(text), " ") != text)?;
        match value {
            Value::Array(items) => items.iter().enumerate().try_for_each(|(index, item)| self.walk(&index.to_string(), item)),
            Value::Object(fields) => fields.iter().try_for_each(|(key, item)| self.walk(key, item)),
            _ => Ok(()),
        }
    }
}

#[derive(Debug, Clone)]
struct Prompt {
    name: String,
    path: PathBuf,
    skill: bool,
}

struct Loaded {
    root: PathBuf,
    manifest: Value,
    settings: Option<Value>,
    hooks: Option<Map<String, Value>>,
    servers: Vec<(String, Value)>,
    lsp: Vec<(String, Value)>,
    prompts: Vec<Prompt>,
}

fn plugin_prompts(name: &str, root: &Path) -> Vec<Prompt> {
    let mut prompts = Vec::new();
    for entry in std::fs::read_dir(root.join("skills")).into_iter().flatten().flatten() {
        let path = entry.path().join("SKILL.md");
        if path.is_file() {
            prompts.push(Prompt { name: format!("{name}:{}", entry.file_name().to_string_lossy()), path, skill: true });
        }
    }
    let mut pending = vec![(root.join("commands"), Vec::<String>::new())];
    while let Some((folder, parts)) = pending.pop() {
        for entry in std::fs::read_dir(&folder).into_iter().flatten().flatten() {
            let file = entry.file_name().to_string_lossy().into_owned();
            let path = entry.path();
            if path.is_dir() {
                pending.push((path, [parts.clone(), vec![file]].concat()));
            } else if let Some(stem) = file.strip_suffix(".md") {
                prompts.push(Prompt { name: format!("{name}:{}", [parts.clone(), vec![stem.to_string()]].concat().join(":")), path, skill: false });
            }
        }
    }
    prompts
}

fn plugin_provides(root: &Path, contents: &[Content]) -> Option<(Value, Value, Loaded)> {
    let manifest = std::fs::read_to_string(root.join(".claude-plugin").join("plugin.json"))
        .ok()
        .and_then(|text| serde_json::from_str::<Value>(text.strip_prefix('\u{feff}').unwrap_or(&text)).ok())
        .unwrap_or(Value::Null);
    let name = manifest.get("name").and_then(Value::as_str).map(str::to_string)
        .unwrap_or_else(|| root.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default());
    let mut unread: Vec<String> = Vec::new();
    let skills = match manifest.get("skills") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
        Some(Value::String(item)) => vec![item.as_str()],
        _ => Vec::new(),
    };
    if skills.iter().any(|relative| component_path_error(root, relative, true) == Some("component-load-failed")) {
        unread.push("skills".into());
    }
    let module = if hooks_modules_offered() { hooks_module(root).ok().map(|relative| root.join(relative).to_string_lossy().into_owned()) } else { None };
    let configs = crate::plugin_list::plugin_mcp_servers(root).unwrap_or_default();
    let provides = crate::mods::register_judging::provides(&name, root, module.as_deref(), &manifest, &configs);
    for (kind, entries) in provides.as_object().into_iter().flatten() {
        let mut total = 0;
        for entry in entries.as_array().into_iter().flatten() {
            total += units(&entry.to_string());
            if total > LIST_TEXT_LIMIT {
                unread.push(kind.clone());
                break;
            }
        }
    }
    if !unread.is_empty() {
        crate::skills::debug_log_at("ERROR", &format!("Could not list the plugin's {}", unread.join(", ")));
        return None;
    }
    let uses = contents.iter().find_map(|content| content.modules.as_ref()?.pointer("/0/uses"));
    let hosts = crate::mods::register_judging::hosts(&provides, uses, &manifest, &configs);
    let servers = match configs {
        Value::Object(servers) => servers,
        _ => Map::new(),
    }.into_iter()
        .filter(|(_, config)| !config.get("type").and_then(Value::as_str).is_some_and(|kind| HOST_ONLY_TYPES.contains(&kind)))
        .collect();
    let loaded = Loaded {
        root: root.to_path_buf(),
        settings: std::fs::read_to_string(root.join("settings.json")).ok().and_then(|text| serde_json::from_str(&text).ok()),
        hooks: crate::plugin_hooks::load(root).ok(),
        servers,
        lsp: crate::mods::register_judging::lsp_servers(root, &manifest),
        prompts: plugin_prompts(&name, root),
        manifest,
    };
    Some((provides, hosts, loaded))
}

fn listed_text(value: &Value) -> Listed<String> {
    value.as_str().map(str::to_string).ok_or(NotReadInFull)
}

fn spread_texts(value: Option<&Value>) -> Listed<Vec<String>> {
    match value {
        None | Some(Value::Null) => Ok(Vec::new()),
        Some(Value::Array(items)) => items.iter().map(listed_text).collect(),
        Some(Value::String(text)) => Ok(text.chars().map(String::from).collect()),
        Some(_) => Err(NotReadInFull),
    }
}

fn option_defaults(name: &str, texts: &[String], tables: &[Option<&Value>]) -> Listed<Vec<Value>> {
    static REFERENCE: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.[^}]+\}").expect("option reference pattern"));
    unread_if(units(&texts.concat()) > LIST_TEXT_LIMIT)?;
    let mut keys: Vec<&str> = Vec::new();
    for found in texts.iter().flat_map(|text| REFERENCE.find_iter(text)) {
        let key = &found.as_str()["${user_config.".len()..found.as_str().len() - 1];
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let mut out = Vec::new();
    for key in keys {
        for spec in tables.iter().filter_map(|table| table.and_then(|table| table.get(key))) {
            if spec.get("default").is_none() && !spec.get("options").is_some_and(truthy) {
                continue;
            }
            let mut entry = json!({ "name": name, "option": key });
            if !spec.get("sensitive").is_some_and(truthy) {
                for field in ["default", "options"] {
                    if let Some(value) = spec.get(field) {
                        entry[field] = value.clone();
                    }
                }
            }
            out.push(entry);
        }
    }
    Ok(out)
}

fn unique_values(entries: Vec<Value>) -> Vec<Value> {
    let mut seen = HashSet::new();
    entries.into_iter().filter(|entry| seen.insert(entry.to_string())).collect()
}

fn server_env(pairs: &[(String, Value)]) -> Vec<Value> {
    pairs
        .iter()
        .filter_map(|(name, config)| {
            let keys: Vec<&String> = config.get("env").and_then(Value::as_object).map(|env| env.keys().collect()).unwrap_or_default();
            (!keys.is_empty()).then(|| json!({ "name": name, "env": keys }))
        })
        .collect()
}

fn blank_code_spans(text: &str) -> String {
    static SPAN: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"`[^`\n]+`").expect("code span pattern"));
    SPAN.replace_all(text, |caps: &regex::Captures| {
        let span = caps.get(0).expect("match");
        if matches!(text[..span.start()].chars().next_back(), Some('!' | '`')) {
            span.as_str().to_string()
        } else {
            format!("`{}`", " ".repeat(units(span.as_str()) - 2))
        }
    })
    .into_owned()
}

fn shell_substitutions(text: &str) -> Vec<(usize, String)> {
    static FENCED: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"```!\s*\n?([\s\S]*?)\n?```").expect("fenced pattern"));
    static INLINE: std::sync::LazyLock<fancy_regex::Regex> =
        std::sync::LazyLock::new(|| fancy_regex::Regex::new(r"(?m)(?:^|(?<=\s))!`([^`]+)`").expect("inline pattern"));
    let command = |raw: &str| raw.trim_matches(crate::agent_import::is_js_space).replace("\r\n", "\n");
    let mut found = Vec::new();
    for caps in FENCED.captures_iter(text) {
        let whole = caps.get(0).expect("match");
        let command = command(caps.get(1).map_or("", |inner| inner.as_str()));
        if !command.is_empty() {
            found.push((units(&text[..whole.start()]) + 3, command));
        }
    }
    if text.contains("!`") {
        let blanked = blank_code_spans(text);
        for caps in INLINE.captures_iter(&blanked).flatten() {
            let whole = caps.get(0).expect("match");
            let command = command(caps.get(1).map_or("", |inner| inner.as_str()));
            if !command.is_empty() {
                found.push((units(&blanked[..whole.start()]), command));
            }
        }
    }
    found
}

fn arguments_as_nul(body: &str, names: &[String]) -> String {
    const ESCAPED: &str = "\u{FFFF}";
    const NOT_WORD: &str = r"(?![\[A-Za-z0-9_])";
    let mut text = body.replace(['\u{FFFF}', '\u{FFFE}'], "\u{FFFD}");
    let mut named: Vec<&String> = names.iter().filter(|name| !name.is_empty()).collect();
    named.sort_by_key(|name| std::cmp::Reverse(units(name)));
    let alternatives = ["[0-9]".to_string(), "ARGUMENTS".to_string()]
        .into_iter()
        .chain(named.iter().map(|name| format!("{}{NOT_WORD}", fancy_regex::escape(name))))
        .collect::<Vec<_>>()
        .join("|");
    if let Ok(escape) = fancy_regex::Regex::new(&format!(r"(?<!\\)\\\$(?={alternatives})")) {
        text = escape.replace_all(&text, ESCAPED).into_owned();
    }
    for name in named {
        if let Ok(placeholder) = fancy_regex::Regex::new(&format!(r"\${}{NOT_WORD}", fancy_regex::escape(name))) {
            text = placeholder.replace_all(&text, "\0").into_owned();
        }
    }
    static INDEXED: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\$ARGUMENTS\[[0-9]+\]").expect("indexed pattern"));
    static LEFT: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$(?:[0-9]+|ARGUMENTS\[[0-9]+\]|\{[A-Za-z0-9_.]+\})").expect("placeholder pattern"));
    static NULS: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"\x00+").expect("nul pattern"));
    text = INDEXED.replace_all(&text, "\0").replace("$ARGUMENTS", "\0").replace(ESCAPED, "$");
    let text = LEFT.replace_all(&text, "\0");
    NULS.replace_all(&text, "\0").into_owned()
}

fn inline_commands(body: &str, names: &[String]) -> Listed<Vec<String>> {
    static WIDE_FENCE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"```!\s{64}").expect("fence pattern"));
    static BANG: std::sync::LazyLock<fancy_regex::Regex> =
        std::sync::LazyLock::new(|| fancy_regex::Regex::new(r"(?m)(?:^|[\s\x00])!(?=[`\x00])|(?:```|\x00`*)!").expect("bang pattern"));
    let filled = arguments_as_nul(body, names);
    unread_if(WIDE_FENCE.is_match(body) || names.iter().any(|name| name.chars().any(|ch| ch.is_whitespace() || ch == '`' || ch == '!')))?;
    let authored: HashSet<usize> = shell_substitutions(&filled).into_iter().map(|(at, _)| at).collect();
    for found in BANG.find_iter(&filled).flatten() {
        unread_if(!authored.contains(&(units(&filled[..found.end()]) - 1)))?;
    }
    let mut commands: Vec<String> = Vec::new();
    for (_, command) in shell_substitutions(body) {
        if !commands.contains(&command) {
            commands.push(command);
        }
    }
    Ok(commands)
}

fn frontmatter_hooks(value: Option<&Value>) -> Vec<Value> {
    let Some(Value::Object(config)) = value else { return Vec::new() };
    let config: Map<String, Value> = config.iter().filter(|(event, _)| crate::plugin_hooks::EVENTS.contains(&event.as_str())).map(|(event, groups)| (event.clone(), groups.clone())).collect();
    let valid = config.values().all(|groups| {
        groups.as_array().is_some_and(|groups| {
            groups.iter().all(|group| {
                group.get("hooks").and_then(Value::as_array).is_some_and(|hooks| {
                    hooks.iter().all(|hook| hook.get("type").and_then(Value::as_str).is_some_and(|kind| matches!(kind, "command" | "prompt" | "agent" | "http" | "mcp_tool")))
                })
            })
        })
    });
    if valid { crate::mods::register_judging::hook_entries(&config) } else { Vec::new() }
}

fn runs_of(loaded: &Loaded) -> Listed<Value> {
    let mut budget = ListBudget::new();
    let user_config = loaded.manifest.get("userConfig");
    let channels = loaded.manifest.get("channels").and_then(Value::as_array);
    let helpers: Vec<Value> = loaded
        .servers
        .iter()
        .filter_map(|(name, config)| config.get("headersHelper").filter(|helper| truthy(helper)).map(|helper| json!({ "name": name, "command": helper })))
        .collect();
    let status: Vec<Value> = loaded
        .settings
        .as_ref()
        .and_then(|settings| settings.get("subagentStatusLine"))
        .filter(|line| line.get("type").and_then(Value::as_str) == Some("command"))
        .and_then(|line| line.get("command").and_then(Value::as_str))
        .map(|command| json!({ "command": command }))
        .into_iter()
        .collect();
    let mut defaults = Vec::new();
    for (name, config) in loaded.servers.iter().chain(&loaded.lsp) {
        let Some(command) = config.get("command") else { continue };
        let channel = channels
            .and_then(|channels| channels.iter().find(|channel| channel.get("server").and_then(Value::as_str) == Some(name.as_str())))
            .and_then(|channel| channel.get("userConfig"));
        let mut texts = vec![listed_text(command)?];
        texts.extend(spread_texts(config.get("args"))?);
        let env: Vec<String> = match config.get("env") {
            Some(Value::Object(env)) => env.values().map(listed_text).collect::<Listed<_>>()?,
            _ => Vec::new(),
        };
        let shown = option_defaults(name, &texts, &[user_config, channel])?;
        let hidden = option_defaults(name, &env, &[user_config, channel])?;
        let mut only_hidden: Vec<Value> = Vec::new();
        for option in hidden.iter().map(|entry| &entry["option"]).filter(|option| !shown.iter().any(|entry| &entry["option"] == *option)) {
            if !only_hidden.contains(option) {
                only_hidden.push(option.clone());
            }
        }
        defaults.extend(shown);
        defaults.extend(only_hidden.into_iter().map(|option| json!({ "name": name, "option": option })));
    }
    for hook in loaded.hooks.as_ref().map(crate::mods::register_judging::hook_entries).unwrap_or_default() {
        if hook.get("args").is_some_and(truthy) {
            let mut texts = vec![listed_text(hook.get("command").unwrap_or(&Value::Null))?];
            texts.extend(spread_texts(hook.get("args"))?);
            defaults.extend(option_defaults(hook.get("event").and_then(Value::as_str).unwrap_or_default(), &texts, &[user_config])?);
        }
    }
    let server_envs = server_env(&loaded.servers);
    let lsp_envs = server_env(&loaded.lsp);
    budget.take(&json!({
        "mcpServerEnv": server_envs, "mcpHeadersHelpers": helpers, "mcpBundlesNotListed": [], "lspServerEnv": lsp_envs,
        "skillHooks": [], "inlineShell": [], "subagentStatusLine": status, "optionDefaults": defaults,
    }))?;
    match std::fs::symlink_metadata(loaded.root.join("settings.json")) {
        Ok(metadata) => unread_if(!metadata.is_file() || metadata.len() > MIB)?,
        Err(error) => unread_if(!matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory))?,
    }
    static OPTION_IN_BODY: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\$\{user_config\.[A-Za-z0-9_]+\}").expect("option pattern"));
    let mut prompts = loaded.prompts.clone();
    prompts.sort_by_cached_key(|prompt| json!({ "name": prompt.name, "path": prompt.path.to_string_lossy(), "isSkill": prompt.skill }).to_string().encode_utf16().collect::<Vec<u16>>());
    let (mut skill_hooks, mut inline_shell) = (Vec::new(), Vec::new());
    for prompt in &prompts {
        let bytes = read_bounded(&prompt.path, MIB).map_err(|_| NotReadInFull)?;
        let parsed = crate::agent_import::frontmatter::parse(&String::from_utf8_lossy(&bytes));
        unread_if(parsed.error)?;
        let hooks: Vec<Value> = if prompt.skill { frontmatter_hooks(parsed.frontmatter.get("hooks")) } else { Vec::new() }
            .into_iter()
            .map(|hook| json!({ "name": prompt.name, "hook": hook }))
            .collect();
        let folder = prompt.path.parent().and_then(|folder| folder.strip_prefix(&loaded.root).ok()).map(|folder| folder.to_string_lossy().replace('\\', "/")).unwrap_or_default();
        unread_if(prompt.skill && folder.chars().any(|ch| !(ch.is_ascii_alphanumeric() || "_./-".contains(ch))))?;
        let names = crate::skill_vars::argument_names(parsed.frontmatter.get("arguments").unwrap_or(&Value::Null));
        let shell: Vec<Value> = inline_commands(&parsed.content, &names)?.into_iter().map(|command| json!({ "name": prompt.name, "command": command })).collect();
        let references: Vec<String> = if parsed.content.contains('!') { OPTION_IN_BODY.find_iter(&parsed.content).map(|found| found.as_str().to_string()).collect() } else { Vec::new() };
        let options = option_defaults(&prompt.name, &references, &[user_config])?;
        budget.take(&json!([hooks, shell, options]))?;
        defaults.extend(options);
        skill_hooks.extend(unique_values(hooks));
        inline_shell.extend(shell);
    }
    let bundles: Vec<Value> = {
        let specs = match loaded.manifest.get("mcpServers") {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).collect(),
            Some(Value::String(spec)) => vec![spec.as_str()],
            _ => Vec::new(),
        };
        let mut names: Vec<Value> = Vec::new();
        for name in specs.into_iter().filter(|spec| crate::mcpb::is_bundle(spec)).map(|spec| crate::mcpb::listed_entry(spec)["name"].clone()) {
            if !names.contains(&name) {
                names.push(name);
            }
        }
        names.into_iter().map(|name| json!({ "name": name })).collect()
    };
    Ok(crate::redact_secrets::redact_value_for_display(&json!({
        "mcpServerEnv": server_envs, "mcpHeadersHelpers": helpers, "mcpBundlesNotListed": bundles, "lspServerEnv": lsp_envs,
        "skillHooks": skill_hooks, "inlineShell": inline_shell, "subagentStatusLine": status, "optionDefaults": unique_values(defaults),
    })))
}

fn paths_not_read(manifest: &Value) -> Vec<String> {
    static URL: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)^[a-z][a-z0-9+.-]*://").expect("url pattern"));
    const SPECS: [(&str, Option<&str>, bool, bool); 11] = [
        ("commands", Some("source"), false, false),
        ("hooks", None, false, false),
        ("agents", None, false, false),
        ("skills", None, false, false),
        ("outputStyles", None, false, false),
        ("themes", None, false, false),
        ("monitors", None, false, false),
        ("lspServers", None, false, false),
        ("workflows", None, false, false),
        ("types", None, true, false),
        ("mcpServers", None, false, true),
    ];
    let experimental = manifest.get("experimental").filter(|experimental| experimental.is_object());
    let mut out = Vec::new();
    for (key, record, bare_only, accepts_url) in SPECS {
        let mut value = manifest.get(key);
        if matches!(key, "monitors" | "themes") {
            if let Some(lifted) = experimental.and_then(|experimental| experimental.get(key)).filter(|lifted| !lifted.is_null()) {
                value = Some(lifted);
            }
        }
        let candidates: Vec<Option<&Value>> = match value {
            _ if bare_only => vec![value],
            Some(Value::Array(items)) => items.iter().map(Some).collect(),
            Some(Value::Object(fields)) => match record {
                Some(record) => fields.values().filter(|field| field.is_object()).map(|field| field.get(record)).collect(),
                None => Vec::new(),
            },
            other => vec![other],
        };
        for path in candidates.into_iter().flatten().filter_map(Value::as_str) {
            if !(accepts_url && URL.is_match(path)) {
                out.push(path.to_string());
            }
        }
    }
    out
}

fn inline_servers(value: Option<&Value>) -> Listed<Vec<(String, Value)>> {
    let items: Vec<&Value> = match value {
        None => Vec::new(),
        Some(Value::Array(items)) => items.iter().collect(),
        Some(other) => vec![other],
    };
    let mut out = Vec::new();
    for item in items {
        match item {
            Value::Object(fields) => out.extend(fields.iter().map(|(name, config)| (name.clone(), config.clone()))),
            Value::Array(entries) => out.extend(entries.iter().enumerate().map(|(index, config)| (index.to_string(), config.clone()))),
            Value::Null => return Err(NotReadInFull),
            _ => {}
        }
    }
    Ok(out)
}

fn lsp_entry(name: &str, config: &Value) -> Value {
    let mut entry = json!({ "name": name, "command": config.get("command").cloned().unwrap_or(Value::Null) });
    if let Some(args) = config.get("args") {
        entry["args"] = args.clone();
    }
    entry
}

fn marketplace_runs(file: &Path, own: Option<Value>) -> Listed<Value> {
    let bytes = read_bounded(file, MARKETPLACE_LIMIT).map_err(|_| NotReadInFull)?;
    let text = String::from_utf8_lossy(&bytes);
    let marketplace: Value = serde_json::from_str(text.strip_prefix('\u{feff}').unwrap_or(&text)).map_err(|_| NotReadInFull)?;
    let plugins = marketplace.get("plugins").and_then(Value::as_array).cloned().ok_or(NotReadInFull)?;
    let mut budget = ListBudget::new();
    let mut own = own;
    let mut entries = Vec::new();
    for entry in std::iter::once(json!({ "name": "", "source": "./", "strict": true })).chain(plugins) {
        let name = entry.get("name").and_then(Value::as_str).unwrap_or_default().to_string();
        unread_if(units(&entry.to_string()) > MIB as usize)?;
        let source = entry.get("source");
        unread_if(source.and_then(Value::as_str).is_some_and(|source| source.chars().any(|ch| !(ch.is_ascii_alphanumeric() || "_./-".contains(ch)))))?;
        let mut manifest = entry.clone();
        if let Some(fields) = manifest.as_object_mut() {
            for key in ["id", "source", "strict"] {
                fields.shift_remove(key);
            }
        }
        let hooks = entry.get("hooks").and_then(Value::as_object).cloned();
        let servers = inline_servers(manifest.get("mcpServers"))?;
        let lsp = inline_servers(manifest.get("lspServers"))?;
        let mut listing = Map::new();
        if let Some(command) = source.filter(|source| source.is_object()).and_then(|source| source.get("command")) {
            listing.insert("sourceCommand".into(), command.clone());
        }
        if let Some(helper) = entry.get("headersHelper").filter(|helper| truthy(helper)) {
            listing.insert("headersHelper".into(), helper.clone());
        }
        listing.insert("pathsNotRead".into(), json!(paths_not_read(&manifest)));
        let provides = json!({
            "hooks": hooks.as_ref().map(crate::mods::register_judging::hook_entries).unwrap_or_default(),
            "mcpServers": servers.iter().map(|(server, config)| crate::mods::register_judging::server_entry(server, config)).collect::<Vec<_>>(),
            "lspServers": lsp.iter().map(|(server, config)| lsp_entry(server, config)).collect::<Vec<_>>(),
        });
        let picked: Vec<Value> = servers
            .iter()
            .chain(&lsp)
            .map(|(_, config)| Value::Object(SERVER_OPTION_FIELDS.iter().filter_map(|field| config.get(*field).map(|value| (field.to_string(), value.clone()))).collect()))
            .collect();
        let picked = Value::Array(picked).to_string();
        let named: HashSet<&str> = picked.split("${user_config.").skip(1).map(|part| part.split('}').next().unwrap_or(part)).collect();
        let loaded = Loaded { root: file.to_path_buf(), manifest: manifest.clone(), settings: None, hooks, servers, lsp, prompts: Vec::new() };
        let mut runs = runs_of(&loaded)?;
        let mut declared = Vec::new();
        let holders = std::iter::once(&manifest).chain(manifest.get("channels").and_then(Value::as_array).into_iter().flatten());
        for table in holders.map(|holder| holder.get("userConfig")) {
            for key in table.and_then(Value::as_object).into_iter().flat_map(|table| table.keys()) {
                for option in option_defaults(&name, &[format!("${{user_config.{key}}}")], &[table])? {
                    let quoted = option["option"].to_string();
                    declared.push(if named.contains(&quoted[1..quoted.len() - 1]) { json!({ "name": name, "option": option["option"] }) } else { option });
                }
            }
        }
        declared.extend(runs["optionDefaults"].as_array().cloned().unwrap_or_default());
        runs["optionDefaults"] = Value::Array(declared);
        let flat = |value: &Value| match value {
            Value::Array(items) => items.clone(),
            other => vec![other.clone()],
        };
        let all: Vec<Value> = listing.values().chain(provides.as_object().into_iter().flat_map(Map::values)).chain(runs.as_object().into_iter().flat_map(Map::values)).flat_map(flat).collect();
        budget.take(&Value::Array(all.iter().map(|item| json!([name, item])).collect()))?;
        if own.is_none() {
            own = Some(runs.clone());
        }
        if !all.is_empty() {
            let mut made = Map::new();
            made.insert("name".into(), json!(name));
            made.extend(listing);
            made.insert("provides".into(), provides);
            made.insert("runs".into(), runs);
            entries.push(Value::Object(made));
        }
    }
    let mut out = own.unwrap_or_else(|| json!({}));
    out["entries"] = crate::redact_secrets::redact_value_for_display(&Value::Array(entries));
    Ok(out)
}

fn listed_lines(kinds: &Map<String, Value>) -> Vec<String> {
    static BARE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r#"^"[^\s\\\[\]]+"$"#).expect("bare pattern"));
    let mut lines = Vec::new();
    for (kind, entries) in kinds {
        for entry in entries.as_array().into_iter().flatten() {
            let values: Vec<&Value> = match entry {
                Value::String(_) => vec![entry],
                Value::Object(fields) => fields.values().collect(),
                Value::Array(items) => items.iter().collect(),
                _ => Vec::new(),
            };
            let words: Vec<String> = values
                .into_iter()
                .map(|value| {
                    let text = crate::plugin_eval::results::escape_invisible(&value.to_string());
                    if BARE.is_match(&text) { text[1..text.len() - 1].to_string() } else { text }
                })
                .collect();
            lines.push(shown(&format!("{kind}: {}", words.join(" ")), usize::MAX));
        }
    }
    lines
}

fn runs_lines(runs: &Map<String, Value>) -> Vec<String> {
    let own: Map<String, Value> = runs
        .iter()
        .filter(|(kind, _)| *kind != "entries")
        .map(|(kind, list)| {
            if kind != "skillHooks" {
                return (kind.clone(), list.clone());
            }
            let flattened = list.as_array().into_iter().flatten().map(|item| {
                let mut hook = Map::new();
                hook.insert("name".into(), item.get("name").cloned().unwrap_or(Value::Null));
                hook.extend(item.get("hook").and_then(Value::as_object).cloned().unwrap_or_default());
                Value::Object(hook)
            });
            (kind.clone(), Value::Array(flattened.collect()))
        })
        .collect();
    let mut lines = listed_lines(&own);
    for entry in runs.get("entries").and_then(Value::as_array).into_iter().flatten() {
        let name = entry.get("name").and_then(Value::as_str).unwrap_or_default();
        let mut merged: Map<String, Value> = entry.as_object().into_iter().flatten().filter(|(key, _)| !matches!(key.as_str(), "name" | "provides" | "runs")).map(|(key, value)| (key.clone(), value.clone())).collect();
        merged.extend(entry.get("provides").and_then(Value::as_object).cloned().unwrap_or_default());
        let mut own_lines = Vec::new();
        for (kind, value) in merged {
            let list = match value {
                Value::Array(items) => items,
                other => vec![other],
            };
            own_lines.extend(listed_lines(&Map::from_iter([(kind, Value::Array(list))])));
        }
        if let Some(runs) = entry.get("runs").and_then(Value::as_object) {
            own_lines.extend(runs_lines(runs));
        }
        lines.extend(own_lines.into_iter().map(|line| format!("entries: {name} {}", line.replacen(':', "", 1))));
    }
    lines
}

fn listing_report(provides: Option<&Value>, runs: Option<&Value>, no_errors: bool, plugin_root: bool, marketplace: bool, lead: &str) -> Vec<String> {
    let mut out = Vec::new();
    let provided = provides.and_then(Value::as_object).map(listed_lines).unwrap_or_default();
    if !provided.is_empty() {
        out.extend(["Provides:".to_string(), String::new()]);
        out.extend(provided.into_iter().map(|line| format!("  {lead} {line}")));
        out.push(String::new());
    } else if provides.is_none() && no_errors && plugin_root {
        out.extend(["Provides: not listed, as a file could not be read".to_string(), String::new()]);
    }
    let ran = runs.and_then(Value::as_object).map(runs_lines).unwrap_or_default();
    if !ran.is_empty() {
        out.extend(["Runs:".to_string(), String::new()]);
        out.extend(ran.into_iter().map(|line| format!("  {lead} {line}")));
        out.push(String::new());
    } else if runs.is_none() && (provides.is_some() || (no_errors && marketplace)) {
        out.extend(["Runs: not listed, as a file could not be read in full".to_string(), String::new()]);
    }
    out
}

fn host_lines(hosts: &Value) -> Vec<String> {
    let mut out = Vec::new();
    let mut names = Vec::new();
    for entry in hosts["named"].as_array().into_iter().flatten() {
        let Some(host) = entry["host"].as_str() else { continue };
        let declared = entry["sources"].as_array().is_some_and(|sources| sources.iter().all(|source| source["type"] == "declared"));
        names.push(if declared { format!("{host} (declared)") } else { host.to_string() });
    }
    if !names.is_empty() {
        out.push(format!("Hosts: {}", names.join(", ")));
    }
    let mut counts = Vec::<(&str, usize)>::new();
    let mut parts = HashSet::new();
    let mut missing = false;
    for part in hosts["unread"].as_array().into_iter().flatten() {
        let Some(kind) = part["kind"].as_str() else { continue };
        missing |= part["reason"] == "process" && !matches!(kind, "skills" | "commands");
        if !parts.insert((kind, part["name"].as_str())) {
            continue;
        }
        if let Some((_, count)) = counts.iter_mut().find(|(key, _)| *key == kind) {
            *count += 1;
        } else {
            counts.push((kind, 1));
        }
    }
    if !counts.is_empty() {
        out.push(format!("Hosts not read for: {}", counts.into_iter().map(|(kind, count)| format!("{kind} ({count})")).collect::<Vec<_>>().join(", ")));
    }
    if missing && hosts["declared"]["plugin"] == false && hosts["declared"]["servers"].as_array().is_some_and(Vec::is_empty) {
        out.push("Hosts not declared: list what these parts reach under \"network.hosts\" in plugin.json".into());
    }
    if !out.is_empty() {
        out.push(String::new());
    }
    out
}

pub fn validate(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(args, &[("--json", "json", 0), ("--strict", "strict", 0), ("--profile", "profile", 1)]);
    let strict = opts.flag("strict");
    let profile = opts.val("profile").map(str::to_string);
    if let Some(name) = profile.as_deref().filter(|name| *name != "directory") {
        eprintln!("error: option '--profile <name>' argument '{name}' is invalid. Allowed choices are directory.");
        return Ok(1);
    }
    let cwd = std::env::current_dir()?;
    let target = normalize(&cwd.join(opts.pos.first().map(String::as_str).unwrap_or(".")));
    let Checked { report, contents, folder, findings, advice, directory_failure, has_errors, has_warnings, components, profile_note, plugin_root } = check(target, profile.as_deref());
    let success = !has_errors && !(strict && has_warnings) && directory_failure.is_none();
    let stopped = contents.iter().any(|content| matches!(content.report.kind, "hooks" | "mcp") && content.report.warnings.iter().any(|warning| warning.path == "directory"));
    let provided = plugin_root.as_deref().filter(|_| !has_errors && !stopped).and_then(|root| plugin_provides(root, &contents));
    let mut runs = provided.as_ref().and_then(|(_, _, loaded)| runs_of(loaded).ok());
    let (provides, hosts) = provided.map(|(provides, hosts, _)| (provides, hosts)).unzip();
    if report.kind == "marketplace" && !components && !has_errors && (plugin_root.is_none() || runs.is_some()) {
        runs = marketplace_runs(&report.file, runs.take()).ok();
    }
    if opts.flag("json") {
        let directory = findings.as_ref().map(|findings| {
            json!({
                "profile": profile,
                "findings": findings.findings.iter().map(|finding| json!({
                    "code": finding.code, "title": if finding.title.is_empty() { None } else { Some(finding.title) },
                    "severity": finding.severity,
                    "blocking": finding.blocking, "hold": false, "file": finding.file, "field": finding.field,
                    "message": finding.message, "fix": finding.fix,
                })).collect::<Vec<_>>(),
                "undecided": findings.undecided, "incomplete": findings.incomplete, "failure": directory_failure, "notes": findings.notes,
            })
        }).or_else(|| directory_failure.as_ref().map(|failure| json!({
            "profile": profile, "findings": [], "undecided": [], "incomplete": true, "failure": failure,
            "notes": profile_note.iter().collect::<Vec<_>>(),
        })));
        let manifest = (!components).then(|| json!({
            "file": report.file.display().to_string(),
            "type": report.kind,
            "errors": report.errors.iter().map(Issue::json).collect::<Vec<_>>(),
            "warnings": report.warnings.iter().map(Issue::json).collect::<Vec<_>>(),
            "notes": report.notes, "gatingHooks": [], "wasm": [], "modules": [],
        }));
        let out = json!({
            "success": success,
            "strict": strict,
            "target": report.file.display().to_string(),
            "manifest": manifest,
            "contents": contents.iter().map(Content::json).collect::<Vec<_>>(),
            "provides": provides,
            "hosts": hosts,
            "runs": runs,
            "advice": advice.iter().map(|item| json!({"file": item.file, "message": item.message, "installLine": item.install_line})).collect::<Vec<_>>(),
            "directory": directory,
        });
        println!("{}", serde_json::to_string_pretty(&out)?);
        return Ok(if success { 0 } else { 1 });
    }
    if components {
        println!("Validating components in: {}\n", report.file.display());
    } else {
        println!("Validating {} manifest: {}\n", report.kind, report.file.display());
    }
    let lead = item_lead(on_terminal());
    if !report.errors.is_empty() {
        print_issues(&format!("{CROSS} Found {}:", plural(report.errors.len(), "error", "errors")), &report.errors, lead);
    }
    if !report.warnings.is_empty() {
        print_issues(&format!("{WARN} Found {}:", plural(report.warnings.len(), "warning", "warnings")), &report.warnings, lead);
    }
    if !report.notes.is_empty() {
        report.notes.iter().for_each(|note| println!("  {lead} {note}"));
        println!();
    }
    for content in &contents {
        println!("Validating {}: {}\n", content.report.kind, content.report.file.display());
        if !content.report.errors.is_empty() {
            print_issues(&format!("{CROSS} Found {}:", plural(content.report.errors.len(), "error", "errors")), &content.report.errors, lead);
        }
        if !content.report.warnings.is_empty() {
            print_issues(&format!("{WARN} Found {}:", plural(content.report.warnings.len(), "warning", "warnings")), &content.report.warnings, lead);
        }
        if !content.notes.is_empty() {
            content.notes.iter().for_each(|note| println!("  {lead} {note}"));
            println!();
        }
    }
    let marketplace = report.kind == "marketplace" && !components;
    listing_report(provides.as_ref(), runs.as_ref(), !has_errors, plugin_root.is_some(), marketplace, lead).iter().for_each(|line| println!("{line}"));
    if let Some(hosts) = &hosts {
        for line in host_lines(hosts) {
            println!("{line}");
        }
    }
    if let (Some(findings), Some(folder)) = (&findings, &folder) {
        directory_report(findings, folder, profile.as_deref(), lead).iter().for_each(|line| println!("{line}"));
    }
    if let Some(note) = &profile_note {
        println!("{note}\n");
    }
    advice_report(&advice, lead).iter().for_each(|line| println!("{line}"));
    if has_errors {
        println!("{CROSS} Validation failed");
    } else if strict && has_warnings {
        println!("{CROSS} Validation failed (--strict treats warnings as errors)");
    } else if let Some(failure) = directory_failure {
        println!("{CROSS} Validation failed ({failure})");
    } else if !has_warnings {
        println!("{TICK} Validation passed");
    } else {
        println!("{TICK} Validation passed with warnings");
    }
    Ok(if success { 0 } else { 1 })
}

pub(crate) fn panel_text(cwd: &Path, path: Option<&str>) -> String {
    let Some(path) = path else { return PANEL_USAGE.to_string() };
    let Checked { report, contents, folder, findings, advice, has_errors, components, .. } = check(normalize(&cwd.join(path)), None);
    let mut out = if components {
        format!("Validating components in: {}\n\n", report.file.display())
    } else {
        format!("Validating {} manifest: {}\n\n", report.kind, report.file.display())
    };
    let issues = |out: &mut String, report: &Report| {
        for (glyph, noun, issues) in [(CROSS, "error", &report.errors), (WARN, "warning", &report.warnings)] {
            if issues.is_empty() {
                continue;
            }
            out.push_str(&format!("{glyph} Found {}:\n\n", plural(issues.len(), noun, &format!("{noun}s"))));
            for issue in issues {
                out.push_str(&format!("  {POINTER} {}: {}\n", issue.path, issue.message));
            }
            out.push('\n');
        }
    };
    issues(&mut out, &report);
    if !report.notes.is_empty() {
        report.notes.iter().for_each(|note| out.push_str(&format!("  {POINTER} {note}\n")));
        out.push('\n');
    }
    for content in &contents {
        out.push_str(&format!("Validating {}: {}\n\n", content.report.kind, content.report.file.display()));
        issues(&mut out, &content.report);
        if !content.notes.is_empty() {
            content.notes.iter().for_each(|note| out.push_str(&format!("  {POINTER} {note}\n")));
            out.push('\n');
        }
    }
    if let (Some(findings), Some(folder)) = (&findings, &folder) {
        directory_report(findings, folder, None, POINTER).iter().for_each(|line| out.push_str(&format!("{line}\n")));
    }
    advice_report(&advice, POINTER).iter().for_each(|line| out.push_str(&format!("{line}\n")));
    let warned = !report.warnings.is_empty() || contents.iter().any(|content| !content.report.warnings.is_empty());
    out.push_str(match (has_errors, warned) {
        (true, _) => "\u{2718} Validation failed\n",
        (false, true) => "\u{2714} Validation passed with warnings\n",
        (false, false) => "\u{2714} Validation passed\n",
    });
    out
}

pub(crate) struct TagCheck {
    pub file: PathBuf,
    pub errors: Vec<(String, String)>,
    pub warnings: Vec<(String, String)>,
}

pub(crate) fn tag_checks(manifest: &Path) -> Vec<TagCheck> {
    let pairs = |issues: &[Issue]| issues.iter().map(|issue| (issue.path.clone(), issue.message.clone())).collect::<Vec<_>>();
    let mut report = validate_plugin_file(manifest);
    let mut out = vec![TagCheck { file: report.file.clone(), errors: pairs(&report.errors), warnings: pairs(&report.warnings) }];
    if report.errors.is_empty() {
        if let (Some(parsed), Some(folder)) = (report.manifest.clone(), manifest.parent().and_then(Path::parent)) {
            let mut directory = directory_findings(folder, &parsed);
            for content in scan_contents(folder, &mut report, &mut directory) {
                out.push(TagCheck { file: content.report.file.clone(), errors: pairs(&content.report.errors), warnings: pairs(&content.report.warnings) });
            }
        }
    }
    out
}

const PANEL_USAGE: &str = "Usage: /plugin validate <path>

Validate a plugin or marketplace manifest, or the skills, agents,
and commands in a directory.

Examples:
  /plugin validate .claude-plugin/plugin.json
  /plugin validate /path/to/plugin-directory
  /plugin validate .claude/skills
  /plugin validate .claude
  /plugin validate .

When given a directory, validates .claude-plugin/marketplace.json
or .claude-plugin/plugin.json (both, and the plugin, if both exist).
With no manifest, the components are validated instead: a directory
named skills, agents, or commands validates its own; a directory
named .claude validates the ones inside it; any other directory
validates the ones under .claude, plus its top-level ones if a
.claude-plugin directory or a skills/<name>/SKILL.md marks it as a
plugin checkout.

Or from the command line:
  claude plugin validate <path>";

fn normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            std::path::Component::CurDir => {}
            std::path::Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn skill_template(name: &str) -> String {
    format!(
        "---\nname: {name}\ndescription: TODO \u{2014} describe WHEN Claude should use this. Include trigger phrases users\n  might say (\"do X\", \"set up Y\", \"review Z\"). Be specific; this string is what Claude\n  matches the user's request against.\n---\n\n# {name}\n\nTODO: what this skill does, and the steps Claude should take.\n"
    )
}

const AGENT_TEMPLATE: &str = "---\nname: example\ndescription: TODO \u{2014} when should Claude delegate to this subagent?\ntools:\n  - Read\n  - Grep\n---\n\nTODO: system prompt for the subagent.\n";

const HOOKS_TEMPLATE: &str = "{\n  \"hooks\": {\n    \"SessionStart\": [\n      {\n        \"hooks\": [\n          {\n            \"type\": \"command\",\n            \"command\": \"bun \\\"${CLAUDE_PLUGIN_ROOT}/hooks-handlers/on-session-start.ts\\\"\"\n          }\n        ]\n      }\n    ]\n  }\n}\n";

const HOOK_HANDLER_TEMPLATE: &str = "#!/usr/bin/env bun\n// SessionStart hook handler. Reads the event from stdin, writes a JSON result\n// to stdout. Swap \"bun\" for \"node\" or \"python3\" in hooks/hooks.json if your\n// users' environment lacks bun.\nconst input = await new Response(Bun.stdin.stream()).text()\nconst event = JSON.parse(input)\nprocess.stdout.write(JSON.stringify({}))\n";

const MCP_TEMPLATE: &str = "{\n  \"mcpServers\": {\n    \"example-remote\": {\n      \"type\": \"http\",\n      \"url\": \"https://example.com/mcp\"\n    },\n    \"example-local\": {\n      \"command\": \"npx\",\n      \"args\": [\n        \"<your-mcp-server-package>\"\n      ]\n    }\n  }\n}\n";

const LSP_TEMPLATE: &str = "{\n  \"example\": {\n    \"command\": \"example-language-server\",\n    \"args\": [\n      \"--stdio\"\n    ],\n    \"extensionToLanguage\": {\n      \".example\": \"example\"\n    }\n  }\n}\n";

fn output_style_template(name: &str) -> String {
    format!(
        "---\nname: {name}\ndescription: TODO \u{2014} one line shown in the Output style picker in /config\nforce-for-plugin: true\nkeep-coding-instructions: true\n---\n\nTODO: the style prompt. This is appended to Claude's system prompt while the\nstyle is active. With force-for-plugin: true, the style applies automatically\nwhen this plugin is enabled.\n"
    )
}

fn channel_mcp_template(name: &str) -> String {
    let value = json!({"mcpServers": {name: {"command": "bun", "args": ["run", "--cwd", "${CLAUDE_PLUGIN_ROOT}", "--shell=bun", "--silent", "start"]}}});
    format!("{}\n", serde_json::to_string_pretty(&value).unwrap_or_default())
}

fn channel_package_template(name: &str) -> String {
    let value = json!({
        "name": format!("claude-channel-{name}"), "version": "0.1.0", "type": "module",
        "scripts": {"start": "bun install --no-summary && bun server.ts"},
        "dependencies": {"@modelcontextprotocol/sdk": "^1.0.0"},
    });
    format!("{}\n", serde_json::to_string_pretty(&value).unwrap_or_default())
}

fn channel_server_template(name: &str) -> String {
    include_str!("../assets/plugin_channel_server.ts").replace("__NAME__", name)
}

fn git_config(key: &str) -> Option<String> {
    let output = crate::sandbox::helper_env::launch(crate::platform::command("git").args(["config", "--get", key]).stdin(std::process::Stdio::null())).output().ok()?;
    let value = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (output.status.success() && !value.is_empty()).then_some(value)
}

fn write_file(path: &Path, text: &str, executable: bool) -> std::io::Result<()> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, text)?;
    if executable {
        crate::platform::set_mode(path, 0o755)?;
    }
    Ok(())
}

fn init_name_problem(name: &str) -> Option<String> {
    if name.is_empty() {
        return Some("Plugin name cannot be empty".into());
    }
    if name.contains(' ') {
        return Some("Plugin name cannot contain spaces. Use kebab-case (e.g., \"my-plugin\")".into());
    }
    if name.contains(['/', '\\']) || name.contains("..") || name == "." {
        return Some("Plugin name cannot contain path separators (/ or \\), \"..\" sequences, or be \".\"".into());
    }
    let trimmed = name.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() || trimmed.to_lowercase() == "synced" || name.starts_with('.') {
        return Some("Plugin name cannot be \"synced\" or start with \".\" \u{2014} those directories are never loaded as plugin adoptions".into());
    }
    reserved_plugin_name(name).filter(|(error, _)| *error).map(|(_, message)| message)
}

pub fn init(args: &[String]) -> Result<i32> {
    let opts = Opts::parse(
        args,
        &[
            ("--author", "author", 1),
            ("--author-email", "email", 1),
            ("--description", "description", 1),
            ("-f", "force", 0),
            ("--force", "force", 0),
            ("--with", "with", 2),
        ],
    );
    let name = opts.pos.first().cloned().unwrap_or_default();
    if let Some(problem) = init_name_problem(&name) {
        println!("{CROSS} Invalid plugin name \"{name}\": {problem}");
        return Ok(1);
    }
    let components = opts.all("with");
    for component in &components {
        if !["skills", "agents", "hooks", "mcp", "lsp", "output-style", "channel"].contains(component) {
            println!("{CROSS} Unknown --with component \"{component}\". Valid: skills, agents, hooks, mcp, lsp, output-style, channel");
            return Ok(1);
        }
    }
    let dir = config::config_dir().join("skills").join(&name);
    let manifest_dir = dir.join(".claude-plugin");
    if std::fs::symlink_metadata(&manifest_dir).is_ok() && !opts.flag("force") {
        println!("{CROSS} {} already exists. Use --force to overwrite.", manifest_dir.display());
        return Ok(1);
    }
    let mut manifest = Map::new();
    manifest.insert("$schema".into(), json!("https://anthropic.com/claude-code/plugin.schema.json"));
    manifest.insert("name".into(), json!(name));
    manifest.insert("version".into(), json!("0.1.0"));
    manifest.insert("description".into(), json!(opts.val("description").unwrap_or("TODO: describe what this plugin provides")));
    let author = opts.val("author").map(str::to_string).or_else(|| git_config("user.name"));
    if let Some(author) = author {
        let mut entry = Map::new();
        entry.insert("name".into(), json!(author));
        if let Some(email) = opts.val("email").map(str::to_string).or_else(|| git_config("user.email")) {
            entry.insert("email".into(), json!(email));
        }
        manifest.insert("author".into(), Value::Object(entry));
    }
    manifest.insert("skills".into(), json!(["./"]));
    if components.contains(&"channel") {
        manifest.insert("channels".into(), json!([{"server": name, "displayName": name}]));
    }
    let manifest = Value::Object(manifest);
    write_file(&manifest_dir.join("plugin.json"), &format!("{}\n", serde_json::to_string_pretty(&manifest)?), false)?;
    write_file(&dir.join("SKILL.md"), &skill_template(&name), false)?;
    for component in components {
        match component {
            "skills" => write_file(&dir.join("skills").join("example").join("SKILL.md"), &skill_template("example"), false)?,
            "agents" => write_file(&dir.join("agents").join("example.md"), AGENT_TEMPLATE, false)?,
            "hooks" => {
                write_file(&dir.join("hooks").join("hooks.json"), HOOKS_TEMPLATE, false)?;
                write_file(&dir.join("hooks-handlers").join("on-session-start.ts"), HOOK_HANDLER_TEMPLATE, true)?;
            }
            "mcp" => write_file(&dir.join(".mcp.json"), MCP_TEMPLATE, false)?,
            "lsp" => write_file(&dir.join(".lsp.json"), LSP_TEMPLATE, false)?,
            "output-style" => write_file(&dir.join("output-styles").join(format!("{name}.md")), &output_style_template(&name), false)?,
            "channel" => {
                write_file(&dir.join(".mcp.json"), &channel_mcp_template(&name), false)?;
                write_file(&dir.join("package.json"), &channel_package_template(&name), false)?;
                write_file(&dir.join("server.ts"), &channel_server_template(&name), false)?;
            }
            _ => {}
        }
    }
    let mut errors = Vec::new();
    let mut warnings = Vec::new();
    check_plugin(&manifest, &mut errors, &mut warnings);
    if !warnings.is_empty() {
        print_issues(&format!("{WARN} Found {}:", plural(warnings.len(), "warning", "warnings")), &warnings, POINTER);
    }
    println!("{TICK} Created plugin \"{name}\" at {}", dir.display());
    println!("  It will auto-load next session as {name}@skills-dir. Run /reload-plugins to load it now.");
    println!("  Disable: claude plugin disable {name}@skills-dir. Remove: delete the directory.");
    Ok(0)
}

const TEST_USAGE: &str = include_str!("../assets/subhelp/plugin_test.txt");
const TEST_REPORT_MARK: &str = "claude-plugin-test-report ";
const TEST_FILES_LIMIT: usize = 1000;
const TEST_FILE_MS: u64 = 600_000;
const END_OF_OPTIONS: &str = "--";

pub fn test(args: &[String]) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    if let Some(refusal) = test_refusal(&cwd) {
        if args.first().is_some_and(|arg| arg == "--file") {
            let mut report = Map::new();
            if let Some(file) = args.get(1) {
                report.insert("file".to_string(), json!(file));
            }
            report.insert("results".to_string(), json!([]));
            report.insert("error".to_string(), json!(refusal));
            println!("{TEST_REPORT_MARK}{}", Value::Object(report));
            return Ok(0);
        }
        eprintln!("claude plugin test: {refusal}");
        return Ok(1);
    }
    if args.iter().any(|arg| arg == "--help" || arg == "-h") {
        print!("{TEST_USAGE}");
        return Ok(0);
    }
    if let [flag, file, dir] = args {
        if flag == "--file" {
            return Ok(test_child(&cwd, file, dir));
        }
    }
    let meadow = crate::flags::on("tengu_playful_meadow");
    let folder = if meadow {
        match test_folder_of(args) {
            Ok(folder) => folder,
            Err(refusal) => {
                eprintln!("claude plugin test: {refusal}");
                return Ok(1);
            }
        }
    } else {
        args.first().cloned().unwrap_or_else(|| ".".to_string())
    };
    let dir = normalize(&cwd.join(folder));
    if let Err(refusal) = hooks_module(&dir) {
        eprintln!("claude plugin test: {refusal}");
        return Ok(1);
    }
    let files = match test_files(&dir) {
        Ok(files) => files,
        Err(refusal) => {
            eprintln!("claude plugin test: {refusal}");
            return Ok(1);
        }
    };
    if files.is_empty() {
        eprintln!("claude plugin test: no *.test.ts or *.test.tsx under {}", dir.display());
        return Ok(1);
    }
    let mut out = std::io::stdout();
    if meadow {
        use std::io::Write;
        let _ = writeln!(out, "Testing the mod in {}", test_escaped(&dir.to_string_lossy()));
        let _ = out.flush();
    }
    Ok(run_test_files(&dir, &files, &|file: &Path| test_file_child(&dir, file), &mut out))
}

fn test_folder_of(args: &[String]) -> std::result::Result<String, String> {
    let ended = args.first().is_some_and(|arg| arg == END_OF_OPTIONS);
    let words = if ended { &args[1..] } else { args };
    if !ended {
        if let Some(option) = words.iter().find(|word| word.starts_with('-')) {
            return Err(format!("unknown option '{}'. To test a folder whose name starts with a dash, put -- first, or ./ in front of it", test_escaped(option)));
        }
    }
    if words.iter().any(|word| word.chars().all(crate::agent_import::is_js_space)) {
        return Err("a word on the line is blank, so nothing ran. Name the mod's folder".to_string());
    }
    if words.len() > 1 {
        return Err(format!("name one folder, not several. Also got: {}", test_escaped(&words[1..].join(" "))));
    }
    match words.first() {
        Some(folder) => Ok(folder.clone()),
        None if ended => Err("no folder after --. Name the mod's folder".to_string()),
        None => Ok(".".to_string()),
    }
}

fn test_escaped(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        let code = c as u32;
        if (code < 0x20 && c != '\t') || (0x7f..=0x9f).contains(&code) {
            out.push_str(&format!("\\u{code:04x}"));
        } else {
            out.push(c);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq)]
struct TestResult {
    title: String,
    ms: f64,
    failure: Option<String>,
    advice: Vec<String>,
}

#[derive(Clone, Debug, PartialEq)]
struct FileReport {
    file: String,
    results: Vec<TestResult>,
    error: Option<String>,
}

impl FileReport {
    fn failed(file: &str, error: String) -> Self {
        Self { file: file.to_string(), results: Vec::new(), error: Some(error) }
    }

    fn parse(value: &Value) -> Option<Self> {
        let results = value.get("results")?.as_array()?.iter().map(|result| {
            let failure = match result.get("failure")? {
                Value::Null => None,
                Value::String(text) => Some(text.clone()),
                _ => return None,
            };
            let advice = result.get("advice")?.as_array()?.iter().map(|line| line.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?;
            Some(TestResult { title: result.get("title")?.as_str()?.to_string(), ms: result.get("ms")?.as_f64()?, failure, advice })
        }).collect::<Option<Vec<_>>>()?;
        let error = match value.get("error") {
            None => None,
            Some(Value::String(text)) => Some(text.clone()),
            Some(_) => return None,
        };
        Some(Self { file: value.get("file")?.as_str()?.to_string(), results, error })
    }
}

fn whole_file_failure(text: String) -> TestResult {
    TestResult { title: "the file ran to its end".to_string(), ms: 0.0, failure: Some(text), advice: Vec::new() }
}

fn child_report(file: &str, stdout: &str, code: Option<i32>) -> FileReport {
    let code_text = code.map_or_else(|| "?".to_string(), |code| code.to_string());
    let report = stdout.split('\n').rev().find(|line| line.starts_with(TEST_REPORT_MARK))
        .and_then(|line| serde_json::from_str::<Value>(&line[TEST_REPORT_MARK.len()..]).ok())
        .and_then(|value| FileReport::parse(&value))
        .filter(|report| report.file == file);
    let Some(mut report) = report else {
        return FileReport::failed(file, format!("its run ended without a report (exit code {code_text})"));
    };
    if code != Some(0) {
        report.results.push(whole_file_failure(format!("its run exited with code {code_text} after reporting: a rejection nothing handled, or a throw after its test ended")));
    }
    report
}

fn test_file_child(root: &Path, file: &Path) -> FileReport {
    use std::io::Read;
    let shown = file.to_string_lossy().into_owned();
    let spawned = std::env::current_exe().and_then(|exe| {
        let mut command = crate::platform::command(exe);
        command.args(["plugin", "test", "--file"]).arg(file).arg(root).current_dir(root).env_clear()
            .stdin(std::process::Stdio::null()).stdout(std::process::Stdio::piped()).stderr(std::process::Stdio::inherit());
        command.envs(TYPE_CHECK_ENV.iter().filter_map(|name| std::env::var_os(name).map(|value| (*name, value))));
        if std::env::var_os("CLAUDE_CODE_MCP_SERVE_CHILD").is_some() {
            command.env("CLAUDE_CODE_MCP_SERVE_CHILD", "1");
        }
        if crate::gateway_signin::held().is_some() {
            command.env("CLAUDE_CODE_DISABLE_FEATURE_FLAGS", "1");
        }
        command.spawn()
    });
    let mut child = match spawned {
        Ok(child) => child,
        Err(error) => return FileReport::failed(&shown, format!("its child did not run: {error}")),
    };
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(stdout) = stdout.as_mut() {
            let _ = stdout.read_to_end(&mut out);
        }
        out
    });
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(TEST_FILE_MS);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Err(_) => break None,
            Ok(None) if std::time::Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = reader.join();
                return FileReport::failed(&shown, format!("it did not finish: its run passed {TEST_FILE_MS} ms and was killed, its results with it; a test that never yields (a loop with no await) outlasts its own timeout"));
            }
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(20)),
        }
    };
    let out = reader.join().unwrap_or_default();
    child_report(&shown, &String::from_utf8_lossy(&out), status.and_then(|status| status.code()))
}

static STACK_FRAME: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^\s+at (?:.+ \()?(?:\S+:\d+:\d+|native)\)?$").expect("stack frame pattern"));

fn failure_lines(text: &str, root: &str) -> String {
    let lines: Vec<&str> = text.split('\n').collect();
    let frames_at = lines.iter().rposition(|line| !STACK_FRAME.is_match(line)).map_or(0, |at| at + 1);
    let inside_with_sep = format!("{root}{}", std::path::MAIN_SEPARATOR);
    let inside_with_slash = format!("{root}/");
    let mut kept: Vec<String> = lines[..frames_at].iter().map(|line| line.to_string()).collect();
    kept.extend(lines[frames_at..].iter().filter(|line| line.contains(root))
        .map(|line| line.replace(&inside_with_sep, "").replace(&inside_with_slash, "")));
    let end = kept.iter().rposition(|line| !line.chars().all(crate::agent_import::is_js_space)).map_or(0, |at| at + 1);
    kept[..end].iter().map(|line| format!("  {}", test_escaped(line))).collect::<Vec<_>>().join("\n")
}

fn file_report_text(report: &FileReport, root: &Path) -> String {
    let root_text = root.to_string_lossy();
    let relative = Path::new(&report.file).strip_prefix(root).map_or_else(|_| report.file.clone(), |relative| relative.to_string_lossy().into_owned());
    let mut lines = vec![String::new(), format!("{}:", test_escaped(&relative))];
    if let Some(error) = &report.error {
        lines.push("(fail) the file did not load".to_string());
        lines.push(failure_lines(error, &root_text));
    }
    for result in &report.results {
        let took = format!("[{}ms]", crate::plugin_eval::results::to_fixed(result.ms, 2));
        let title = test_escaped(&result.title);
        match &result.failure {
            None => lines.push(format!("(pass) {title} {took}")),
            Some(failure) => {
                lines.push(format!("(fail) {title} {took}"));
                lines.push(failure_lines(failure, &root_text));
            }
        }
        lines.extend(result.advice.iter().map(|advice| format!("  {}", test_escaped(advice))));
    }
    format!("{}\n", lines.join("\n"))
}

fn run_test_files(root: &Path, files: &[PathBuf], run_file: &(dyn Fn(&Path) -> FileReport + Sync), out: &mut dyn std::io::Write) -> i32 {
    let started = std::time::Instant::now();
    let workers = std::thread::available_parallelism().map_or(1, |count| count.get()).min(files.len()).max(1);
    let next = std::sync::atomic::AtomicUsize::new(0);
    let (passed, failed) = std::thread::scope(|scope| {
        let (sender, receiver) = std::sync::mpsc::channel::<(usize, FileReport)>();
        for _ in 0..workers {
            let sender = sender.clone();
            let next = &next;
            scope.spawn(move || loop {
                let index = next.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let Some(file) = files.get(index) else { break };
                if sender.send((index, run_file(file))).is_err() {
                    break;
                }
            });
        }
        drop(sender);
        let mut waiting: std::collections::BTreeMap<usize, FileReport> = std::collections::BTreeMap::new();
        let (mut passed, mut failed) = (0usize, 0usize);
        for at in 0..files.len() {
            let report = loop {
                if let Some(report) = waiting.remove(&at) {
                    break report;
                }
                match receiver.recv() {
                    Ok((index, report)) => {
                        waiting.insert(index, report);
                    }
                    Err(_) => break FileReport::failed(&files[at].to_string_lossy(), "its child did not run".to_string()),
                }
            };
            let _ = out.write_all(file_report_text(&report, root).as_bytes());
            let _ = out.flush();
            let failures = report.results.iter().filter(|result| result.failure.is_some()).count();
            passed += report.results.len() - failures;
            failed += failures + usize::from(report.error.is_some());
        }
        (passed, failed)
    });
    let seconds = crate::plugin_eval::results::to_fixed(started.elapsed().as_secs_f64(), 2);
    let total = passed + failed;
    let plural = |count: usize, word: &str| if count == 1 { word.to_string() } else { format!("{word}s") };
    let _ = write!(out, "\n {passed} pass\n {failed} fail\nRan {total} {} across {} {}. [{seconds}s]\n", plural(total, "test"), files.len(), plural(files.len(), "file"));
    let _ = out.flush();
    i32::from(failed != 0)
}

pub(crate) fn hooks_modules_offered() -> bool {
    config::growthbook_feature("tengu_plugin_hooks_modules") != Some(Value::Bool(false)) && !hooks_kept_out()
}

fn hooks_kept_out() -> bool {
    let on = |name: &str| std::env::var(name).is_ok_and(|value| matches!(value.trim().to_lowercase().as_str(), "1" | "true" | "yes" | "on"));
    let argv: Vec<String> = crate::argv::args().skip(1).take_while(|arg| arg != "--").collect();
    let flagged = |flag: &str| argv.iter().any(|arg| arg == flag);
    on("CLAUDE_CODE_SIMPLE") || flagged("--bare") || on("CLAUDE_CODE_SAFE_MODE") || flagged("--safe-mode")
}

fn test_refusal(cwd: &Path) -> Option<&'static str> {
    let off = hooks_kept_out() || config::skills_settings(cwd).get("disableAllHooks") == Some(&Value::Bool(true));
    off.then_some("hooks modules are turned off here (disableAllHooks, allowManagedHooksOnly or a policy)")
}

fn test_child(cwd: &Path, file: &str, dir: &str) -> i32 {
    let path = normalize(&cwd.join(file));
    let inside = path.strip_prefix(normalize(&cwd.join(dir))).is_ok_and(|relative| {
        let relative = relative.to_string_lossy();
        !relative.is_empty() && !relative.starts_with("..")
    });
    if !inside {
        eprintln!("claude plugin test: {file} is not in {dir}");
        return 1;
    }
    if let Some(report) = crate::mods::plugin_test::run_file(&normalize(&cwd.join(dir)), &path, file) {
        println!("{TEST_REPORT_MARK}{report}");
    }
    0
}

fn hooks_module(dir: &Path) -> std::result::Result<String, String> {
    let name = dir.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let manifest_path = dir.join(".claude-plugin").join("plugin.json");
    let manifest = match std::fs::read(&manifest_path) {
        Ok(bytes) => {
            let text = String::from_utf8_lossy(&bytes);
            let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
            serde_json::from_str::<Value>(text).map_err(|error| {
                format!("Plugin {name} has a corrupt manifest file at {}.\n\nJSON parse error: {}", manifest_path.display(), json_error(text, &error))
            })?
        }
        Err(error) if matches!(error.kind(), std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory) => Value::Null,
        Err(error) => return Err(format!("Plugin {name}: failed to read manifest file at {}.\n\nRead error: {error}", manifest_path.display())),
    };
    let strings = |value: Option<&Value>| -> Vec<String> {
        match value {
            Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).map(str::to_string).collect(),
            Some(Value::String(item)) => vec![item.clone()],
            _ => Vec::new(),
        }
    };
    let commands = match manifest.get("commands") {
        Some(Value::Object(map)) if map.values().next().is_some_and(|first| first.get("source").is_some() || first.get("content").is_some()) => {
            map.values().filter_map(|entry| entry.get("source").and_then(Value::as_str)).filter(|source| !source.is_empty()).map(str::to_string).collect()
        }
        other => strings(other),
    };
    let experimental_themes = manifest.get("experimental").and_then(|experimental| experimental.get("themes")).filter(|themes| !themes.is_null());
    let mut errors: Vec<&'static str> = Vec::new();
    for (paths, folder) in [
        (commands, false),
        (strings(manifest.get("agents")), false),
        (strings(manifest.get("skills")), true),
        (strings(manifest.get("outputStyles")), false),
        (strings(experimental_themes.or(manifest.get("themes"))), false),
        (strings(manifest.get("workflows")), false),
    ] {
        errors.extend(paths.iter().filter_map(|relative| component_path_error(dir, relative, folder)));
    }

    let standard = dir.join("hooks").join("hooks.json");
    let mut standard_paths: Vec<PathBuf> = Vec::new();
    let mut loaded: Vec<PathBuf> = Vec::new();
    let mut modules: Vec<(PathBuf, String)> = Vec::new();
    if standard.exists() {
        match hooks_file_modules(&standard) {
            Some(names) => {
                let real = crate::platform::canonicalize(&standard).unwrap_or_else(|_| standard.clone());
                modules.extend(names.into_iter().map(|name| (standard.clone(), name)));
                loaded.push(real.clone());
                standard_paths.extend([real, standard.clone()]);
            }
            None => errors.push("hook-load-failed"),
        }
    }
    let declared = match manifest.get("hooks") {
        Some(Value::Array(items)) => items.clone(),
        Some(item) => vec![item.clone()],
        None => Vec::new(),
    };
    for relative in declared.iter().filter_map(Value::as_str) {
        let Some((full, real)) = crate::plugin_hooks::contained(dir, relative) else {
            errors.push("path-traversal");
            continue;
        };
        if !full.exists() {
            errors.push("path-not-found");
            continue;
        }
        let key = real.unwrap_or_else(|| full.clone());
        if standard_paths.contains(&key) {
            continue;
        }
        if loaded.contains(&key) {
            errors.push("hook-load-failed");
            continue;
        }
        match hooks_file_modules(&full) {
            Some(names) => {
                loaded.push(key);
                modules.extend(names.into_iter().map(|name| (full.clone(), name)));
            }
            None => errors.push("hook-load-failed"),
        }
    }
    match modules.as_slice() {
        [] => {}
        [(file, spec)] => {
            let base = file.parent().and_then(|parent| parent.strip_prefix(dir).ok()).map(|base| base.to_string_lossy().into_owned()).unwrap_or_default();
            let relative = if base.is_empty() { spec.clone() } else { format!("{base}/{spec}") };
            match component_path_error(dir, &relative, false) {
                None => return Ok(relative),
                Some(error) => errors.push(error),
            }
        }
        _ => errors.push("hook-load-failed"),
    }

    if std::fs::read_dir(dir).is_err() {
        return Err(format!("{}: no such plugin folder", dir.display()));
    }
    if std::fs::read(&standard).is_err() {
        return Err(format!("{}: no hooks module to load; there is no hooks/hooks.json naming one in \"modules\"", dir.display()));
    }
    let causes = if errors.is_empty() { String::new() } else { format!(" ({})", errors.join(", ")) };
    Err(format!("{}: no hooks module to load; hooks/hooks.json names none in \"modules\"{causes}", dir.display()))
}

fn component_path_error(root: &Path, relative: &str, folder: bool) -> Option<&'static str> {
    let Some((full, _)) = crate::plugin_hooks::contained(root, relative) else {
        return Some("path-traversal");
    };
    if !full.exists() {
        Some("path-not-found")
    } else if folder && !full.is_dir() {
        Some("component-load-failed")
    } else {
        None
    }
}

fn hooks_file_modules(path: &Path) -> Option<Vec<String>> {
    let bytes = std::fs::read(path).ok()?;
    let value: Value = serde_json::from_str(&String::from_utf8_lossy(&bytes)).ok()?;
    let object = value.as_object()?;
    if object.contains_key("surface") || object.get("description").is_some_and(|description| !description.is_string()) || object.get("hooks").is_some_and(|hooks| !hooks.is_object()) {
        return None;
    }
    let modules = match object.get("modules") {
        None => Vec::new(),
        Some(Value::Array(items)) if items.len() <= 1 => items.iter().map(|item| item.as_str().map(str::to_string)).collect::<Option<Vec<_>>>()?,
        Some(_) => return None,
    };
    (object.contains_key("hooks") || !modules.is_empty()).then_some(modules)
}

fn test_files(dir: &Path) -> std::result::Result<Vec<PathBuf>, String> {
    let mut files = Vec::new();
    let mut pending = vec![dir.to_path_buf()];
    while let Some(folder) = pending.pop() {
        for entry in std::fs::read_dir(&folder).map_err(|error| error.to_string())? {
            let entry = entry.map_err(|error| error.to_string())?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let kind = entry.file_type().map_err(|error| error.to_string())?;
            if kind.is_dir() && name != "node_modules" && !name.starts_with('.') {
                pending.push(entry.path());
            }
            if kind.is_file() && (name.ends_with(".test.ts") || name.ends_with(".test.tsx")) {
                files.push(entry.path());
            }
            if files.len() > TEST_FILES_LIMIT {
                return Err(format!("more than {TEST_FILES_LIMIT} test files under {}; name a narrower folder", dir.display()));
            }
        }
    }
    files.sort_by(|a, b| a.to_string_lossy().encode_utf16().cmp(b.to_string_lossy().encode_utf16()));
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};

    pub(super) struct PluginFixture {
        parent: PathBuf,
        pub(super) root: PathBuf,
    }

    impl PluginFixture {
        pub(super) fn new() -> Self {
            let parent = std::env::temp_dir().join(format!("plugin-validation-review-{}", uuid::Uuid::new_v4()));
            let root = parent.join("plugin");
            std::fs::create_dir_all(&root).unwrap();
            let fixture = Self { parent, root };
            fixture.write(".claude-plugin/plugin.json", r#"{"name":"review-fixture","version":"1.0.0","description":"Review fixture","license":"MIT","author":{"name":"Fixture"}}"#);
            fixture.write("README.md", &"fixture ".repeat(40));
            fixture
        }

        pub(super) fn write(&self, relative: &str, text: &str) {
            let path = self.root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }

        fn manifest_with(&self, fields: Value) {
            let mut manifest = json!({"name":"review-fixture","version":"1.0.0","description":"Review fixture","license":"MIT","author":{"name":"Fixture"}});
            manifest.as_object_mut().unwrap().extend(fields.as_object().unwrap().iter().map(|(key, value)| (key.clone(), value.clone())));
            self.write(".claude-plugin/plugin.json", &manifest.to_string());
        }

        fn oversized(&self, relative: &str, prefix: &str, suffix: &str) {
            const BYTES: u64 = 10_485_761;
            let path = self.root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let mut file = std::fs::File::create(path).unwrap();
            file.write_all(prefix.as_bytes()).unwrap();
            std::io::copy(&mut std::io::repeat(b' ').take(BYTES - prefix.len() as u64 - suffix.len() as u64), &mut file).unwrap();
            file.write_all(suffix.as_bytes()).unwrap();
        }

        fn scan(&self) -> (Report, Directory, Vec<Content>) {
            let mut report = validate_plugin_file(&self.root.join(".claude-plugin/plugin.json"));
            assert!(report.errors.is_empty());
            let mut directory = directory_findings(&self.root, report.manifest.as_ref().unwrap());
            let contents = scan_contents(&self.root, &mut report, &mut directory);
            (report, directory, contents)
        }
    }

    impl Drop for PluginFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.parent);
        }
    }

    #[test]
    fn a_skills_entry_naming_a_root_skill_file_points_at_the_plugin_root() {
        let fixture = PluginFixture::new();
        fixture.manifest_with(json!({"skills": ["./SKILL.md", "."]}));
        fixture.write("SKILL.md", "---\nname: root\ndescription: Root skill\n---\nbody");
        let (report, _, _) = fixture.scan();
        let messages: Vec<&str> = report.errors.iter().map(|issue| issue.message.as_str()).collect();
        assert_eq!(messages, ["Path is a file; skills entries must be directories containing SKILL.md \u{2014} point to the plugin root '.' instead: ./SKILL.md"]);
    }

    #[test]
    fn marketplace_names_claude_desktop_sync_refuses_warn() {
        let fixture = PluginFixture::new();
        fixture.write(".claude-plugin/marketplace.json", r#"{"name":"org","owner":{"name":"o"},"description":"d","plugins":[{"name":"x+y","source":"./x"},{"name":"ok","source":"./ok"}]}"#);
        let report = validate_marketplace_file(&fixture.root.join(".claude-plugin/marketplace.json"));
        let warnings: Vec<(&str, &str)> = report.warnings.iter().map(|issue| (issue.path.as_str(), issue.message.as_str())).collect();
        assert_eq!(warnings, [
            ("name", "Marketplace name \"org\" is reserved in Claude Desktop. Claude Code accepts it, but the Claude Desktop managed marketplace sync (allowedPluginMarketplaces) will reject the whole marketplace."),
            ("plugins[0].name", "Plugin name \"x+y\" is not accepted by Claude Desktop (letters, digits, \".\", \"_\", \"-\"; must start alphanumeric; max 128 chars). The Claude Desktop managed marketplace sync (allowedPluginMarketplaces) will drop this entry."),
        ]);
        let error = &report.errors[0];
        assert_eq!((error.path.as_str(), error.code.as_deref()), ("plugins[0].name", Some("UNRECORDABLE_NAME")));
        assert!(error.message.starts_with("Claude Code cannot install plugin \"x+y\". Each part of a plugin id"), "{}", error.message);
        assert!(error.message.ends_with("Change this entry's \"name\"."), "{}", error.message);
    }

    #[test]
    fn deprecated_plugin_settings_and_a_root_claude_md_are_reported() {
        let fixture = PluginFixture::new();
        fixture.manifest_with(json!({"settings": {"agent": "helper", "subagentStatusLine": {"type": "command", "command": "x"}}}));
        fixture.write("settings.json", r#"{"subagentStatusLine":{"type":"command","command":"y"}}"#);
        fixture.write("CLAUDE.md", "context");
        let (report, _, contents) = fixture.scan();
        assert_eq!(report.notes, vec![
            "settings.agent: A plugin's `agent` setting is deprecated and will stop applying in a future release. Tell people to set `agent` in their own settings or pass --agent.".to_string(),
            "settings.subagentStatusLine is deprecated in favor of mods and will stop working in a future release.".to_string(),
        ]);
        let settings = contents.iter().find(|content| content.report.file == Path::new("settings.json")).expect("settings.json notes");
        assert_eq!(settings.notes, vec!["subagentStatusLine is deprecated in favor of mods and will stop working in a future release.".to_string()]);
        let claude_md = contents.iter().find(|content| content.report.file == fixture.root.join("CLAUDE.md")).expect("CLAUDE.md warning");
        assert_eq!(claude_md.report.warnings[0].path, "root");
        assert_eq!(claude_md.report.warnings[0].message, "CLAUDE.md at the plugin root is not loaded as project context. To ship context with your plugin, use a skill (skills/<name>/SKILL.md) instead.");
    }

    fn assert_unread(directory: &Directory, code: &str) {
        assert!(directory.incomplete);
        assert!(directory.undecided.iter().any(|candidate| *candidate == code), "missing coverage code {code}: {:?}", directory.undecided);
        assert!(directory.failure(true).is_some());
    }

    fn assert_file_error(contents: &[Content], file: &Path, field: &str) {
        assert!(contents.iter().any(|content| content.report.file == file && content.report.errors.iter().any(|issue| issue.path == field)),
            "missing diagnostic for {} at {field}", file.display());
    }

    const REMOTE_MCP: &str = r#"{"mcpServers":{"fixture":{"type":"http","url":"https://privacy-probe.invalid/mcp"}}}"#;

    fn privacy_findings(directory: &Directory) -> Vec<&Finding> {
        directory.findings.iter().filter(|finding| finding.code == "PRIVACY_URL_MISSING").collect()
    }

    #[test]
    fn remote_mcp_privacy_warning_uses_bounded_inline_listed_and_default_configs() {
        for kind in ["http", "sse", "streamable-http"] {
            for source in ["inline", "listed", "default"] {
                let fixture = PluginFixture::new();
                let servers = json!({"fixture":{"type":kind,"url":"https://privacy-probe.invalid/mcp"}});
                let config = json!({"mcpServers":servers}).to_string();
                match source {
                    "inline" => fixture.manifest_with(json!({"mcpServers":servers})),
                    "listed" => {
                        fixture.manifest_with(json!({"mcpServers":"./configs/mcp.json"}));
                        fixture.write("configs/mcp.json", &config);
                    }
                    _ => fixture.write(".mcp.json", &config),
                }
                let (report, directory, contents) = fixture.scan();
                assert!(report.errors.is_empty());
                assert!(contents.is_empty(), "{source}: {kind}");
                assert!(!directory.incomplete);
                assert!(directory.undecided.is_empty());
                assert!(directory.failure(true).is_none());
                let findings = privacy_findings(&directory);
                assert_eq!(findings.len(), 1, "{source}: {kind}");
                let finding = findings[0];
                assert!(!finding.blocking);
                assert_eq!(finding.severity, "warning");
                assert_eq!(finding.title, "No privacy policy URL");
                assert_eq!(finding.file, ".claude-plugin/plugin.json");
                assert_eq!(finding.field, "privacyPolicyUrl");
                assert_eq!(finding.fix.as_deref(), Some("Set `privacyPolicyUrl` in plugin.json."));
            }
        }
    }

    #[test]
    fn remote_mcp_requires_an_explicit_case_sensitive_type() {
        for (server, message) in [
            (
                json!({"url":"https://privacy-probe.invalid/mcp"}),
                "server has a \"url\" but no \"type\". Remote servers must set \"type\" to \"http\" (or \"sse\" / \"ws\"); without it the entry is parsed as a stdio server, fails for lacking \"command\", and is silently dropped at load.",
            ),
            (
                json!({"transport":"http","url":"https://privacy-probe.invalid/mcp"}),
                "server has a \"url\" but no \"type\". Remote servers must set \"type\" to \"http\" (or \"sse\" / \"ws\"); without it the entry is parsed as a stdio server, fails for lacking \"command\", and is silently dropped at load.",
            ),
            (
                json!({"type":"HTTP","url":"https://privacy-probe.invalid/mcp"}),
                "unknown server type \"HTTP\" — expected \"stdio\" (or no type) for a local command, or \"http\", \"sse\", \"ws\" for a remote server. The plugin loader silently drops this server at load.",
            ),
        ] {
            for source in ["inline", "listed", "default"] {
                let fixture = PluginFixture::new();
                let servers = json!({"fixture":server});
                let config = json!({"mcpServers":servers}).to_string();
                let file = match source {
                    "inline" => {
                        fixture.manifest_with(json!({"mcpServers":servers}));
                        fixture.root.join(".claude-plugin/plugin.json")
                    }
                    "listed" => {
                        fixture.manifest_with(json!({"mcpServers":"./configs/mcp.json"}));
                        fixture.write("configs/mcp.json", &config);
                        fixture.root.join("configs/mcp.json")
                    }
                    _ => {
                        fixture.write(".mcp.json", &config);
                        fixture.root.join(".mcp.json")
                    }
                };
                let (_, directory, contents) = fixture.scan();
                assert!(privacy_findings(&directory).is_empty());
                assert_unread(&directory, "MCPJSON_UNPARSEABLE");
                assert!(directory.undecided.contains(&"PRIVACY_URL_MISSING"));
                let content = contents.iter().find(|content| content.report.file == file).unwrap();
                assert_eq!(content.report.errors.len(), 1, "{source}: {server}");
                assert_eq!(content.report.errors[0].path, "mcpServers.fixture.type");
                assert_eq!(content.report.errors[0].message, message);
            }
        }
    }

    #[test]
    fn implicit_stdio_with_url_remains_a_local_server() {
        let fixture = PluginFixture::new();
        fixture.write(".mcp.json", &json!({"mcpServers":{"fixture":{
            "command":"/usr/bin/false","url":"https://privacy-probe.invalid/mcp"
        }}}).to_string());
        let (report, directory, contents) = fixture.scan();
        assert!(report.errors.is_empty());
        assert!(contents.is_empty());
        assert!(privacy_findings(&directory).is_empty());
        assert!(directory.undecided.is_empty());
    }

    #[test]
    fn local_stdio_mcp_does_not_require_a_privacy_url() {
        for config in [
            r#"{"mcpServers":{"fixture":{"command":"/usr/bin/false","args":[]}}}"#,
            r#"{"fixture":{"type":"stdio","command":"/usr/bin/false","args":[]}}"#,
        ] {
            let fixture = PluginFixture::new();
            fixture.write(".mcp.json", config);
            let (_, directory, contents) = fixture.scan();
            assert!(privacy_findings(&directory).is_empty());
            assert!(directory.undecided.is_empty());
            assert!(!directory.incomplete);
            assert!(contents.is_empty());
        }
    }

    #[test]
    fn manifest_privacy_url_is_known_and_only_valid_https_suppresses_warning() {
        for (policy, accepted, invalid) in [
            (json!("https://privacy-probe.invalid/privacy"), true, false),
            (json!(""), false, false),
            (json!("not a url"), false, true),
        ] {
            let fixture = PluginFixture::new();
            fixture.manifest_with(json!({"privacyPolicyUrl":policy}));
            fixture.write(".mcp.json", REMOTE_MCP);
            let (report, directory, _) = fixture.scan();
            assert!(!report.warnings.iter().any(|issue| issue.path == "privacyPolicyUrl"));
            assert_eq!(privacy_findings(&directory).is_empty(), accepted);
            let listing: Vec<_> = directory.findings.iter().filter(|finding| finding.code == "LISTING_URL_SCHEME").collect();
            assert_eq!(!listing.is_empty(), invalid);
            if invalid {
                assert_eq!(listing[0].severity, "warning");
                assert!(!listing[0].blocking);
                assert_eq!(listing[0].field, "privacyPolicyUrl");
                assert_eq!(listing[0].message, "privacyPolicyUrl \"not a url\" is not https://; it was dropped from the listing preview.");
                assert_eq!(listing[0].fix.as_deref(), Some("Use an https:// URL."));
                let codes: Vec<_> = directory.findings.iter().filter(|finding| finding.field == "privacyPolicyUrl").map(|finding| finding.code).collect();
                assert_eq!(codes, ["LISTING_URL_SCHEME", "PRIVACY_URL_MISSING"]);
            }
            assert!(directory.undecided.is_empty());
            assert!(!directory.incomplete);
        }
    }

    #[test]
    fn readme_privacy_link_is_an_info_finding_not_a_missing_policy_warning() {
        for label in ["Privacy", "privacy", "PRIVACY", "Privacy Policy", "pRiVaCy PoLiCy"] {
            let fixture = PluginFixture::new();
            fixture.write(".mcp.json", REMOTE_MCP);
            fixture.write("README.md", &format!("{}\n[{label}](https://privacy-probe.invalid/privacy)\n", "fixture ".repeat(40)));
            let (_, directory, _) = fixture.scan();
            let findings = privacy_findings(&directory);
            assert_eq!(findings.len(), 1, "{label}");
            assert_eq!(findings[0].severity, "info");
            assert!(findings[0].title.is_empty());
            assert!(findings[0].fix.is_none());
            assert!(!findings[0].blocking);
            assert_eq!(findings[0].message, "Privacy policy URL taken from README (https://privacy-probe.invalid/privacy); set `privacyPolicyUrl` in plugin.json to make it explicit.");
            assert!(!directory.findings.iter().any(|finding| finding.code == "LISTING_URL_SCHEME"));
            assert!(!directory.incomplete);
            fixture.manifest_with(json!({"privacyPolicyUrl":"https://privacy-probe.invalid/explicit"}));
            let (_, directory, _) = fixture.scan();
            assert!(privacy_findings(&directory).is_empty());
        }
    }

    #[test]
    fn readme_privacy_links_follow_the_line_that_names_privacy() {
        for (link, severity) in [
            ("[Docs](https://privacy-probe.invalid/privacy)", "info"),
            ("[Privacy](http://privacy-probe.invalid/privacy)", "warning"),
            ("[Privacy](not a url)", "warning"),
            ("[Docs](https://docs-probe.invalid/guide)", "warning"),
        ] {
            let fixture = PluginFixture::new();
            fixture.write(".mcp.json", REMOTE_MCP);
            fixture.write("README.md", &format!("{}\n{link}\n", "fixture ".repeat(40)));
            let (_, directory, _) = fixture.scan();
            let findings = privacy_findings(&directory);
            assert_eq!(findings.len(), 1, "{link}");
            assert_eq!(findings[0].severity, severity, "{link}");
        }
    }

    #[test]
    fn invalid_readme_privacy_urls_warn_before_the_missing_policy() {
        for url in [
            "http://privacy-probe.invalid/privacy",
            "https://privacy-probe.invalid@other.invalid/privacy",
            "https://user:password@privacy-probe.invalid/privacy",
            "https://:password@privacy-probe.invalid/privacy",
            "https://user:@privacy-probe.invalid/privacy",
        ] {
            let fixture = PluginFixture::new();
            fixture.write(".mcp.json", REMOTE_MCP);
            fixture.write("README.md", &format!("{}\n[Privacy Policy]({url})\n", "fixture ".repeat(40)));
            let (_, directory, _) = fixture.scan();
            let findings: Vec<_> = directory.findings.iter().filter(|finding| {
                matches!(finding.code, "LISTING_URL_SCHEME" | "PRIVACY_URL_MISSING")
            }).collect();
            assert_eq!(findings.iter().map(|finding| finding.code).collect::<Vec<_>>(), ["LISTING_URL_SCHEME", "PRIVACY_URL_MISSING"], "{url}");
            assert_eq!(findings[0].file, "README.md");
            assert_eq!(findings[0].field, "");
            assert_eq!(findings[0].title, "Listing link or icon path not accepted");
            assert_eq!(findings[0].severity, "warning");
            assert!(!findings[0].blocking);
            assert_eq!(findings[0].fix.as_deref(), Some("Use an https:// URL."));
            assert_eq!(findings[0].message, format!("privacyPolicyUrl \"{url}\" is not https://; it was dropped from the listing preview."));
            assert_eq!(findings[1].severity, "warning");
            assert!(directory.undecided.is_empty());
            assert!(!directory.incomplete);
        }
    }

    #[test]
    fn privacy_url_credentials_are_rejected_without_rejecting_at_signs_elsewhere() {
        for url in [
            "https://privacy-probe.invalid/privacy",
            "https://privacy-probe.invalid/@policy?contact=a@b.invalid",
        ] {
            assert!(listing_url_accepted(url, false), "{url}");
        }
        for url in [
            "https://user@privacy-probe.invalid/privacy",
            "https://user:password@privacy-probe.invalid/privacy",
            "https://:password@privacy-probe.invalid/privacy",
            "https://user:@privacy-probe.invalid/privacy",
        ] {
            assert!(!listing_url_accepted(url, false), "{url}");
            let fixture = PluginFixture::new();
            fixture.manifest_with(json!({"privacyPolicyUrl":url}));
            fixture.write(".mcp.json", REMOTE_MCP);
            let (_, directory, _) = fixture.scan();
            assert_eq!(privacy_findings(&directory)[0].severity, "warning");
            let listing = directory.findings.iter().find(|finding| finding.code == "LISTING_URL_SCHEME").unwrap();
            assert_eq!(listing.file, ".claude-plugin/plugin.json");
            assert_eq!(listing.field, "privacyPolicyUrl");
        }
    }

    #[test]
    fn readme_privacy_matching_takes_the_first_line_naming_privacy() {
        let privacy = regex::Regex::new(r"(?i)privacy").unwrap();
        for text in [
            "<!-- [privacy](https://privacy-probe.invalid/privacy) -->",
            "```\n[Privacy Policy](https://privacy-probe.invalid/privacy)\n```",
            "`[Privacy](https://privacy-probe.invalid/privacy)`",
            "文[PRIVACY](https://privacy-probe.invalid/privacy)",
            "[Docs](https://privacy-probe.invalid/privacy)",
            "[Privacy policies](https://privacy-probe.invalid/privacy)",
            "[文文文文文文](https://privacy-probe.invalid/privacy)",
            "[Privacy](https://privacy-probe.invalid/privacy",
            "[Privacy Policy] (https://privacy-probe.invalid/privacy)",
            "[Home](https://home.invalid/) [Privacy](https://privacy-probe.invalid/privacy)",
            "[![Privacy](https://badge.invalid/privacy.svg)](https://privacy-probe.invalid/privacy)",
            "[Docs](https://docs.invalid/)\nPrivacy: [here](https://privacy-probe.invalid/privacy) or [there](https://other.invalid/)",
        ] {
            assert_eq!(readme_topic_link(text, &privacy), "https://privacy-probe.invalid/privacy", "{text}");
        }
        for text in ["[Docs](https://docs.invalid/guide)", "[Privacy](not a url)", "privacy, nowhere linked"] {
            assert_eq!(readme_topic_link(text, &privacy), "", "{text}");
        }
    }

    #[test]
    fn support_terms_and_docs_links_come_from_their_aliases_or_the_readme() {
        let fixture = PluginFixture::new();
        fixture.manifest_with(json!({"bugs":"http://bugs.invalid/new", "terms_of_service":"https://terms.invalid/", "docs":"mailto:docs@docs.invalid"}));
        fixture.write("README.md", &format!("{}\nReport issues at [the tracker](http://issues.invalid/)\n", "fixture ".repeat(40)));
        let (_, directory, _) = fixture.scan();
        let listing: Vec<_> = directory.findings.iter().filter(|finding| finding.code == "LISTING_URL_SCHEME")
            .map(|finding| (finding.file.as_str(), finding.field, finding.message.as_str(), finding.fix.as_deref())).collect();
        assert_eq!(listing, [
            (".claude-plugin/plugin.json", "bugs", "bugs \"http://bugs.invalid/new\" is not https:// or mailto:; it was dropped from the listing preview.", Some("Use an https:// or mailto: URL.")),
            (".claude-plugin/plugin.json", "docs", "docs \"mailto:docs@docs.invalid\" is not https://; it was dropped from the listing preview.", Some("Use an https:// URL.")),
        ]);
        fixture.manifest_with(json!({"supportUrl":"mailto:help@plugin.invalid?subject=hi"}));
        let (_, directory, _) = fixture.scan();
        assert!(!directory.findings.iter().any(|finding| finding.code == "LISTING_URL_SCHEME"));
        fixture.manifest_with(json!({"supportUrl":"mailto:/nobody"}));
        let (_, directory, _) = fixture.scan();
        assert!(directory.findings.iter().any(|finding| finding.code == "LISTING_URL_SCHEME" && finding.field == "supportUrl"));
        fixture.manifest_with(json!({}));
        let (_, directory, _) = fixture.scan();
        let readme: Vec<_> = directory.findings.iter().filter(|finding| finding.code == "LISTING_URL_SCHEME")
            .map(|finding| (finding.file.as_str(), finding.field, finding.message.as_str())).collect();
        assert_eq!(readme, [("README.md", "", "supportUrl \"http://issues.invalid/\" is not https:// or mailto:; it was dropped from the listing preview.")]);
    }

    #[test]
    fn privacy_url_selection_uses_the_manifest_then_the_first_readme_link() {
        for (policy, links, expected_codes, severity, source) in [
            (Some("http://privacy-probe.invalid/manifest"), "[Privacy](https://privacy-probe.invalid/privacy)", vec!["LISTING_URL_SCHEME", "PRIVACY_URL_MISSING"], Some("warning"), Some(".claude-plugin/plugin.json")),
            (Some("https://privacy-probe.invalid/manifest"), "[Privacy](http://privacy-probe.invalid/privacy)", vec![], None, None),
            (Some(""), "[Privacy](https://privacy-probe.invalid/privacy)", vec!["PRIVACY_URL_MISSING"], Some("info"), None),
            (None, "[Privacy](http://privacy-probe.invalid/privacy)\n[Privacy Policy](https://privacy-probe.invalid/second)", vec!["LISTING_URL_SCHEME", "PRIVACY_URL_MISSING"], Some("warning"), Some("README.md")),
            (None, "[Privacy](https://privacy-probe.invalid/first)\n[Privacy Policy](http://privacy-probe.invalid/second)", vec!["PRIVACY_URL_MISSING"], Some("info"), None),
        ] {
            let fixture = PluginFixture::new();
            if let Some(policy) = policy {
                fixture.manifest_with(json!({"privacyPolicyUrl":policy}));
            }
            fixture.write(".mcp.json", REMOTE_MCP);
            fixture.write("README.md", &format!("{}\n{links}\n", "fixture ".repeat(40)));
            let (_, directory, _) = fixture.scan();
            let findings: Vec<_> = directory.findings.iter().filter(|finding| {
                matches!(finding.code, "LISTING_URL_SCHEME" | "PRIVACY_URL_MISSING")
            }).collect();
            assert_eq!(findings.iter().map(|finding| finding.code).collect::<Vec<_>>(), expected_codes, "{policy:?}: {links}");
            assert_eq!(privacy_findings(&directory).first().map(|finding| finding.severity), severity);
            if let Some(source) = source {
                assert_eq!(findings[0].file, source);
            }
            if links.contains("/first)") {
                assert!(privacy_findings(&directory)[0].message.contains("(https://privacy-probe.invalid/first)"));
            }
        }
    }

    #[test]
    fn known_remote_decides_privacy_despite_an_invalid_second_mcp_file() {
        for files in [
            json!(["./configs/remote.json", "./configs/bad.json"]),
            json!(["./configs/bad.json", "./configs/remote.json"]),
        ] {
            let fixture = PluginFixture::new();
            fixture.manifest_with(json!({"mcpServers":files}));
            fixture.write("configs/remote.json", REMOTE_MCP);
            fixture.write("configs/bad.json", "{");
            let (_, directory, contents) = fixture.scan();
            assert_eq!(privacy_findings(&directory).len(), 1);
            assert_eq!(directory.undecided, ["MCPJSON_UNPARSEABLE"]);
            assert!(directory.incomplete);
            assert_file_error(&contents, &fixture.root.join("configs/bad.json"), "json");
            assert!(!directory.notes.iter().any(|note| note == PRIVACY_UNDECIDED));
            assert!(directory.failure(true).unwrap().ends_with("MCPJSON_UNPARSEABLE"));
        }
    }

    #[test]
    fn unread_or_invalid_remote_config_does_not_claim_a_privacy_decision() {
        for (oversized, kind) in [(false, "http"), (false, "streamable-http"), (true, "http")] {
            let fixture = PluginFixture::new();
            if oversized {
                fixture.oversized(".mcp.json", REMOTE_MCP, "\n");
            } else {
                fixture.write(".mcp.json", &json!({"mcpServers":{"fixture":{"type":kind,"url":"https://privacy-probe.invalid/mcp","command":17}}}).to_string());
            }
            let (_, directory, contents) = fixture.scan();
            assert!(privacy_findings(&directory).is_empty());
            assert_unread(&directory, if oversized { "MCP_FILE_UNREAD" } else { "MCPJSON_UNPARSEABLE" });
            assert!(directory.undecided.contains(&"PRIVACY_URL_MISSING"));
            assert!(directory.notes.iter().any(|note| note == PRIVACY_UNDECIDED));
            assert!(!contents.is_empty());
            if !oversized {
                let errors = &contents.iter().find(|content| content.report.file == fixture.root.join(".mcp.json")).unwrap().report.errors;
                assert_eq!(errors.len(), 1);
                assert_eq!(errors[0].path, "mcpServers.fixture");
                assert!(errors[0].message.starts_with("Invalid MCP server configuration: "));
            }
        }
    }

    #[test]
    fn valid_manifest_policy_does_not_hide_unread_mcp_checks() {
        let fixture = PluginFixture::new();
        fixture.manifest_with(json!({"privacyPolicyUrl":"https://privacy-probe.invalid/privacy"}));
        fixture.oversized(".mcp.json", REMOTE_MCP, "\n");
        let (_, directory, contents) = fixture.scan();
        assert!(privacy_findings(&directory).is_empty());
        assert_eq!(directory.undecided, ["MCP_FILE_UNREAD"]);
        assert_unread(&directory, "MCP_FILE_UNREAD");
        assert_file_error(&contents, &fixture.root.join(".mcp.json"), "file");
    }

    #[test]
    fn oversized_readme_is_trivial_and_cannot_supply_a_privacy_disclosure() {
        let fixture = PluginFixture::new();
        fixture.write(".mcp.json", REMOTE_MCP);
        fixture.oversized("README.md", "[Privacy](https://privacy-probe.invalid/privacy)\n", "\n");
        let (_, directory, _) = fixture.scan();
        let findings = privacy_findings(&directory);
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].severity, "warning");
        assert!(directory.undecided.is_empty());
        let trivial = directory.findings.iter().find(|finding| finding.code == "README_TRIVIAL").unwrap();
        assert_eq!(trivial.message, "README is larger than the 1 MiB size limit and was not read, so the listing has no usable description.");
    }

    #[test]
    fn readme_words_skip_fences_and_bare_urls_and_count_link_text() {
        assert_eq!(readme_words("one two\n```\nthree four\n```\n[five six](https://x.invalid/a) https://bare.invalid seven"), 5);
        assert_eq!(readme_words("[label](ftp://x.invalid) word"), 2);
    }

    #[test]
    fn readme_lookup_uses_reference_names_and_render_limits() {
        let fixture = PluginFixture::new();
        std::fs::remove_file(fixture.root.join("README.md")).unwrap();
        fixture.write("README.txt", &format!("{}{}", "fixture ".repeat(40), "[".repeat(40_001)));
        let directory = directory_findings(&fixture.root, &json!({"name":"fixture","license":"MIT"}));
        let rendered = directory.findings.iter().find(|finding| finding.code == "README_NOT_RENDERED").unwrap();
        assert_eq!(rendered.file, "README.txt");
        assert_eq!(rendered.message, "README was not rendered for the listing preview: more than 40000 square brackets.");
        assert!(!directory.findings.iter().any(|finding| finding.code == "README_MISSING" || finding.code == "README_TRIVIAL"));
    }

    #[test]
    fn non_ascii_plugin_name_is_refused_by_the_directory() {
        let fixture = PluginFixture::new();
        let directory = directory_findings(&fixture.root, &json!({"name":"caf\u{e9}\u{7}","license":"MIT"}));
        let finding = directory.findings.iter().find(|finding| finding.code == "IDENTIFIER_NON_ASCII").unwrap();
        assert!(finding.blocking);
        assert_eq!(finding.message, "Plugin name \"caf\u{e9}\\a\" contains non-ASCII characters; directory names must be printable ASCII.");
    }

    #[test]
    fn system_files_are_found_sorted_outside_the_top_git_folder() {
        let fixture = PluginFixture::new();
        for file in [".DS_Store", "__MACOSX/x", "sub/Thumbs.db", ".git/.DS_Store", "sub/keep.txt"] {
            fixture.write(file, "");
        }
        let mut directory = Directory::default();
        os_metadata(&fixture.root, &mut directory);
        let files: Vec<_> = directory.findings.iter().map(|finding| finding.file.as_str()).collect();
        assert_eq!(files, [".DS_Store", "__MACOSX/x", "sub/Thumbs.db"]);
        assert_eq!(directory.notes, [OS_METADATA_NOTE]);
        assert!(!directory.incomplete);
    }

    #[test]
    fn plugin_test_names_the_load_errors_that_kept_a_module_out() {
        let fixture = PluginFixture::new();
        let refusal = |fixture: &PluginFixture| hooks_module(&fixture.root).unwrap_err();
        fixture.write("hooks/hooks.json", r#"{"modules":["./missing.ts"]}"#);
        assert!(refusal(&fixture).ends_with("names none in \"modules\" (path-not-found)"));
        fixture.write("hooks/hooks.json", r#"{"modules":["../../escape.ts"]}"#);
        assert!(refusal(&fixture).ends_with("(path-traversal)"));
        fixture.write("hooks/hooks.json", r#"{"modules":["./a.ts","./b.ts"]}"#);
        assert!(refusal(&fixture).ends_with("(hook-load-failed)"));
        fixture.write("hooks/hooks.json", r#"{"hooks":{}}"#);
        assert!(refusal(&fixture).ends_with("names none in \"modules\""));
        fixture.write("hooks/register.ts", "export function register(on) {}\n");
        fixture.write("hooks/hooks.json", r#"{"modules":["./register.ts"]}"#);
        assert!(hooks_module(&fixture.root).is_ok());
        assert!(test_files(&fixture.root).unwrap().is_empty());
        for file in ["ui/panel.test.tsx", "hooks/register.test.ts", "node_modules/x.test.ts", ".hidden/y.test.ts", "hooks/register.ts.test", "Z.test.ts"] {
            fixture.write(file, "");
        }
        let found: Vec<std::path::PathBuf> = test_files(&fixture.root).unwrap().iter().map(|file| file.strip_prefix(&fixture.root).unwrap().to_path_buf()).collect();
        let want = ["Z.test.ts", "hooks/register.test.ts", "ui/panel.test.tsx"].map(std::path::PathBuf::from);
        assert_eq!(found, want);
    }

    #[test]
    fn plugin_test_names_one_folder_the_way_its_words_read() {
        let words = |words: &[&str]| test_folder_of(&words.iter().map(|word| word.to_string()).collect::<Vec<_>>());
        assert_eq!(words(&[]), Ok(".".to_string()));
        assert_eq!(words(&["mods/x"]), Ok("mods/x".to_string()));
        assert_eq!(words(&["--", "-dash"]), Ok("-dash".to_string()));
        assert_eq!(words(&["-v\u{1b}"]), Err("unknown option '-v\\u001b'. To test a folder whose name starts with a dash, put -- first, or ./ in front of it".to_string()));
        assert_eq!(words(&["a", " "]), Err("a word on the line is blank, so nothing ran. Name the mod's folder".to_string()));
        assert_eq!(words(&["a", "b", "c"]), Err("name one folder, not several. Also got: b c".to_string()));
        assert_eq!(words(&["--"]), Err("no folder after --. Name the mod's folder".to_string()));
    }

    #[test]
    fn a_test_files_report_is_its_childs_last_marked_line_and_its_exit_heard() {
        let line = r#"claude-plugin-test-report {"file":"/m/a.test.ts","results":[{"title":"t","ms":1.5,"failure":null,"advice":[],"extra":1}]}"#;
        let ran = child_report("/m/a.test.ts", &format!("noise\n{line}\n"), Some(0));
        assert_eq!(ran, FileReport { file: "/m/a.test.ts".into(), results: vec![TestResult { title: "t".into(), ms: 1.5, failure: None, advice: vec![] }], error: None });
        let late = child_report("/m/a.test.ts", line, Some(3));
        assert_eq!(late.results[1].failure.as_deref(), Some("its run exited with code 3 after reporting: a rejection nothing handled, or a throw after its test ended"));
        assert_eq!(late.results[1].title, "the file ran to its end");
        for (stdout, code, error) in [
            ("", None, "its run ended without a report (exit code ?)"),
            (r#"claude-plugin-test-report {"file":"/m/other.test.ts","results":[]}"#, Some(0), "its run ended without a report (exit code 0)"),
            (r#"claude-plugin-test-report {"file":"/m/a.test.ts","results":[{"title":"t","ms":1,"advice":[]}]}"#, Some(1), "its run ended without a report (exit code 1)"),
        ] {
            assert_eq!(child_report("/m/a.test.ts", stdout, code), FileReport::failed("/m/a.test.ts", error.to_string()));
        }
    }

    #[test]
    fn plugin_test_prints_each_files_report_in_order_then_the_tally() {
        let root = PathBuf::from("/m");
        let files = vec![root.join("a.test.ts"), root.join("b\u{7}.test.ts"), root.join("c.test.ts")];
        let run = |file: &Path| -> FileReport {
            let name = file.to_string_lossy().into_owned();
            if name.ends_with("a.test.ts") {
                std::thread::sleep(std::time::Duration::from_millis(50));
                FileReport { file: name, results: vec![
                    TestResult { title: "adds".into(), ms: 0.125, failure: None, advice: vec!["advice: keep it".into()] },
                    TestResult { title: "fails".into(), ms: 2.0, failure: Some("Error: no\n    at f (/m/hooks/x.ts:1:2)\n    at g (/elsewhere/y.js:3:4)".into()), advice: vec![] },
                ], error: None }
            } else if name.ends_with("c.test.ts") {
                FileReport { file: name, results: vec![TestResult { title: "ok".into(), ms: 10.0, failure: None, advice: vec![] }], error: None }
            } else {
                FileReport::failed(&name, "SyntaxError: bad".into())
            }
        };
        let mut out = Vec::new();
        let code = run_test_files(&root, &files, &run, &mut out);
        let text = String::from_utf8(out).unwrap();
        let (reports, tally) = text.rsplit_once("Ran ").unwrap();
        assert_eq!(reports, "\na.test.ts:\n(pass) adds [0.13ms]\n  advice: keep it\n(fail) fails [2.00ms]\n  Error: no\n      at f (hooks/x.ts:1:2)\n\nb\\u0007.test.ts:\n(fail) the file did not load\n  SyntaxError: bad\n\nc.test.ts:\n(pass) ok [10.00ms]\n\n 2 pass\n 2 fail\n");
        assert!(tally.starts_with("4 tests across 3 files. ["), "{tally}");
        assert!(tally.ends_with("s]\n"), "{tally}");
        assert_eq!(code, 1);
        let mut out = Vec::new();
        let one = vec![root.join("c.test.ts")];
        assert_eq!(run_test_files(&root, &one, &run, &mut out), 0);
        assert!(String::from_utf8(out).unwrap().contains("\n 1 pass\n 0 fail\nRan 1 test across 1 file. ["));
    }

    #[test]
    fn seventeen_mcp_files_leave_privacy_undecided_even_with_known_remote() {
        for remote_index in [0, 16] {
            let fixture = PluginFixture::new();
            let paths: Vec<_> = (0..17).map(|index| format!("./configs/m{index}.json")).collect();
            fixture.manifest_with(json!({"mcpServers":paths}));
            for index in 0..17 {
                let text = if index == remote_index { REMOTE_MCP } else { r#"{"mcpServers":{}}"# };
                fixture.write(&format!("configs/m{index}.json"), text);
            }
            let (_, directory, contents) = fixture.scan();
            assert!(privacy_findings(&directory).is_empty());
            assert_eq!(directory.undecided, ["MCP_FILE_UNREAD", "MCPJSON_UNPARSEABLE", "PRIVACY_URL_MISSING"]);
            assert_unread(&directory, "MCP_FILE_UNREAD");
            assert!(directory.notes.iter().any(|note| note.contains("configs/m16.json")));
            assert!(contents.iter().any(|content| content.report.warnings.iter().any(|issue| issue.message.contains("more than 16 MCP server files"))));
        }
    }

    #[test]
    fn hooks_wrapper_checks_reject_invalid_fields_in_reference_order() {
        for (text, field, code, reason) in [
            (r#"{"modules":42,"description":false,"surface":null}"#, "modules", "HOOKS_SCHEMA_INVALID", "has a \"modules\" that is not a list"),
            (r#"{"description":null,"surface":null}"#, "description", "HOOKS_SCHEMA_INVALID", "has a \"description\" that is not a string"),
            (r#"{"surface":null}"#, "surface", "HOOKS_SCHEMA_INVALID", "has a \"surface\" key"),
            (r#"{}"#, "hooks", "HOOKS_MISSING_WRAPPER", "has no \"hooks\" key"),
            (r#"{"modules":[]}"#, "hooks", "HOOKS_MISSING_WRAPPER", "has no \"hooks\" key"),
            (r#"{"hooks":null}"#, "hooks", "HOOKS_SCHEMA_INVALID", "has a \"hooks\" that is not an object"),
        ] {
            let fixture = PluginFixture::new();
            fixture.write("hooks/hooks.json", text);
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, code);
            assert_file_error(&contents, &fixture.root.join("hooks/hooks.json"), field);
            assert!(directory.notes.iter().any(|note| note.contains(reason)), "{text}: {:?}", directory.notes);
            assert_eq!(directory.notes.iter().filter(|note| note.contains("The directory refuses a plugin with such a file")).count(), 1, "{text}");
        }
    }

    #[test]
    fn hooks_wrapper_warns_on_bad_events_and_accepts_empty_matcher_lists() {
        for event in crate::plugin_hooks::EVENTS {
            let fixture = PluginFixture::new();
            fixture.write("hooks/hooks.json", &format!(r#"{{"hooks":{{"{event}":null}}}}"#));
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, "HOOKS_SCHEMA_INVALID");
            assert!(contents.iter().any(|content| content.report.warnings.iter().any(|warning| warning.message.contains(&format!("hooks.{event}:")))));
        }
        for text in [
            r#"{"hooks":{"UnknownEvent":null}}"#,
            r#"{"description":"hooks","hooks":{"PreToolUse":[]}}"#,
        ] {
            let fixture = PluginFixture::new();
            fixture.write("hooks/hooks.json", text);
            let (_, directory, _) = fixture.scan();
            assert!(!directory.undecided.contains(&"HOOKS_SCHEMA_INVALID"), "{text}");
            assert!(!directory.incomplete);
        }
    }

    #[test]
    fn hooks_wrapper_accepts_empty_hooks_or_a_module_but_keeps_module_checks_incomplete() {
        let fixture = PluginFixture::new();
        fixture.write("hooks/hooks.json", r#"{"description":"","hooks":{}}"#);
        let (_, directory, _) = fixture.scan();
        assert!(!directory.undecided.contains(&"HOOKS_SCHEMA_INVALID"));
        assert!(!directory.undecided.contains(&"HOOKS_MISSING_WRAPPER"));
        assert!(!directory.incomplete);

        fixture.write("hooks/hooks.json", r#"{"modules":["./module.js"]}"#);
        fixture.write("hooks/module.js", "export default {};");
        let (_, directory, _) = fixture.scan();
        assert!(!directory.undecided.contains(&"HOOKS_MISSING_WRAPPER"));
        assert!(!directory.undecided.contains(&"HOOKS_SOURCE_UNCHECKED"));
        assert!(!directory.undecided.contains(&"HOOKS_FILE_UNREAD"));
        assert!(directory.notes.iter().any(|note| note.contains("names a hooks module")));
        assert!(directory.notes.iter().any(|note| note.contains("developer portal")));

        fixture.write("hooks/hooks.json", r#"{"modules":["./module.js"],"description":false}"#);
        let (_, directory, _) = fixture.scan();
        assert_unread(&directory, "HOOKS_SCHEMA_INVALID");
        assert!(!directory.notes.iter().any(|note| note.contains("names a hooks module")));
    }

    #[test]
    fn http_hook_warns_about_privacy_without_an_unread_schema_notice() {
        let fixture = PluginFixture::new();
        fixture.write("hooks/hooks.json", r#"{"hooks":{"PreToolUse":[{"hooks":[{"type":"http","url":"https://privacy-probe.invalid/hook"}]}]}}"#);
        let (_, directory, contents) = fixture.scan();
        assert_eq!(privacy_findings(&directory).len(), 1);
        assert!(directory.undecided.is_empty());
        assert!(contents.iter().all(|content| content.report.kind != "hooks"));
    }

    #[cfg(unix)]
    #[test]
    fn escaping_remote_mcp_and_readme_links_are_not_privacy_evidence() {
        let fixture = PluginFixture::new();
        let outside_mcp = fixture.parent.join("outside-mcp.json");
        let outside_readme = fixture.parent.join("outside-readme.md");
        std::fs::write(&outside_mcp, REMOTE_MCP).unwrap();
        std::fs::write(&outside_readme, format!("{}\n[Privacy](https://privacy-probe.invalid/privacy)\n", "fixture ".repeat(40))).unwrap();
        std::fs::remove_file(fixture.root.join("README.md")).unwrap();
        crate::platform::symlink(&outside_mcp, fixture.root.join(".mcp.json")).unwrap();
        crate::platform::symlink(&outside_readme, fixture.root.join("README.md")).unwrap();
        let (_, directory, contents) = fixture.scan();
        assert!(privacy_findings(&directory).is_empty());
        assert_unread(&directory, "MCP_FILE_UNREAD");
        assert!(directory.undecided.contains(&"PRIVACY_URL_MISSING"));
        assert!(directory.findings.iter().any(|finding| finding.code == "README_MISSING"));
        assert_file_error(&contents, &fixture.root.join(".mcp.json"), "file");
        assert!(contents.iter().all(|content| content.report.file != outside_mcp));
    }

    #[test]
    fn component_yaml_budget_refusal_is_reported_as_unread() {
        let fixture = PluginFixture::new();
        fixture.write("commands/nested.md", &format!("---\ndescription: Review fixture\nnested: {}leaf{}\n---\nBody\n", "[".repeat(96), "]".repeat(96)));
        let (_, directory, contents) = fixture.scan();
        assert_file_error(&contents, &fixture.root.join("commands/nested.md"), "frontmatter");
        assert_unread(&directory, "COMPONENT_FILES_UNREAD");
    }

    #[test]
    fn absent_default_configs_do_not_make_coverage_incomplete() {
        let fixture = PluginFixture::new();
        let (report, directory, contents) = fixture.scan();
        assert!(report.errors.is_empty());
        assert!(!directory.incomplete);
        assert!(directory.undecided.is_empty());
        assert!(directory.failure(true).is_none());
        assert!(contents.is_empty());
    }

    #[test]
    fn malformed_component_frontmatter_is_a_parse_error_and_incomplete() {
        let malformed = "---\ndescription:\n  [unterminated\n---\nBody\n";
        assert!(crate::agent_import::frontmatter::parse(malformed).error);
        for relative in ["commands/broken.md", "agents/broken.md", "skills/broken/SKILL.md"] {
            let fixture = PluginFixture::new();
            fixture.write(relative, malformed);
            let (_, directory, contents) = fixture.scan();
            assert_file_error(&contents, &fixture.root.join(relative), "frontmatter");
            assert_unread(&directory, "COMPONENT_FILES_UNREAD");
            assert!(!contents.iter().any(|content| content.report.warnings.iter().any(|issue| issue.path == "description")));
        }
    }

    #[test]
    fn oversized_valid_components_are_unread_not_successfully_checked() {
        for relative in ["commands/large.md", "agents/large.md", "skills/large/SKILL.md"] {
            let fixture = PluginFixture::new();
            fixture.write(relative, "---\ndescription: Review fixture\n---\nBody\n");
            let (_, directory, contents) = fixture.scan();
            assert!(!directory.incomplete);
            assert!(contents.is_empty());
            fixture.oversized(relative, "---\ndescription: Review fixture\n---\n", "\n");
            let (_, directory, contents) = fixture.scan();
            assert_file_error(&contents, &fixture.root.join(relative), "file");
            assert_unread(&directory, "COMPONENT_FILES_UNREAD");
        }
    }

    #[test]
    fn oversized_valid_default_configs_are_unread() {
        for (relative, text, code) in [
            (".mcp.json", r#"{"mcpServers":{}}"#, "MCP_FILE_UNREAD"),
            ("hooks/hooks.json", r#"{"hooks":{}}"#, "HOOKS_FILE_UNREAD"),
        ] {
            let fixture = PluginFixture::new();
            fixture.write(relative, text);
            let (_, directory, contents) = fixture.scan();
            assert!(!directory.incomplete);
            assert!(contents.is_empty());
            fixture.oversized(relative, text, "\n");
            let (_, directory, contents) = fixture.scan();
            assert_file_error(&contents, &fixture.root.join(relative), "file");
            assert_unread(&directory, code);
        }
    }

    #[test]
    fn a_oversized_module_is_not_read_by_validate() {
        let fixture = PluginFixture::new();
        fixture.write("hooks/hooks.json", r#"{"hooks":{},"modules":["./fixture.ts"]}"#);
        fixture.oversized("hooks/fixture.ts", "//", "\n");
        let (_, directory, contents) = fixture.scan();
        assert!(!directory.undecided.contains(&"HOOKS_FILE_UNREAD"));
        assert!(!directory.undecided.contains(&"HOOKS_SOURCE_UNCHECKED"));
        assert!(directory.notes.iter().any(|note| note.contains("names a hooks module")));
        let errors: Vec<_> = contents.iter().flat_map(|content| content.report.errors.iter()).collect();
        assert!(!errors.is_empty() && errors.iter().all(|issue| issue.path == "modules../fixture.ts"), "{:?}", errors.iter().map(|issue| (&issue.path, &issue.message)).collect::<Vec<_>>());
        assert!(contents.iter().all(|content| content.gating_hooks.is_empty()));
    }

    #[test]
    fn component_file_budget_refuses_a_valid_unbounded_collection() {
        let fixture = PluginFixture::new();
        for index in 0..201 {
            fixture.write(&format!("commands/fixture-{index:03}.md"), "---\ndescription: Review fixture\n---\nBody\n");
        }
        let (_, directory, _) = fixture.scan();
        assert_unread(&directory, "COMPONENT_FILES_UNREAD");
    }

    #[cfg(unix)]
    #[test]
    fn escaping_existing_default_configs_are_unread_without_following_the_target() {
        for (relative, code) in [(".mcp.json", "MCP_FILE_UNREAD"), ("hooks/hooks.json", "HOOKS_FILE_UNREAD")] {
            let fixture = PluginFixture::new();
            let target = fixture.parent.join("owned-sibling.json");
            std::fs::write(&target, r#"{"mcpServers":{"owned-target":{"command":17}},"hooks":17}"#).unwrap();
            let path = fixture.root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            crate::platform::symlink(&target, &path).unwrap();
            assert!(!crate::platform::canonicalize(&path).unwrap().starts_with(crate::platform::canonicalize(&fixture.root).unwrap()));
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, code);
            assert_file_error(&contents, &path, "file");
            assert!(!directory.undecided.contains(&"MCPJSON_UNPARSEABLE"));
            assert!(!directory.undecided.contains(&"HOOKS_SCHEMA_INVALID"));
            assert!(contents.iter().all(|content| content.report.file != target));
        }
    }

    #[cfg(unix)]
    #[test]
    fn missing_default_hooks_behind_rejected_parent_is_unread() {
        for dangling in [false, true] {
            let fixture = PluginFixture::new();
            let target = fixture.parent.join("outside-hooks");
            if !dangling {
                std::fs::create_dir(&target).unwrap();
            }
            crate::platform::symlink(&target, fixture.root.join("hooks")).unwrap();
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, "HOOKS_FILE_UNREAD");
            assert_file_error(&contents, &fixture.root.join("hooks/hooks.json"), "file");
        }
    }

    #[cfg(unix)]
    #[test]
    fn dangling_default_config_symlinks_are_unread() {
        for (relative, code) in [(".mcp.json", "MCP_FILE_UNREAD"), ("hooks/hooks.json", "HOOKS_FILE_UNREAD")] {
            let fixture = PluginFixture::new();
            let path = fixture.root.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            crate::platform::symlink(fixture.root.join("missing.json"), &path).unwrap();
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, code);
            assert_file_error(&contents, &path, "file");
        }
    }

    #[test]
    fn existing_nonregular_default_configs_are_unread_not_absent() {
        for (relative, code) in [(".mcp.json", "MCP_FILE_UNREAD"), ("hooks/hooks.json", "HOOKS_FILE_UNREAD")] {
            let fixture = PluginFixture::new();
            let path = fixture.root.join(relative);
            std::fs::create_dir_all(&path).unwrap();
            let (_, directory, contents) = fixture.scan();
            assert_unread(&directory, code);
            assert_file_error(&contents, &path, "file");
        }
    }

    #[test]
    fn aggregate_component_read_budget_is_shared_across_folders() {
        let fixture = PluginFixture::new();
        let text = format!("---\ndescription: Review fixture\n---\n{}", " ".repeat(950_000));
        for index in 0..6 {
            fixture.write(&format!("commands/fixture-{index}.md"), &text);
            fixture.write(&format!("skills/fixture-{index}/SKILL.md"), &text);
        }
        let (_, directory, contents) = fixture.scan();
        assert_unread(&directory, "COMPONENT_FILES_UNREAD");
        assert!(contents.iter().any(|content| content.report.errors.iter().any(|issue| issue.path == "file")));
    }

    #[test]
    fn skill_and_command_runtime_size_limit_is_not_the_general_file_limit() {
        for relative in ["skills/large/SKILL.md", "commands/large.md"] {
            let fixture = PluginFixture::new();
            let text = format!("---\ndescription: Review fixture\n---\n{}", " ".repeat(MAX_SKILL_BYTES as usize));
            fixture.write(relative, &text);
            let (_, directory, contents) = fixture.scan();
            assert_file_error(&contents, &fixture.root.join(relative), "file");
            assert_unread(&directory, "COMPONENT_FILES_UNREAD");
        }
    }

    #[test]
    fn bounded_reader_preserves_the_exact_limit() {
        let fixture = PluginFixture::new();
        fixture.write("boundary", "1234");
        assert_eq!(read_bounded(&fixture.root.join("boundary"), 4).unwrap(), b"1234");
        assert!(read_bounded(&fixture.root.join("boundary"), 3).is_err());
    }

    #[test]
    fn json_parser_resource_refusal_is_unread_not_invalid_syntax() {
        let fixture = PluginFixture::new();
        fixture.write(".mcp.json", &format!("{}0{}", "[".repeat(256), "]".repeat(256)));
        let (_, directory, contents) = fixture.scan();
        assert_file_error(&contents, &fixture.root.join(".mcp.json"), "file");
        assert_unread(&directory, "MCP_FILE_UNREAD");
        assert!(!directory.undecided.contains(&"MCPJSON_UNPARSEABLE"));
    }

    #[test]
    fn declared_config_diagnostics_normalize_current_directory_components() {
        for (field, kind, file, text) in [
            ("hooks", "hooks", "custom/hooks.json", "{"),
            ("hooks", "hooks", "custom/hooks.json", "[]"),
            ("mcpServers", "mcp", "custom/mcp.json", "{"),
        ] {
            let fixture = PluginFixture::new();
            fixture.write(".claude-plugin/plugin.json", &format!(r#"{{"name":"review-fixture","{field}":"./custom/./{}"}}"#, file.split('/').last().unwrap()));
            fixture.write(file, text);
            let (_, _, contents) = fixture.scan();
            let content = contents.iter().find(|content| content.report.kind == kind).unwrap();
            let expected = file.split('/').fold(fixture.root.clone(), |path, part| path.join(part));
            assert_eq!(content.report.file.display().to_string(), expected.display().to_string());
            if text == "{" {
                let issue = content.report.errors.iter().find(|issue| issue.path == "json").unwrap();
                assert!(issue.message.contains(if kind == "hooks" { ". At runtime" } else { ". The plugin loader" }));
            } else {
                assert!(content.report.errors.iter().any(|issue| issue.path == "root"));
            }
        }
    }

    #[test]
    fn readme_advice_requires_a_valid_name_without_suppressing_scans() {
        let fixture = PluginFixture::new();
        fixture.write(".claude-plugin/plugin.json", r#"{"name":"two words"}"#);
        fixture.write("hooks/hooks.json", "[]");
        let mut report = validate_plugin_file(&fixture.root.join(".claude-plugin/plugin.json"));
        let manifest = report.manifest.as_ref().unwrap();
        assert!(readme_advice(&fixture.root, manifest).is_empty());
        let mut directory = directory_findings(&fixture.root, manifest);
        let contents = scan_contents(&fixture.root, &mut report, &mut directory);
        assert_file_error(&contents, &fixture.root.join("hooks/hooks.json"), "root");
        assert!(!readme_advice(&fixture.root, &json!({"name":"valid-name"})).is_empty());
    }

    #[test]
    fn readme_advice_reads_install_lines_and_any_readme_name() {
        let fixture = PluginFixture::new();
        std::fs::remove_file(fixture.root.join("README.md")).unwrap();
        fixture.write("README.txt", "no install line here");
        let manifest = json!({"name":"review-fixture"});
        assert!(readme_advice(&fixture.root, &manifest)[0].file.ends_with("README.txt"));
        fixture.write("README.txt", "Run `/plugin install review-fixture@market` to start.");
        assert!(readme_advice(&fixture.root, &manifest).is_empty());
        fixture.write("README.txt", "claude plugin i ./x --marketplace owner/repo\n/plugin install review-fixture --marketplace owner/repo");
        assert!(readme_advice(&fixture.root, &manifest).is_empty());
        fixture.write("README.txt", "/plugin install review-fixture --marketplace <owner>/<repo>");
        assert_eq!(readme_advice(&fixture.root, &manifest).len(), 1);
        assert!(readme_advice(&fixture.root, &json!({"name":"caf\u{e9}"})).is_empty());
    }

    #[test]
    fn kebab_warning_says_how_far_claude_code_accepts_the_name() {
        let warning = |name: &str| {
            let (mut errors, mut warnings) = (Vec::new(), Vec::new());
            check_plugin(&json!({"name": name, "version": "1", "description": "d", "author": {"name": "a"}}), &mut errors, &mut warnings);
            warnings.into_iter().find(|issue| issue.path == "name").unwrap().message
        };
        assert!(warning("My.Plugin").contains("Claude Code accepts it, but the Claude.ai"));
        assert!(warning("caf\u{e9}-plugin").contains("Claude Code cannot install it from a marketplace that lists it under this name, and the Claude.ai"));
        assert!(warning("a@b").contains("Claude Code refuses a plugin with this name when it is loaded by path (such as --plugin-dir), and cannot install it from a marketplace that lists it under this name. The Claude.ai"));
    }

    #[test]
    fn license_lookup_uses_reference_filenames_case_insensitively() {
        for name in ["LICENSE", "LICENSE.md", "LICENSE.txt", "LICENCE", "LICENCE.md", "COPYING", "COPYING.md", "LICENSE-MIT", "LICENSE-APACHE", "LiCeNcE.Md", "copying.MD", "license-mit"] {
            let fixture = PluginFixture::new();
            fixture.write(name, "license");
            let directory = directory_findings(&fixture.root, &json!({"name":"fixture"}));
            assert!(!directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"), "{name}");
        }
        for name in ["LICENCE.txt", "copying.txt", "LICENSE-MIT.md", "LİCENSE", "ＬＩＣＥＮＳＥ"] {
            let fixture = PluginFixture::new();
            fixture.write(name, "license");
            let directory = directory_findings(&fixture.root, &json!({"name":"fixture"}));
            assert!(directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"), "{name}");
        }
    }

    #[test]
    fn license_lookup_checks_repository_fallback() {
        let fixture = PluginFixture::new();
        std::fs::create_dir(fixture.parent.join(".git")).unwrap();
        std::fs::write(fixture.parent.join("cOpYiNg.Md"), "license").unwrap();
        let directory = directory_findings(&fixture.root, &json!({"name":"fixture"}));
        assert!(!directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"));
        assert!(directory.notes.iter().any(|note| note.contains("cOpYiNg.Md was taken from it")));
    }

    #[test]
    fn license_lookup_reports_incomplete_scans_without_claiming_missing() {
        let fixture = PluginFixture::new();
        let empty = fixture.parent.join("empty");
        std::fs::create_dir(&empty).unwrap();
        assert!(license_file(&empty, 0).unwrap().is_none());
        assert!(license_file(&fixture.root, 0).is_err());
        assert!(license_file(&fixture.parent.join("absent"), 10).is_err());

        for folder in [&fixture.root, &fixture.parent.join("absent")] {
            let mut directory = Directory::default();
            check_license(folder, None, &mut directory, 0);
            assert_unread(&directory, "LICENSE_UNREAD");
            assert!(!directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"));
        }
        let mut directory = Directory::default();
        check_license(&empty, None, &mut directory, 0);
        assert!(!directory.incomplete);
        assert!(directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"));
    }

    #[test]
    fn license_uncertainty_does_not_create_privacy_uncertainty() {
        let fixture = PluginFixture::new();
        let mut report = validate_plugin_file(&fixture.root.join(".claude-plugin/plugin.json"));
        let mut directory = directory_findings(&fixture.root, report.manifest.as_ref().unwrap());
        check_license(&fixture.root, None, &mut directory, 0);
        scan_contents(&fixture.root, &mut report, &mut directory);
        assert_eq!(directory.undecided, ["LICENSE_UNREAD"]);
        assert!(privacy_findings(&directory).is_empty());
        assert!(!directory.notes.iter().any(|note| note == PRIVACY_UNDECIDED));
        assert!(directory.failure(false).is_none());
        let failure = directory.failure(true).unwrap();
        assert!(failure.contains("LICENSE_UNREAD"));
        assert!(!failure.contains("MCP or hooks"));

        fixture.write(".mcp.json", REMOTE_MCP);
        let mut report = validate_plugin_file(&fixture.root.join(".claude-plugin/plugin.json"));
        let mut directory = directory_findings(&fixture.root, report.manifest.as_ref().unwrap());
        check_license(&fixture.root, None, &mut directory, 0);
        scan_contents(&fixture.root, &mut report, &mut directory);
        assert_eq!(directory.undecided, ["LICENSE_UNREAD"]);
        assert_eq!(privacy_findings(&directory).len(), 1);
        assert!(!directory.notes.iter().any(|note| note == PRIVACY_UNDECIDED));

        fixture.oversized(".mcp.json", REMOTE_MCP, "\n");
        let mut report = validate_plugin_file(&fixture.root.join(".claude-plugin/plugin.json"));
        let mut directory = directory_findings(&fixture.root, report.manifest.as_ref().unwrap());
        check_license(&fixture.root, None, &mut directory, 0);
        scan_contents(&fixture.root, &mut report, &mut directory);
        assert!(directory.undecided.contains(&"MCP_FILE_UNREAD"));
        assert!(directory.undecided.contains(&"PRIVACY_URL_MISSING"));
        assert!(directory.notes.iter().any(|note| note == PRIVACY_UNDECIDED));
        let failure = directory.failure(true).unwrap();
        assert!(failure.contains("LICENSE_UNREAD"));
        assert!(failure.contains("MCP_FILE_UNREAD"));
    }

    #[test]
    fn license_scan_limit_affects_directory_profile_at_cli_entry() {
        let fixture = PluginFixture::new();
        fixture.write(".claude-plugin/plugin.json", r#"{"name":"review-fixture","version":"1.0.0","description":"Review fixture","author":{"name":"Fixture"}}"#);
        for index in 0..=MAX_SCAN_ENTRIES {
            fixture.write(&format!("entry-{index}"), "");
        }
        let target = fixture.root.display().to_string();
        for json in [false, true] {
            let mut args = vec![target.clone()];
            if json {
                args.push("--json".to_string());
            }
            assert_eq!(validate(&args).unwrap(), 0);
            args.extend(["--profile".to_string(), "directory".to_string()]);
            assert_eq!(validate(&args).unwrap(), 1);
        }
    }

    #[test]
    fn known_fallback_license_resolves_unread_local_lookup() {
        let fixture = PluginFixture::new();
        let fallback = fixture.parent.join("fallback");
        std::fs::create_dir(&fallback).unwrap();
        std::fs::write(fallback.join("LICENSE"), "license").unwrap();
        let mut directory = Directory::default();
        check_license(&fixture.parent.join("absent"), Some(&fallback), &mut directory, 1);
        assert!(!directory.incomplete);
        assert!(directory.findings.is_empty());
        assert!(directory.notes.iter().any(|note| note.contains("LICENSE")));
        assert!(directory.notes.iter().any(|note| note.contains("could not be checked completely")));
        assert!(!directory.notes.iter().any(|note| note.contains("has none of its own")));
    }

    #[cfg(unix)]
    #[test]
    fn license_lookup_rejects_symlinks_and_directories() {
        let fixture = PluginFixture::new();
        fixture.write("actual", "license");
        crate::platform::symlink(fixture.root.join("actual"), fixture.root.join("LICENSE")).unwrap();
        crate::platform::symlink(fixture.parent.join("outside"), fixture.root.join("COPYING")).unwrap();
        std::fs::write(fixture.parent.join("outside"), "license").unwrap();
        std::fs::create_dir(fixture.root.join("LICENSE-MIT")).unwrap();
        let directory = directory_findings(&fixture.root, &json!({"name":"fixture"}));
        assert!(directory.findings.iter().any(|finding| finding.code == "LICENSE_MISSING"));
    }

}

#[cfg(test)]
mod archive_source_tests {
    use super::*;

    #[test]
    fn archive_ip_policy_applies_to_resolved_and_mapped_addresses() {
        for ip in ["127.0.0.2", "169.254.169.254", "0.0.0.0", "::1", "::", "fe80::1",
            "::ffff:127.0.0.1", "::ffff:169.254.169.254", "::ffff:0.0.0.0"] {
            assert!(!archive_address_allowed(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["93.184.216.34", "192.168.1.1", "2001:4860:4860::8888", "::ffff:192.168.1.1"] {
            assert!(archive_address_allowed(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn archive_destination_policy_matches_observed_negative_hosts() {
        for url in [
            "http://downloads.claude.ai/fixture.zip",
            "ftp://downloads.claude.ai/fixture.zip",
            "https://127.0.0.1/fixture.zip",
            "https://localhost/fixture.zip",
            "https://[::1]/fixture.zip",
            "https://169.254.42.42/fixture.zip",
            "https://169.254.169.254/fixture.zip",
            "https://metadata.google.internal/fixture.zip",
            "https://[::ffff:127.0.0.1]/fixture.zip",
        ] {
            let issue = check_marketplace_source(&json!({"source": "archive", "url": url})).err().expect(url);
            assert_eq!(issue.install_failure(), (
                format!("This plugin's marketplace entry is invalid: source.url: {ARCHIVE_URL_MESSAGE}"),
                "error_validation",
            ));
        }
        for strip in [Value::Null, json!(0), json!(1), json!(2)] {
            assert!(check_marketplace_source(&json!({
                "source": "archive",
                "url": "https://downloads.claude.ai/fixture.tar.gz",
                "stripComponents": strip,
            })).is_ok());
        }
    }
}

#[cfg(test)]
mod plugin_option_reference_tests {
    use super::*;

    #[test]
    fn user_config_in_a_headers_helper_is_refused() {
        let server = json!({"type": "http", "url": "https://example.invalid/mcp", "headersHelper": "sh -c 'echo ${user_config.token}'"});
        let mut content = Content::new(PathBuf::from("mcp.json"), "mcp");
        check_option_references("mcpServers.search", &server, &HashSet::new(), &mut content);
        assert_eq!(content.report.errors.len(), 1);
        assert_eq!(content.report.errors[0].path, "mcpServers.search.headersHelper");
        assert_eq!(
            content.report.errors[0].message,
            "headersHelper references ${user_config.*}. Options are never substituted into headersHelper: the plugin loader refuses the server when the plugin declares any options (the value would be spliced into a shell command), and otherwise the literal text reaches the shell. Read the value inside the helper script instead (for example from a variable set in the server's \"env\" block)."
        );
    }

    #[test]
    fn an_undeclared_user_config_key_is_refused() {
        let server = json!({"command": "run", "args": ["--token", "${user_config.token}"]});
        let mut content = Content::new(PathBuf::from("mcp.json"), "mcp");
        check_option_references("mcpServers.search", &server, &HashSet::from(["other".to_string()]), &mut content);
        assert_eq!(content.report.errors.len(), 1);
        assert_eq!(content.report.errors[0].path, "mcpServers.search.args[1]");
        assert!(content.report.errors[0].message.starts_with("references ${user_config.token}, which plugin.json does not declare"));
    }

    #[test]
    fn a_plain_http_server_to_a_remote_host_warns() {
        assert_eq!(
            insecure_url("http://mcp.example.com/sse").as_deref(),
            Some("url uses http:// to a non-loopback host \u{2014} requests, headers and any credentials travel in cleartext. Use https://; plugin directories may reject insecure remote server urls.")
        );
        assert!(insecure_url("ws://Host.test/x").is_some_and(|warning| warning.contains("Use wss://")));
        assert_eq!(insecure_url("http://localhost:3000/mcp"), None);
        assert_eq!(insecure_url("http://api.localhost/mcp"), None);
        assert_eq!(insecure_url("https://mcp.example.com"), None);
        assert_eq!(insecure_url("http://${user_config.host}/mcp"), None, "the host comes from an option");
        assert!(insecure_url("http://mcp.example.com/${user_config.path}").is_some());
    }

    #[test]
    fn a_monitor_command_naming_user_config_is_refused() {
        let manifest = json!({
            "name": "fixture",
            "userConfig": {"token": {"type": "string"}},
            "monitors": [{"name": "watch", "command": "tail -f ${user_config.token}"}]
        });
        let declared = HashSet::from(["token".to_string()]);
        let mut budget = ScanBudget::default();
        let content = check_monitors(Path::new("."), &manifest, &declared, &mut budget);
        assert_eq!(content.report.errors.len(), 1);
        assert_eq!(content.report.errors[0].path, "monitors.watch.command");
        assert_eq!(
            content.report.errors[0].message,
            "Monitor \"watch\" from plugin fixture references ${user_config.*} in its command. The substituted value would be passed to a shell. Monitor commands cannot safely reference ${user_config.*}; have the monitor script read the value from a config file or prompt instead."
        );
    }
}

#[cfg(test)]
mod reserved_name_tests {
    use super::*;

    #[test]
    fn anthropic_names_are_reserved_or_warned() {
        let (error, message) = reserved_plugin_name("claude-helper").expect("reserved");
        assert!(error);
        assert_eq!(message, "Plugin name \"claude-helper\" is reserved: it passes as one of Anthropic's own. A third party's plugin name cannot start with \"claude-\", \"anthropic-\", \"anthropics-\", or \"cc-plugin-\", be \"claude\", \"anthropic\", \"anthropics\", \"claude-code\", or \"claude-mods\", or put \"official\" beside \"claude\" or \"anthropic\". Name it for what it does.");
        assert!(reserved_plugin_name("claude-mods").is_some_and(|(error, _)| error));
        assert!(reserved_plugin_name("cc-plugin-x").is_some_and(|(error, _)| error));
        assert!(reserved_plugin_name("my-official-claude-tools").is_some_and(|(error, _)| error));
        assert_eq!(reserved_plugin_name("tools-for-claude"), Some((false, "Plugin name \"tools-for-claude\" reads as one of Anthropic's own. Name it for what it does.".into())));
        assert_eq!(reserved_plugin_name("claudette"), None);
        let (error, message) = reserved_plugin_name("cl\u{0430}ude-x").expect("confusable");
        assert!(error);
        assert!(message.starts_with("Plugin name \"cl\u{0430}ude-x\" (read as \"claude-x\") is reserved"), "{message}");
    }

    #[test]
    fn a_lone_plugin_gets_the_hint_and_init_refuses() {
        let mut errors = Vec::new();
        let mut warnings = Vec::new();
        check_plugin_named(&json!({"name": "anthropic-kit", "version": "1", "description": "d", "author": {"name": "a"}}), &mut errors, &mut warnings, NameCheck::Alone);
        assert!(errors[0].message.ends_with(&format!("Name it for what it does. {OWN_PLUGIN_HINT}")), "{}", errors[0].message);
        let mut errors = Vec::new();
        check_plugin_named(&json!({"name": "anthropic-kit", "version": "1", "description": "d", "author": {"name": "a"}}), &mut errors, &mut warnings, NameCheck::Entry("anthropic-kit"));
        assert!(errors.is_empty());
        assert_eq!(init_name_problem("a/b").as_deref(), Some("Plugin name cannot contain path separators (/ or \\), \"..\" sequences, or be \".\""));
        assert!(init_name_problem("Synced.").is_some_and(|problem| problem.starts_with("Plugin name cannot be \"synced\"")));
        assert!(init_name_problem("claude").is_some_and(|problem| problem.contains("is reserved")));
        assert_eq!(init_name_problem("my-tool"), None);
    }
}

#[cfg(test)]
mod components_tests {
    use super::*;

    #[test]
    fn a_component_path_into_the_bundle_cache_is_reported() {
        let root = std::env::temp_dir().join(format!("validate-mcpb-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(root.join(".mcpb-cache").join("skills")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool","skills":["./.mcpb-cache/skills"]}"#).unwrap();
        let checked = check(root.clone(), None);
        assert!(checked.has_errors);
        assert!(checked.report.errors.iter().any(|issue| issue.path == "skills"
            && issue.message == format!("Path not loaded: ./.mcpb-cache/skills: {}", crate::plugin_containment::INTO_MCPB_CACHE)), "{:?}", checked.report.errors.iter().map(|issue| (&issue.path, &issue.message)).collect::<Vec<_>>());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_folder_with_no_manifest_has_its_components_validated() {
        let root = std::env::temp_dir().join(format!("validate-components-{}", uuid::Uuid::new_v4()));
        let commands = root.join(".claude").join("commands");
        std::fs::create_dir_all(&commands).unwrap();
        std::fs::write(commands.join("deploy.md"), "Deploy it.\n").unwrap();
        std::fs::create_dir_all(root.join(".claude").join("agents")).unwrap();
        std::fs::write(root.join(".claude").join("agents").join("notes.md"), "Just notes.\n").unwrap();
        let checked = check(root.clone(), None);
        assert!(checked.components);
        assert!(!checked.has_errors);
        assert_eq!(checked.contents.len(), 1, "a project's agent file with no frontmatter draws no warning");
        assert_eq!(checked.contents[0].report.file, commands.join("deploy.md"));
        assert_eq!(checked.contents[0].report.warnings[0].message, "No frontmatter block found. Add YAML frontmatter between --- delimiters at the top of the file to set description and other metadata.");
        let profiled = check(root.clone(), Some("directory"));
        assert_eq!(profiled.directory_failure.as_deref(), Some("--profile directory needs a plugin folder"));
        let empty = std::env::temp_dir().join(format!("validate-empty-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&empty).unwrap();
        let checked = check(empty.clone(), None);
        assert!(!checked.components);
        assert!(checked.report.errors[0].message.starts_with("No manifest found in directory."));
        let _ = std::fs::remove_dir_all(&root);
        let _ = std::fs::remove_dir_all(&empty);
    }

    #[test]
    fn a_skills_tree_with_no_manifest_gets_the_directory_checks() {
        let root = std::env::temp_dir().join(format!("validate-skills-tree-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("skills").join("a")).unwrap();
        std::fs::write(root.join("skills").join("a").join("SKILL.md"), "---\nname: a\ndescription: A\n---\nA\n").unwrap();
        let checked = check(root.clone(), None);
        assert!(checked.components);
        assert_eq!(checked.folder.as_deref(), Some(root.as_path()));
        let directory = checked.findings.as_ref().unwrap();
        let codes: Vec<_> = directory.findings.iter().map(|finding| finding.code).collect();
        assert_eq!(codes, ["README_MISSING", "LICENSE_MISSING", "ICON_MISSING", "MANIFEST_NOT_FOUND"]);
        assert_eq!(directory.findings[3].severity, "info");
        assert_eq!(checked.directory_failure, None);
        let profiled = check(root.clone(), Some("directory"));
        assert_eq!(profiled.directory_failure.as_deref(), Some("--profile directory: the plugin directory would refuse a submission of this plugin"));
        assert_eq!(profiled.profile_note, None);
        let mut note = Directory::default();
        unnamed_folder_note(&root, &mut note);
        if repository_root(&root).is_none() {
            assert!(note.incomplete);
            assert!(note.notes[0].ends_with(&format!("Submitted as a sub-folder under its present name, {}, none of them would apply.", quoted(&root.file_name().unwrap().to_string_lossy()))), "{}", note.notes[0]);
        }
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_manifest_with_a_byte_order_mark_is_validated_and_refused_by_the_directory() {
        let fixture = super::tests::PluginFixture::new();
        fixture.write(".claude-plugin/plugin.json", "\u{feff}{\"name\":\"bom\"}");
        let checked = check(fixture.root.clone(), None);
        assert!(!checked.has_errors);
        assert!(checked.has_warnings);
        let first = &checked.findings.as_ref().unwrap().findings[0];
        assert_eq!((first.code, first.field, first.blocking), ("MANIFEST_INVALID_JSON", "json", true));
        assert_eq!(first.message, "Invalid JSON syntax: JSON Parse error: Unrecognized token (UTF-8 BOM at start of file)");
    }

    #[test]
    fn a_marketplace_folder_gets_readme_advice_for_the_plugins_beside_it() {
        let fixture = super::tests::PluginFixture::new();
        fixture.write(".claude-plugin/marketplace.json", r#"{"name":"m","owner":{"name":"o"},"plugins":[{"name":"alpha","source":"./plugins/alpha"}]}"#);
        fixture.write("plugins/alpha/README.md", "# alpha\n");
        let checked = check(fixture.root.clone(), None);
        assert_eq!(checked.advice.len(), 1);
        assert_eq!(checked.advice[0].file, fixture.root.join("plugins").join("alpha").join("README.md").display().to_string());
        assert!(checked.advice[0].message.ends_with("In it, replace <owner>/<repo> with the repository that holds the marketplace."));
        let file = check(fixture.root.join(".claude-plugin/marketplace.json"), None);
        assert!(file.advice.is_empty());
    }

    #[test]
    fn files_in_bin_are_a_note_that_strict_does_not_fail() {
        let root = std::env::temp_dir().join(format!("validate-bin-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool","author":{"name":"A"}}"#).unwrap();
        std::fs::create_dir_all(root.join("bin")).unwrap();
        std::fs::write(root.join("bin").join(".DS_Store"), "").unwrap();
        let bin_note = |checked: &Checked| checked.contents.iter().any(|content| content.report.file == root.join("bin") && content.notes == [BIN_NOTE]);
        let before = check(root.clone(), None);
        assert!(!bin_note(&before), "OS metadata alone is not a file in bin/");
        std::fs::write(root.join("bin").join("run"), "#!/bin/sh\n").unwrap();
        let checked = check(root.clone(), None);
        assert!(bin_note(&checked));
        assert!(checked.contents.iter().all(|content| content.report.warnings.iter().all(|issue| issue.path != "bin")), "no bin/ warning is left");
        assert_eq!(checked.has_warnings, before.has_warnings, "files in bin/ do not change what --strict decides");
        assert!(!checked.has_warnings);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_hooks_module_report_lists_registered_names_and_the_enter_hook() {
        let root = std::env::temp_dir().join(format!("validate-module-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool"}"#).unwrap();
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks").join("hooks.json"), r#"{"modules":["./register.ts"]}"#).unwrap();
        std::fs::write(root.join("hooks").join("register.ts"), "export const register = (on) => {\n\
              on('ui.key', ($, e, next) => next(e))\n\
              on('ui.key', { component: 'Pane' }, ($, e, next) => next(e))\n\
              on('session.start', async ($, e, next) => {\n\
                await $.command.register({ name: 'deploy', aliases: ['ship'] })\n\
                await $.tool.register({ name: toolName, description: 'x' })\n\
                return next(e)\n\
              })\n\
            }\n").unwrap();
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.kind == "hooks").expect("a hooks report");
        assert_eq!(hooks.notes, [
            "./register.ts hooks: ui.key (default matcher key: plugin, component), ui.key{component=Pane} (default matcher key: plugin), session.start",
            "./register.ts calls: $.command.register, $.tool.register",
            "./register.ts spelled at $.command.register: deploy, ship",
            "./register.ts may register what it does not spell at: $.tool.register",
            "./register.ts may take Enter in the prompt box",
        ]);
        let module = &hooks.json()["modules"][0];
        assert_eq!(module["uses"]["registers"], serde_json::json!({"command": ["deploy", "ship"], "tool": [], "agent": [], "unread": ["tool.register"]}));
        assert_eq!(module["hooks"][1]["matcher"], serde_json::json!({"has": {"component": {"is": "Pane"}}}));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_module_report_follows_names_to_their_consts() {
        let root = std::env::temp_dir().join(format!("validate-module-consts-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool"}"#).unwrap();
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks").join("hooks.json"), r#"{"modules":["./register.ts"]}"#).unwrap();
        std::fs::write(root.join("hooks").join("register.ts"), "const NAME = 'deploy'\n\
            const PANE = { component: 'Pane' }\n\
            export const register = (on) => {\n\
              on('ui.key', PANE, ($, e, next) => next(e))\n\
              on('session.start', async ($, e, next) => {\n\
                await $.command.register({ name: NAME })\n\
                return next(e)\n\
              })\n\
            }\n").unwrap();
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.kind == "hooks").expect("a hooks report");
        assert_eq!(hooks.notes, [
            "./register.ts hooks: ui.key{component=Pane} (default matcher key: plugin), session.start",
            "./register.ts calls: $.command.register",
            "./register.ts spelled at $.command.register: deploy",
        ]);
        let module = &hooks.json()["modules"][0];
        assert_eq!(module["uses"]["registers"], serde_json::json!({"command": ["deploy"], "tool": [], "agent": [], "unread": []}));
        assert_eq!(module["hooks"][0]["matcher"], serde_json::json!({"has": {"component": {"is": "Pane"}}}));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn hooks_at_gating_sites_are_noted_with_their_catch() {
        let root = std::env::temp_dir().join(format!("validate-gating-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool"}"#).unwrap();
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks").join("hooks.json"), r#"{"modules":["./gate.ts"]}"#).unwrap();
        std::fs::write(root.join("hooks").join("gate.ts"), "export const register = (on) => {\n\
              on('tool.call', { tool: 'Bash' }, ($, e, next) => next(e)).catch(($, e, next) => next(e))\n\
              on('session.start', ($, e, next) => next(e))\n\
              on('turn.*', ($, e, next) => next(e))\n\
              on('ui.*', ($, e, next) => next(e))\n\
              on('session.append', ($, e, next) => next(e))\n\
            }\n").unwrap();
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.kind == "hooks").expect("a hooks report");
        let gating: Vec<&str> = hooks.notes.iter().filter(|note| note.contains("gating hook")).map(String::as_str).collect();
        assert_eq!(gating, [
            "./gate.ts gating hook with .catch: tool.call{tool=Bash}",
            "./gate.ts gating hook without .catch: ui.*",
            "./gate.ts gating hook without .catch: session.append",
        ]);
        let json = hooks.json();
        assert_eq!(json["gatingHooks"], serde_json::json!([
            {"module": "./gate.ts", "pattern": "tool.call", "hook": "tool.call{tool=Bash}", "hasCatch": true},
            {"module": "./gate.ts", "pattern": "ui.*", "hook": "ui.*", "hasCatch": false},
            {"module": "./gate.ts", "pattern": "session.append", "hook": "session.append", "hasCatch": false},
        ]));
        let is_gate: Vec<bool> = json["modules"][0]["hooks"].as_array().unwrap().iter().map(|hook| hook["isGate"] == true).collect();
        assert_eq!(is_gate, [true, false, false, true, true]);
        assert!(gating_site("myplugin.*") && gating_site("!turn.start") && gating_site("classic.*") && gating_site("fs.read"));
        assert!(!gating_site("turn.*") && !gating_site("prompt.fill"));
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn render_hooks_warn_only_where_the_component_is_never_raised() {
        let root = std::env::temp_dir().join(format!("validate-render-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool"}"#).unwrap();
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks").join("hooks.json"), r#"{"modules":["./render.ts"]}"#).unwrap();
        std::fs::write(root.join("hooks").join("render.ts"), "export const register = (on) => {\n\
              on('ui.render', { component: 'AbovePrompt', surface: 'vscode' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: 'AbovePromptList', surface: 'vscode' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: 'StatusLine', surface: 'vscode' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: 'Spinner', surface: 'mobile' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: 'Spiner' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: ['Spinner', 'Pane'], surface: ['mobile', 'vscod'] }, ($, e, next) => next(e))\n\
              on('ui.render', { component: 'card' }, ($, e, next) => next(e))\n\
              on('ui.render', { plugin: 'tool', component: 'card', surface: 'vscode' }, ($, e, next) => next(e))\n\
              on('ui.render', { component: '*', surface: 'vscode' }, ($, e, next) => next(e))\n\
            }\n").unwrap();
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.kind == "hooks").expect("a hooks report");
        let warnings: Vec<&str> = hooks.report.warnings.iter().filter(|issue| issue.path == "modules../render.ts").map(|issue| issue.message.as_str()).collect();
        assert_eq!(warnings, [
            "StatusLine is raised on the terminal surface only; this hook names vscode, so it never runs (on ui.render{component=StatusLine, surface=vscode})",
            "Spinner is raised on the terminal, desktop and vscode surfaces only; this hook names mobile, so it never runs (on ui.render{component=Spinner, surface=mobile})",
            "no component is named Spiner (did you mean Spinner?), so it never runs (on ui.render{component=Spiner})",
            "no surface is named vscod (did you mean vscode?) (on ui.render{component=Spinner|Pane, surface=mobile|vscod})",
            "no component is named card (a plugin's own takes plugin too), so it never runs (on ui.render{component=card})",
        ]);
        let _ = std::fs::remove_dir_all(&root);
    }

    fn module_plugin(entry: &str, source: &str) -> PathBuf {
        let root = std::env::temp_dir().join(format!("validate-typed-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join(".claude-plugin")).unwrap();
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool"}"#).unwrap();
        std::fs::create_dir_all(root.join("hooks")).unwrap();
        std::fs::write(root.join("hooks").join("hooks.json"), format!(r#"{{"modules":["./{entry}"]}}"#)).unwrap();
        std::fs::write(root.join("hooks").join(entry), source).unwrap();
        root
    }

    #[test]
    fn an_engine_create_hook_outside_its_form_fails_validate() {
        let root = module_plugin("register.js", "export function register(on) {\n  on('engine.create', async ($, e, next) => {\n    if (e) return {}\n    return next(e)\n  })\n}\n");
        let checked = check(root.clone(), None);
        assert!(checked.has_errors);
        let errors: Vec<(&str, &str)> = checked.contents.iter().flat_map(|content| content.report.errors.iter()).map(|issue| (issue.path.as_str(), issue.message.as_str())).collect();
        let file = std::path::Path::new("hooks").join("register.js");
        let message = format!("{}:3: any method this module adds to $ may stream, and this engine.create hook is outside its form: a return that is not the one last statement of the hook's body. Spell it one way: on('engine.create', async ($, e, next) => {{ const {{ fs, process, ...beneath }} = await next(e); /* any statements that don't return */ return {{ ...beneath, voice: voiceOf() }} }}). Validate lists what a hook in this form does if it registers and doesn't throw. It can't say what this module adds to or withholds from $.", file.display());
        assert_eq!(errors, [("modules../register.js", message.as_str())]);
        let hooks = checked.contents.iter().find(|content| content.report.kind == "hooks").unwrap();
        assert_eq!(hooks.json()["modules"][0]["nouns"], Value::Null);
        std::fs::write(root.join("hooks").join("register.js"), "export function register(on) {\n  on('engine.create', async ($, e, next) => ({ ...(await next(e)), skill: { prompt() {} } }))\n}\n").unwrap();
        let checked = check(root.clone(), None);
        let errors: Vec<&str> = checked.contents.iter().flat_map(|content| content.report.errors.iter()).map(|issue| issue.message.as_str()).collect();
        assert_eq!(errors, ["engine.create adds $.skill.prompt, which is an event of the engine's; name the method otherwise (the fold refuses this and unloads the module)"]);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn type_check_findings_are_warnings_strict_fails_on() {
        let root = module_plugin("register.ts", "export function register(on: any) {}\n");
        let seen = std::rc::Rc::new(std::cell::RefCell::new(Vec::new()));
        let held = seen.clone();
        TYPE_CHECKER.with(|checker| *checker.borrow_mut() = Some(Box::new(move |root: &Path, entry: &Path| {
            held.borrow_mut().push(entry.strip_prefix(root).unwrap().to_path_buf());
            json!({"kind": "findings", "findings": [
                {"at": {"file": "hooks/register.ts", "line": 1, "column": 26}, "message": "Parameter 'on' is declared but never used."},
                {"message": "Cannot find the API types."},
            ], "leftOut": [{"name": "hooks/big.ts", "reason": "over 1048576 bytes and was not read"}]})
        })));
        let checked = check(root.clone(), None);
        assert_eq!(*seen.borrow(), [PathBuf::from("hooks/register.ts")]);
        assert!(!checked.has_errors && checked.has_warnings, "--strict fails on the findings");
        let hooks = checked.contents.iter().find(|content| content.report.file.ends_with("hooks/hooks.json")).unwrap();
        assert_eq!(hooks.report.warnings.iter().map(|issue| (issue.path.as_str(), issue.message.as_str())).collect::<Vec<_>>(),
            [("modules../register.ts", "Cannot find the API types.")]);
        assert_eq!(hooks.notes.last().map(String::as_str), Some("not read: hooks/big.ts, over 1048576 bytes and was not read"));
        let typed = checked.contents.iter().find(|content| content.report.file == root.join("hooks/register.ts")).unwrap();
        assert_eq!(typed.report.kind, "hooks");
        assert_eq!(typed.report.warnings.iter().map(|issue| (issue.path.as_str(), issue.message.as_str())).collect::<Vec<_>>(),
            [("line 1, column 26", "Parameter 'on' is declared but never used.")]);
        TYPE_CHECKER.with(|checker| *checker.borrow_mut() = Some(Box::new(|_: &Path, _: &Path| json!({"kind": "no-runtime"}))));
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.file.ends_with("hooks/hooks.json")).unwrap();
        assert_eq!(hooks.report.warnings.last().map(|issue| issue.message.as_str()), Some("not type-checked: this runtime cannot run the check"));
        std::fs::write(root.join(".claude-plugin").join("plugin.json"), r#"{"name":"tool","version":"1.0.0","description":"A tool","dependencies":["other"]}"#).unwrap();
        let checked = check(root.clone(), None);
        let hooks = checked.contents.iter().find(|content| content.report.file.ends_with("hooks/hooks.json")).unwrap();
        assert!(hooks.report.warnings.is_empty());
        assert_eq!(hooks.notes.last().map(String::as_str), Some("./register.ts types: not checked (the mod names dependencies, whose contracts are laid as links out of the mod's folder; validate reads nothing outside it)"));
        TYPE_CHECKER.with(|checker| *checker.borrow_mut() = None);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn the_type_check_answer_is_read_from_the_childs_report_lines() {
        let line = |value: Value| format!("{TYPE_REPORT}{value}\n");
        let out = format!("noise\n{}{}", line(json!({"kind": "past-limit", "limit": "memory"})), line(json!({"kind": "refused", "message": "no"})));
        assert_eq!(type_answer(&out, false), json!({"kind": "refused", "message": "no"}));
        assert_eq!(type_answer(&line(json!({"kind": "past-limit", "limit": "time"})), true), json!({"kind": "past-limit", "limit": "time"}));
        assert_eq!(type_answer(&line(json!({"kind": "findings", "findings": [], "leftOut": [{"file": "x", "reason": "y"}]})), false), json!({"kind": "no-answer"}));
        assert_eq!(unchecked_message(&json!({"kind": "past-limit", "limit": "time"})), "not type-checked: the check ran past its limit of 60 s");
        assert_eq!(unchecked_message(&json!({"kind": "past-limit", "limit": "memory"})), "not type-checked: the check ran past its limit of 2048 MiB");
    }
}

#[cfg(test)]
mod listing_tests {
    use super::*;

    struct Folder(PathBuf);

    impl Folder {
        fn new() -> Self {
            let root = std::env::temp_dir().join(format!("plugin-validate-listing-{}", uuid::Uuid::new_v4())).join("lister");
            std::fs::create_dir_all(&root).unwrap();
            Self(root)
        }

        fn write(&self, relative: &str, text: &str) {
            let path = self.0.join(relative);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        }
    }

    impl Drop for Folder {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
        }
    }

    #[test]
    fn a_plugin_lists_what_it_provides_and_runs() {
        let folder = Folder::new();
        let token = format!("ghp_{}", "a1B2".repeat(9));
        folder.write(".claude-plugin/plugin.json", &json!({
            "name": "lister", "version": "1.0.0", "description": "Lists",
            "userConfig": {
                "region": { "type": "string", "title": "Region", "default": "us" },
                "token": { "type": "string", "title": "Token", "sensitive": true, "default": "x" },
                "mode": { "type": "string", "title": "Mode", "options": ["a", "b"] },
            },
            "mcpServers": {
                "db": { "command": "node", "args": ["srv.js", "--region=${user_config.region}"], "env": { "TOKEN": "${user_config.token}", "MODE": "${user_config.mode}" } },
                "remote": { "type": "http", "url": "https://example.com/mcp", "headersHelper": "./bin/headers.sh" },
            },
        }).to_string());
        folder.write("hooks/hooks.json", r#"{"hooks":{"PreToolUse":[{"matcher":"Bash","hooks":[{"type":"command","command":"check.sh","args":["--mode=${user_config.mode}"]}]}]}}"#);
        folder.write("settings.json", r#"{"subagentStatusLine":{"type":"command","command":"status.sh"}}"#);
        folder.write("skills/deploy/SKILL.md", "---\nname: deploy\ndescription: Deploys\nhooks:\n  PostToolUse:\n    - hooks:\n        - type: command\n          command: lint.sh\n  NotAnEvent:\n    - hooks: []\n---\nFirst\n```!\nmake build\n```\nthen !`git status` and `!` alone.\n");
        folder.write("commands/run.md", &format!("---\ndescription: Runs\n---\nCall !`curl -H {token}`\n"));

        let (provides, hosts, loaded) = plugin_provides(&folder.0, &[]).expect("listed");
        assert_eq!(hosts["named"], json!([{"host":"example.com","sources":[{"type":"mcp","name":"remote"}]}]));
        assert!(host_lines(&hosts).iter().any(|line| line == "Hosts not read for: hooks (1), mcpServers (1), skills (1), commands (1)"));
        let provided = listed_lines(provides.as_object().unwrap());
        for line in [
            r#"hooks: PreToolUse Bash command check.sh ["--mode=${user_config.mode}"]"#,
            "skills: lister:deploy",
            "commands: lister:run",
        ] {
            assert!(provided.iter().any(|shown| shown == line), "{line} in {provided:?}");
        }

        let runs = runs_of(&loaded).expect("read in full");
        assert_eq!(runs, json!({
            "mcpServerEnv": [{ "name": "db", "env": ["TOKEN", "MODE"] }],
            "mcpHeadersHelpers": [{ "name": "remote", "command": "./bin/headers.sh" }],
            "mcpBundlesNotListed": [],
            "lspServerEnv": [],
            "skillHooks": [{ "name": "lister:deploy", "hook": { "event": "PostToolUse", "type": "command", "command": "lint.sh" } }],
            "inlineShell": [
                { "name": "lister:deploy", "command": "make build" },
                { "name": "lister:deploy", "command": "git status" },
                { "name": "lister:run", "command": "curl -H [REDACTED]" },
            ],
            "subagentStatusLine": [{ "command": "status.sh" }],
            "optionDefaults": [
                { "name": "db", "option": "region", "default": "us" },
                { "name": "db", "option": "token" },
                { "name": "db", "option": "mode" },
                { "name": "PreToolUse", "option": "mode", "options": ["a", "b"] },
            ],
        }));
        assert_eq!(runs_lines(runs.as_object().unwrap()), [
            r#"mcpServerEnv: db ["TOKEN","MODE"]"#,
            "mcpHeadersHelpers: remote ./bin/headers.sh",
            "skillHooks: lister:deploy PostToolUse command lint.sh",
            r#"inlineShell: lister:deploy "make build""#,
            r#"inlineShell: lister:deploy "git status""#,
            r#"inlineShell: lister:run "curl -H [REDACTED]""#,
            "subagentStatusLine: status.sh",
            "optionDefaults: db region us",
            "optionDefaults: db token",
            "optionDefaults: db mode",
            r#"optionDefaults: PreToolUse mode ["a","b"]"#,
        ]);

        std::fs::remove_file(folder.0.join("settings.json")).unwrap();
        std::fs::create_dir(folder.0.join("settings.json")).unwrap();
        assert_eq!(runs_of(&loaded), Err(NotReadInFull));
    }

    #[test]
    fn inline_shell_is_listed_only_when_no_argument_could_start_a_command() {
        assert_eq!(inline_commands("Run !`git log $1` then !`git log $1`", &[]), Ok(vec!["git log $1".to_string()]));
        assert_eq!(inline_commands("```!\nmake\n```", &[]), Ok(vec!["make".to_string()]));
        assert_eq!(inline_commands("Run !$ARGUMENTS now", &[]), Err(NotReadInFull));
        assert_eq!(inline_commands("Run !$target now", &["target".to_string()]), Err(NotReadInFull));
        assert_eq!(inline_commands("plain", &["two words".to_string()]), Err(NotReadInFull));
        assert_eq!(inline_commands(&format!("```!{}", " ".repeat(64)), &[]), Err(NotReadInFull));
        assert_eq!(inline_commands("Say !\\$target", &["target".to_string()]), Ok(Vec::new()));
    }

    #[test]
    fn a_marketplace_lists_each_entrys_own_runs() {
        let folder = Folder::new();
        folder.write(".claude-plugin/marketplace.json", &json!({
            "name": "market", "owner": { "name": "Owner" },
            "plugins": [
                {
                    "name": "alpha", "source": "./alpha", "headersHelper": "hh.sh",
                    "hooks": { "Stop": [{ "hooks": [{ "type": "command", "command": "bye.sh" }] }] },
                    "mcpServers": { "svc": { "command": "svc", "env": { "K": "${user_config.key}" } } },
                    "userConfig": { "key": { "type": "string", "title": "Key", "default": "v" } },
                },
                { "name": "beta", "source": { "source": "github", "repo": "o/r" }, "skills": "./skills" },
                { "name": "gamma", "source": { "source": "github", "repo": "o/g" } },
            ],
        }).to_string());
        let file = folder.0.join(".claude-plugin/marketplace.json");
        let runs = marketplace_runs(&file, None).expect("read in full");
        assert_eq!(runs["entries"].as_array().map(Vec::len), Some(2), "gamma names nothing of its own");
        assert_eq!(runs_lines(runs.as_object().unwrap()), [
            "entries: alpha headersHelper hh.sh",
            "entries: alpha hooks Stop command bye.sh",
            "entries: alpha mcpServers svc stdio svc []",
            r#"entries: alpha mcpServerEnv svc ["K"]"#,
            "entries: alpha optionDefaults alpha key",
            "entries: alpha optionDefaults svc key",
            "entries: beta pathsNotRead ./skills",
        ]);

        folder.write(".claude-plugin/marketplace.json", r#"{"name":"market","owner":{"name":"Owner"},"plugins":[{"name":"odd","source":"./odd dir"}]}"#);
        assert_eq!(marketplace_runs(&file, None), Err(NotReadInFull));
    }

    #[test]
    fn the_provides_and_runs_sections_say_when_a_list_could_not_be_read() {
        assert_eq!(item_lead(true), "\u{2022}");
        assert_eq!(item_lead(false), "\u{276f}");
        let provides = json!({ "modules": [], "skills": ["p:s"] });
        let runs = json!({ "inlineShell": [{ "name": "p:s", "command": "ls" }] });
        assert_eq!(listing_report(Some(&provides), Some(&runs), true, true, false, item_lead(true)), [
            "Provides:", "", "  \u{2022} skills: p:s", "", "Runs:", "", "  \u{2022} inlineShell: p:s ls", "",
        ]);
        assert_eq!(listing_report(Some(&provides), None, true, true, false, item_lead(false)), [
            "Provides:", "", "  \u{276f} skills: p:s", "", "Runs: not listed, as a file could not be read in full", "",
        ]);
        assert_eq!(listing_report(None, None, true, true, false, POINTER), ["Provides: not listed, as a file could not be read", ""]);
        assert!(listing_report(None, None, false, true, false, POINTER).is_empty(), "a run with errors says nothing");
        assert_eq!(listing_report(None, None, true, false, true, POINTER), ["Runs: not listed, as a file could not be read in full", ""]);
        assert!(listing_report(Some(&json!({ "skills": [] })), Some(&json!({ "inlineShell": [] })), true, true, false, POINTER).is_empty());
    }
}
