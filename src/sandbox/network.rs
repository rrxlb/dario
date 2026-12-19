use std::collections::{BTreeMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, Mutex};

pub const INVALID_DOMAIN_PATTERN: &str = "Invalid domain pattern. Must be a valid domain (e.g., \"example.com\"), a wildcard (e.g., \"*.example.com\"), or a bracketed IPv6 literal (e.g., \"[::1]\", \"[2001:db8::1]:443\"). Overly broad patterns like \"*.com\" or \"*\" are not allowed for security reasons.";

pub fn invalid_allowed_entry_message() -> String {
    format!("{INVALID_DOMAIN_PATTERN} An optional \":port\" suffix (1-65535) restricts the entry to that port.")
}

pub fn invalid_denied_entry_message() -> String {
    format!("{INVALID_DOMAIN_PATTERN} In deniedDomains a bare \"*\" (deny-all) is also accepted, and an optional \":port\" suffix (1-65535) restricts the entry to that port.")
}

pub const DENY_LIST_REASON: &str = "host is on the deny list";
pub const NOT_ON_ALLOW_LIST: &str = "host is not on the allow list";
pub const USER_DENIED: &str = "user denied";
pub const PROMPT_FAILED: &str = "permission prompt failed";
pub const MALFORMED_HOST: &str = "malformed host";
pub const MANAGED_ONLY_REASON: &str =
    "the organization's managed allowlist does not include this host, and only managed settings can add it";

pub(crate) fn port_of(text: &str) -> Option<u16> {
    let bytes = text.as_bytes();
    if bytes.is_empty() || bytes.len() > 5 || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    text.parse::<u32>().ok().filter(|port| *port <= 65535).map(|port| port as u16)
}

fn without_zone(text: &str) -> &str {
    text.split_once('%').map_or(text, |(head, _)| head)
}

pub fn unbracket(host: &str) -> &str {
    host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')).unwrap_or(host)
}

pub(crate) fn ip_family(text: &str) -> u8 {
    if text.parse::<Ipv4Addr>().is_ok() {
        4
    } else if text.parse::<Ipv6Addr>().is_ok() {
        6
    } else {
        0
    }
}

fn ipv4_number(part: &str) -> Option<u64> {
    if part.is_empty() {
        return None;
    }
    let (digits, radix) = if let Some(hex) = part.strip_prefix("0x").or_else(|| part.strip_prefix("0X")) {
        (hex, 16)
    } else if part.len() > 1 && part.starts_with('0') {
        (&part[1..], 8)
    } else {
        (part, 10)
    };
    if digits.is_empty() {
        return Some(0);
    }
    u64::from_str_radix(digits, radix).ok()
}

pub(crate) fn whatwg_ipv4(host: &str) -> Option<Option<Ipv4Addr>> {
    let mut parts: Vec<&str> = host.split('.').collect();
    if parts.last() == Some(&"") {
        if parts.len() == 1 {
            return None;
        }
        parts.pop();
    }
    let last = *parts.last()?;
    let numeric = !last.is_empty()
        && (last.bytes().all(|b| b.is_ascii_digit())
            || (last.len() > 1 && (last.starts_with("0x") || last.starts_with("0X")) && last[2..].bytes().all(|b| b.is_ascii_hexdigit())));
    if !numeric {
        return None;
    }
    if parts.len() > 4 {
        return Some(None);
    }
    let mut numbers = Vec::with_capacity(parts.len());
    for part in &parts {
        match ipv4_number(part) {
            Some(number) => numbers.push(number),
            None => return Some(None),
        }
    }
    let (last_number, head) = numbers.split_last()?;
    if head.iter().any(|n| *n > 255) || *last_number >= 256u64.pow(5 - numbers.len() as u32) {
        return Some(None);
    }
    let mut value = *last_number;
    for (index, n) in head.iter().enumerate() {
        value += n * 256u64.pow(3 - index as u32);
    }
    Some(Some(Ipv4Addr::from(value as u32)))
}

pub fn canonical_host(host: &str) -> Option<String> {
    let bare = unbracket(host);
    if let Ok(v6) = bare.parse::<Ipv6Addr>() {
        return Some(v6.to_string());
    }
    if bare.is_empty() || bare.contains(['\0', '\t', '\n', '\r', ' ', '#', '/', ':', '<', '>', '?', '@', '[', '\\', ']', '^', '|', '%']) {
        return None;
    }
    let lower = bare.to_ascii_lowercase();
    if !lower.is_ascii() {
        return None;
    }
    match whatwg_ipv4(&lower) {
        Some(Some(v4)) => return Some(v4.to_string()),
        Some(None) => return None,
        None => {}
    }
    Some(lower.strip_suffix('.').unwrap_or(&lower).to_string())
}

pub fn parse_entry(entry: &str) -> (String, Option<u16>) {
    if let Some(rest) = entry.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return (entry.to_string(), None);
        };
        let inner = without_zone(&rest[..close]);
        let host = canonical_host(inner).unwrap_or_else(|| inner.to_string());
        let tail = &rest[close + 1..];
        if tail.is_empty() {
            return (host, None);
        }
        return match tail.strip_prefix(':').and_then(port_of) {
            Some(port) => (host, Some(port)),
            None => (entry.to_string(), None),
        };
    }
    let Some(last) = entry.rfind(':') else {
        return (entry.to_string(), None);
    };
    if entry.find(':') != Some(last) {
        let bare = without_zone(entry);
        return (canonical_host(bare).unwrap_or_else(|| bare.to_string()), None);
    }
    match port_of(&entry[last + 1..]) {
        Some(port) => (entry[..last].to_string(), Some(port)),
        None => (entry.to_string(), None),
    }
}

pub fn valid_host_pattern(pattern: &str) -> bool {
    if ip_family(pattern) == 6 {
        return true;
    }
    if pattern.contains("://") || pattern.contains('/') || pattern.contains(':') {
        return false;
    }
    if pattern == "localhost" {
        return true;
    }
    if let Some(rest) = pattern.strip_prefix("*.") {
        if !rest.contains('.') || rest.starts_with('.') || rest.ends_with('.') {
            return false;
        }
        let labels: Vec<&str> = rest.split('.').collect();
        return labels.len() >= 2 && labels.iter().all(|label| !label.is_empty());
    }
    if pattern.contains('*') {
        return false;
    }
    pattern.contains('.') && !pattern.starts_with('.') && !pattern.ends_with('.')
}

pub fn colon_shape_ok(entry: &str) -> bool {
    let first = entry.find(':');
    let twice = first.is_some_and(|at| entry[at + 1..].contains(':'));
    !twice || entry.starts_with('[')
}

pub fn valid_allowed_entry(entry: &str) -> bool {
    colon_shape_ok(entry) && valid_host_pattern(&parse_entry(entry).0)
}

pub fn valid_denied_entry(entry: &str) -> bool {
    if !colon_shape_ok(entry) {
        return false;
    }
    let (pattern, _) = parse_entry(entry);
    pattern == "*" || valid_host_pattern(&pattern)
}

pub fn host_matches(host: &str, pattern: &str) -> bool {
    let host = host.to_lowercase();
    if pattern == "*" {
        return true;
    }
    if let Some(suffix) = pattern.strip_prefix("*.") {
        if ip_family(unbracket(&host)) != 0 {
            return false;
        }
        return host.ends_with(&format!(".{}", suffix.to_lowercase()));
    }
    host == pattern.to_lowercase()
}

pub fn entry_matches(host: &str, port: u16, entry: &str) -> bool {
    let (pattern, entry_port) = parse_entry(entry);
    if entry_port.is_some_and(|wanted| wanted != port) {
        return false;
    }
    host_matches(host, &pattern)
}

pub fn entry_host(entry: &str) -> String {
    parse_entry(entry).0
}

pub fn covered_by(pattern: &str, list: &[String]) -> bool {
    let hosts: Vec<String> = list.iter().map(|entry| entry_host(entry)).collect();
    let Some(suffix) = pattern.strip_prefix("*.") else {
        return hosts.iter().any(|host| host_matches(pattern, host));
    };
    let suffix = suffix.to_lowercase();
    hosts.iter().any(|host| {
        host.strip_prefix("*.").is_some_and(|other| {
            let other = other.to_lowercase();
            suffix == other || suffix.ends_with(&format!(".{other}"))
        })
    })
}

pub fn valid_host(host: &str) -> bool {
    if host.is_empty() || host.len() > 255 {
        return false;
    }
    let bare = unbracket(host);
    if bare.contains('%') {
        return false;
    }
    if ip_family(bare) != 0 {
        return true;
    }
    !bare.is_empty() && bare.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

fn respelled(host: &str) -> bool {
    if ip_family(host) == 6 {
        return false;
    }
    canonical_host(host).is_some_and(|canonical| canonical != host.to_lowercase())
}

pub fn unpromptable(host: &str) -> bool {
    if host.contains('*') {
        return true;
    }
    let inner = if let Some(rest) = host.strip_prefix('[') {
        let Some(close) = rest.find(']') else {
            return true;
        };
        let tail = &rest[close + 1..];
        if !tail.is_empty() && !tail.strip_prefix(':').is_some_and(|port| port_of(port).is_some()) {
            return true;
        }
        &rest[..close]
    } else {
        host
    };
    if host.is_empty() || host.len() > 255 || inner.contains('%') {
        return true;
    }
    if ip_family(inner) != 0 {
        return false;
    }
    if !inner.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-')) {
        return true;
    }
    if canonical_host(inner).is_some_and(|canonical| canonical.contains('*')) {
        return true;
    }
    respelled(inner.strip_suffix('.').unwrap_or(inner))
}

pub fn rule_host(host: &str) -> String {
    let trimmed = host.strip_suffix('.').unwrap_or(host);
    let base = if trimmed == host || canonical_host(host).is_some() { trimmed } else { host };
    base.to_lowercase()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Verdict {
    Allow,
    Deny(String),
    Ask,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Rules {
    pub allowed_domains: Vec<String>,
    pub denied_domains: Vec<String>,
    pub denied_reasons: BTreeMap<String, String>,
    pub strict_allowlist: bool,
    pub managed_only: bool,
}

pub fn denied_reason(rules: &Rules, entry: &str) -> String {
    rules.denied_reasons.get(entry).cloned().unwrap_or_else(|| DENY_LIST_REASON.to_string())
}

pub fn decide(rules: &Rules, host: &str, port: u16, command_allowed: &[String], session_allowed: &HashSet<String>) -> Verdict {
    if !valid_host(host) {
        crate::skills::debug_log_line(&format!("Denying malformed host: {}:{port}", serde_json::to_string(host).unwrap_or_default()));
        return Verdict::Deny(MALFORMED_HOST.to_string());
    }
    let canonical = canonical_host(host).unwrap_or_else(|| host.to_string());
    for entry in &rules.denied_domains {
        if entry_matches(&canonical, port, entry) {
            crate::skills::debug_log_line(&format!("Denied by config rule: {host}:{port}"));
            return Verdict::Deny(denied_reason(rules, entry));
        }
    }
    // A previous prompt approval must not widen a subsequently locked policy.
    let session = session_allowed.iter().filter(|_| !rules.strict_allowlist);
    for entry in rules.allowed_domains.iter().chain(session) {
        if entry_matches(&canonical, port, entry) {
            crate::skills::debug_log_line(&format!("Allowed by config rule: {host}:{port}"));
            return Verdict::Allow;
        }
    }
    if rules.strict_allowlist {
        crate::skills::debug_log_line(&format!("No matching config rule, denying: {host}:{port}"));
        return Verdict::Deny(NOT_ON_ALLOW_LIST.to_string());
    }
    for entry in command_allowed {
        if entry_matches(&canonical, port, entry) {
            crate::skills::debug_log_line(&format!("Allowed by per-command rule: {host}:{port}"));
            return Verdict::Allow;
        }
    }
    Verdict::Ask
}

pub fn violation_line(host: &str, port: u16, reason: &str) -> String {
    format!("deny network-outbound {host}:{port} ({reason})")
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Allow { persist: bool },
    Deny,
}

#[derive(Default)]
pub struct Asks {
    pending: Mutex<Vec<(String, u16, Vec<std::sync::mpsc::Sender<Answer>>)>>,
    session_allowed: Mutex<HashSet<String>>,
    pub answered: std::sync::atomic::AtomicBool,
}

impl Asks {
    pub fn global() -> &'static Arc<Asks> {
        static ASKS: std::sync::LazyLock<Arc<Asks>> = std::sync::LazyLock::new(|| Arc::new(Asks::default()));
        &ASKS
    }

    pub fn allow_for_session(&self, host: &str) {
        if let Ok(mut hosts) = self.session_allowed.lock() {
            hosts.insert(host.to_string());
        }
    }

    pub fn session_allowed(&self) -> HashSet<String> {
        self.session_allowed.lock().map(|hosts| hosts.clone()).unwrap_or_default()
    }

    pub fn ask(&self, host: &str, port: u16) -> std::sync::mpsc::Receiver<Answer> {
        let (sender, receiver) = std::sync::mpsc::channel();
        if let Ok(mut pending) = self.pending.lock() {
            if let Some(entry) = pending.iter_mut().find(|(asked, _, _)| asked == host) {
                entry.2.push(sender);
            } else {
                pending.push((host.to_string(), port, vec![sender]));
            }
        }
        receiver
    }

    pub fn front(&self) -> Option<(String, u16)> {
        self.pending.lock().ok()?.first().map(|(host, port, _)| (host.clone(), *port))
    }

    pub fn answer(&self, answer: Answer) -> Option<String> {
        let (host, _, senders) = {
            let mut pending = self.pending.lock().ok()?;
            if pending.is_empty() {
                return None;
            }
            pending.remove(0)
        };
        if matches!(answer, Answer::Allow { .. }) {
            self.allow_for_session(&host);
        }
        for sender in senders {
            let _ = sender.send(answer);
        }
        Some(host)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn entries_split_their_port_like_the_reference() {
        assert_eq!(parse_entry("github.com:22"), ("github.com".into(), Some(22)));
        assert_eq!(parse_entry("github.com:0"), ("github.com:0".into(), None));
        assert_eq!(parse_entry("[::1]:443"), ("::1".into(), Some(443)));
        assert_eq!(parse_entry("*:22"), ("*".into(), Some(22)));
    }

    #[test]
    fn broad_patterns_are_refused() {
        assert!(valid_allowed_entry("*.npmjs.org"));
        assert!(!valid_allowed_entry("*.com"));
        assert!(!valid_allowed_entry("*"));
        assert!(valid_denied_entry("*"));
        assert!(valid_allowed_entry("localhost"));
        assert!(!valid_allowed_entry("https://example.com"));
    }

    #[test]
    fn wildcards_match_subdomains_only_and_never_ips() {
        assert!(host_matches("registry.npmjs.org", "*.npmjs.org"));
        assert!(!host_matches("npmjs.org", "*.npmjs.org"));
        assert!(!host_matches("10.0.0.1", "*.0.0.1"));
        assert!(entry_matches("github.com", 22, "github.com:22"));
        assert!(!entry_matches("github.com", 443, "github.com:22"));
    }

    #[test]
    fn the_deny_list_wins_and_strict_mode_never_asks() {
        let rules = Rules {
            allowed_domains: vec!["github.com".into()],
            denied_domains: vec!["github.com:22".into()],
            denied_reasons: [("github.com:22".to_string(), "SSH pushes are blocked".to_string())].into_iter().collect(),
            ..Rules::default()
        };
        let none = HashSet::new();
        assert_eq!(decide(&rules, "github.com", 22, &[], &none), Verdict::Deny("SSH pushes are blocked".into()));
        assert_eq!(decide(&rules, "github.com", 443, &[], &none), Verdict::Allow);
        assert_eq!(decide(&rules, "example.com", 443, &[], &none), Verdict::Ask);
        let strict = Rules { strict_allowlist: true, ..rules };
        assert_eq!(decide(&strict, "example.com", 443, &[], &none), Verdict::Deny(NOT_ON_ALLOW_LIST.into()));
        let session = HashSet::from(["example.com".to_owned()]);
        assert_eq!(decide(&strict, "example.com", 443, &[], &session), Verdict::Deny(NOT_ON_ALLOW_LIST.into()));
    }

    #[test]
    fn a_commands_own_domains_open_only_for_it_and_never_past_a_deny() {
        let rules = Rules { denied_domains: vec!["evil.example.com".into()], ..Rules::default() };
        let none = HashSet::new();
        let own = vec!["api.example.com".to_string(), "evil.example.com".to_string()];
        assert_eq!(decide(&rules, "api.example.com", 443, &own, &none), Verdict::Allow);
        assert_eq!(decide(&rules, "api.example.com", 443, &[], &none), Verdict::Ask, "another command's list opens nothing");
        assert!(matches!(decide(&rules, "evil.example.com", 443, &own, &none), Verdict::Deny(_)));
    }

    #[test]
    fn a_denied_domain_also_refuses_its_fully_qualified_spelling() {
        let rules = Rules { allowed_domains: vec!["github.com".into()], denied_domains: vec!["github.com".into()], ..Rules::default() };
        let none = HashSet::new();
        assert_eq!(decide(&rules, "github.com.", 443, &[], &none), Verdict::Deny(DENY_LIST_REASON.into()));
        assert_eq!(decide(&rules, "GitHub.COM", 443, &[], &none), Verdict::Deny(DENY_LIST_REASON.into()));
    }

    #[test]
    fn hosts_the_parser_respells_are_not_prompted_for() {
        assert!(unpromptable("*.example.com"));
        assert!(unpromptable("0x7f.1"));
        assert!(!unpromptable("example.com"));
        assert!(!unpromptable("127.0.0.1"));
    }
}
