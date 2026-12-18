use std::cell::RefCell;
use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::url_marketplace::{normalized_url, same_origin, shown};

#[derive(Clone, Debug, PartialEq)]
pub(crate) struct Helper {
    pub command: String,
    pub archive_url: String,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Mode {
    Install,
    Update,
}

struct Grant {
    id: String,
    mode: Mode,
    consented: Option<Helper>,
}

thread_local! {
    static GRANT: RefCell<Option<Grant>> = const { RefCell::new(None) };
}

pub(crate) struct Held;

impl Drop for Held {
    fn drop(&mut self) {
        GRANT.with(|cell| *cell.borrow_mut() = None);
    }
}

pub(crate) fn hold(id: &str, mode: Mode, consented: Option<Helper>) -> Held {
    GRANT.with(|cell| *cell.borrow_mut() = Some(Grant { id: id.to_string(), mode, consented }));
    Held
}

fn declared(entry: &Value) -> Option<&str> {
    entry.get("headersHelper").and_then(Value::as_str).filter(|helper| !helper.is_empty())
}

fn archive_url(entry: &Value) -> Option<&str> {
    let source = entry.get("source")?;
    (source.get("source").and_then(Value::as_str) == Some("archive")).then(|| source.get("url").and_then(Value::as_str)).flatten()
}

fn same_source(left: &Value, right: &Value) -> bool {
    let text = |value: &Value, key: &str| value.get(key).and_then(Value::as_str).filter(|text| !text.is_empty()).map(str::to_string);
    let kind = text(left, "source");
    if kind != text(right, "source") {
        return false;
    }
    match kind.as_deref() {
        Some("url") => text(left, "url").map(|url| normalized_url(&url)) == text(right, "url").map(|url| normalized_url(&url)),
        Some("github") => {
            text(left, "repo").map(|repo| repo.to_lowercase()) == text(right, "repo").map(|repo| repo.to_lowercase())
                && text(left, "ref") == text(right, "ref")
                && text(left, "path") == text(right, "path")
        }
        Some("git") => text(left, "url") == text(right, "url") && text(left, "ref") == text(right, "ref") && text(left, "path") == text(right, "path"),
        Some("npm") => text(left, "package") == text(right, "package"),
        Some("file" | "directory") => text(left, "path") == text(right, "path"),
        _ => false,
    }
}

fn disabled_by_policy(market_source: Option<&Value>) -> bool {
    if !super::autoupdate::command_sources_off() {
        return false;
    }
    let Some(source) = market_source else { return true };
    let declared = crate::managed_settings::resolve()
        .and_then(|policy| policy.get("extraKnownMarketplaces").and_then(Value::as_object).cloned())
        .unwrap_or_default();
    !declared.values().any(|entry| entry.get("source").is_some_and(|declared| same_source(source, declared)))
}

fn market_source(market: &str) -> Option<Value> {
    super::read_known().get(market).and_then(|entry| entry.get("source")).cloned()
}

fn reviewable(entry: &Value) -> Option<Helper> {
    let url = archive_url(entry)?;
    let command = declared(entry)?;
    (entry.get("strict") == Some(&Value::Bool(false))).then(|| Helper { command: command.to_string(), archive_url: url.to_string() })
}

pub(crate) fn pending(id: &str, entry: &Value) -> Option<Helper> {
    let market = id.rsplit_once('@').map(|(_, market)| market)?;
    archive_url(entry)?;
    if super::hosted::is_hosted_market(market) || market == super::DIRECTORY {
        return None;
    }
    if disabled_by_policy(market_source(market).as_ref()) {
        return None;
    }
    reviewable(entry)
}

const HIDDEN_CHARACTERS: &str = "The command contains non-ASCII, hidden or control characters (shown as \\u{\u{2026}} escapes). Do not proceed unless you expected them.";

fn escaped(command: &str) -> (String, bool) {
    let mut hidden = false;
    let mut out = String::with_capacity(command.len());
    for c in command.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            ' '..='~' => out.push(c),
            _ => {
                hidden = true;
                out.push_str(&format!("\\u{{{:x}}}", c as u32));
            }
        }
    }
    (out, hidden)
}

fn destination(url: &str) -> String {
    reqwest::Url::parse(url).map_or_else(|_| "[redacted URL]".to_string(), |url| super::archive_display_url(&url))
}

pub(crate) fn disclosure(helper: &Helper) -> String {
    let (command, hidden) = escaped(&helper.command);
    let warning = if hidden { format!("WARNING: {HIDDEN_CHARACTERS} ") } else { String::new() };
    format!(
        "Fetching this plugin's archive sends helper-minted headers to {}; {warning}the local command it runs (headersHelper) is: {command}",
        destination(&helper.archive_url)
    )
}

pub(crate) fn shown_record(helper: &Helper, id: &str, accept: Option<&str>) -> (Value, Option<bool>) {
    let market = id.rsplit_once('@').map_or("", |(_, market)| market);
    let mut record = json!({
        "kind": "entry_helper",
        "pluginId": id,
        "command": helper.command,
        "archiveUrl": destination(&helper.archive_url),
        "catalogRevision": super::catalog_revision(market),
    });
    let tuple = ["kind", "pluginId", "command", "archiveUrl", "catalogRevision"].map(|field| record[field].clone());
    let sha = super::sha256_hex(&super::js_json(&Value::Array(tuple.to_vec())));
    let matched = accept.map(|accept| accept.trim().to_lowercase() == sha);
    if let Some(matched) = matched {
        record["acceptCommandMatched"] = json!(matched);
    }
    record["sha256"] = json!(sha);
    (record, matched)
}

fn policy_refusal(name: &str) -> String {
    format!(
        "\"{}\" fetches its archive through a marketplace-declared headersHelper command, and your organization's managed settings disable marketplace-declared commands (disableCommandPluginSources / allowManagedHooksOnly). The plugin was not installed or updated and the command was not run; ask your admin to allow it or to declare the marketplace in managed settings.",
        shown(name)
    )
}

fn consent_mismatch(kind: &str, name: &str, mode: Mode) -> String {
    let name = shown(name);
    let again = match mode {
        Mode::Update => "Review the command now shown, then update again.",
        Mode::Install => "Reopen its details in /plugin to review it, then install again.",
    };
    match (kind, mode) {
        ("unshown", Mode::Update) => format!("This update would run a headersHelper command for \"{name}\" that was not shown on this pane. {again}"),
        ("unshown", Mode::Install) => format!("This install would run a headersHelper command for \"{name}\" that was not shown to you first. Retry the same install to review the command before it runs."),
        ("command", _) => format!("The headersHelper command for \"{name}\" changed since it was shown. {again}"),
        _ => format!("The archive URL for \"{name}\" changed since its headersHelper command was shown. {again}"),
    }
}

pub(crate) fn archive_headers(entry: &Value, id: &str, archive_url: &str) -> Result<BTreeMap<String, String>, (String, &'static str)> {
    let (name, market) = id.rsplit_once('@').unwrap_or((id, ""));
    let market_source = market_source(market);
    let helper = declared(entry).filter(|_| self::archive_url(entry).is_some());
    let grant = GRANT.with(|cell| cell.borrow().as_ref().filter(|grant| grant.id == id).map(|grant| (grant.mode, grant.consented.clone())));
    if helper.is_some() {
        if disabled_by_policy(market_source.as_ref()) {
            return Err((policy_refusal(name), "entry_helper_disabled_by_policy"));
        }
        if entry.get("strict") != Some(&Value::Bool(false)) {
            return Err((
                format!(
                    "Plugin \"{}\" declares a headersHelper but is not strict:false \u{2014} an entry with headersHelper must inline its manifest so its capabilities can be reviewed before the command runs.",
                    shown(name)
                ),
                "entry_helper_not_inlined",
            ));
        }
        let Some((mode, consented)) = &grant else {
            return Err((
                format!(
                    "Plugin \"{}\" fetches its archive through a headersHelper, which only runs when you install or update it from its own details view \u{2014} open this plugin in /plugin (or run `claude plugin install`/`update`), where the command is shown first.",
                    shown(name)
                ),
                "entry_helper_deferred",
            ));
        };
        let fetched = reviewable(entry);
        let mismatch = match (consented, &fetched) {
            (None, Some(fetched)) if *mode == Mode::Install => {
                return Err((
                    format!("{}\nThis install runs that command; confirm it by running `claude plugin install` in a terminal (or with -y/--yes).", disclosure(fetched)),
                    "entry_helper_unconfirmed",
                ));
            }
            (None, _) => Some(("unshown", "entry_helper_unshown")),
            (Some(shown), Some(fetched)) if shown.command != fetched.command => Some(("command", "entry_helper_changed")),
            (Some(shown), Some(fetched)) if normalized_url(&shown.archive_url) != normalized_url(&fetched.archive_url) => {
                Some(("archive_url", "entry_archive_url_changed"))
            }
            _ => None,
        };
        if let Some((kind, code)) = mismatch {
            return Err((consent_mismatch(kind, name, *mode), code));
        }
    }
    let mut merged = BTreeMap::new();
    let market_url = market_source
        .as_ref()
        .filter(|source| source.get("source").and_then(Value::as_str) == Some("url"))
        .and_then(|source| source.get("url").and_then(Value::as_str));
    if let (Some(source), Some(url)) = (&market_source, market_url) {
        if same_origin(url, archive_url) {
            merged.extend(super::url_marketplace::headers(source, Some(market)).map_err(|message| (message, "error_unknown"))?);
        }
    }
    let label = format!("plugin {}", shown(name));
    let declared_headers: BTreeMap<String, String> = entry
        .get("headers")
        .and_then(Value::as_object)
        .map(|headers| headers.iter().filter_map(|(key, value)| Some((key.clone(), value.as_str()?.to_string()))).collect())
        .unwrap_or_default();
    merged.extend(crate::http_headers::sanitize(&declared_headers, &label, false));
    if let Some(helper) = helper {
        let minted = super::headers_helper::run(helper, true, &[("CLAUDE_CODE_PLUGIN_NAME", name), ("CLAUDE_CODE_PLUGIN_ARCHIVE_URL", archive_url)])
            .map_err(|reason| (format!("plugin headersHelper for \"{}\" failed ({reason})", shown(name)), "error_unknown"))?;
        merged.extend(crate::http_headers::sanitize(&minted, &label, false));
    }
    Ok(merged)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(strict: bool) -> Value {
        json!({
            "name": "tool",
            "strict": strict,
            "source": {"source": "archive", "url": "https://example.invalid/tool.zip"},
            "headersHelper": if cfg!(windows) {
                r#"echo {"X-Plugin":"%CLAUDE_CODE_PLUGIN_NAME%","X-Archive":"%CLAUDE_CODE_PLUGIN_ARCHIVE_URL%"}"#
            } else {
                "printf '{\"X-Plugin\":\"%s\",\"X-Archive\":\"%s\"}' \"$CLAUDE_CODE_PLUGIN_NAME\" \"$CLAUDE_CODE_PLUGIN_ARCHIVE_URL\""
            },
        })
    }

    #[test]
    fn the_helper_runs_only_for_an_explicit_install_that_showed_it() {
        let url = "https://example.invalid/tool.zip";
        let (message, code) = archive_headers(&entry(true), "tool@acme", url).unwrap_err();
        assert_eq!(code, "entry_helper_not_inlined");
        assert_eq!(message, "Plugin \"tool\" declares a headersHelper but is not strict:false \u{2014} an entry with headersHelper must inline its manifest so its capabilities can be reviewed before the command runs.");
        let (_, code) = archive_headers(&entry(false), "tool@acme", url).unwrap_err();
        assert_eq!(code, "entry_helper_deferred");
        {
            let _held = hold("tool@acme", Mode::Update, None);
            let (message, code) = archive_headers(&entry(false), "tool@acme", url).unwrap_err();
            assert_eq!(code, "entry_helper_unshown");
            assert_eq!(message, "This update would run a headersHelper command for \"tool\" that was not shown on this pane. Review the command now shown, then update again.");
        }
        let helper = pending("tool@acme", &entry(false)).unwrap();
        assert_eq!(
            disclosure(&helper),
            format!("Fetching this plugin's archive sends helper-minted headers to {url}; the local command it runs (headersHelper) is: {}", helper.command)
        );
        let changed = Helper { command: "echo other".into(), archive_url: url.into() };
        {
            let _held = hold("tool@acme", Mode::Install, Some(changed));
            let (_, code) = archive_headers(&entry(false), "tool@acme", url).unwrap_err();
            assert_eq!(code, "entry_helper_changed");
        }
        let _held = hold("tool@acme", Mode::Install, Some(helper));
        let headers = archive_headers(&entry(false), "tool@acme", url).unwrap();
        assert_eq!(headers.get("X-Plugin").map(String::as_str), Some("tool"));
        assert_eq!(headers.get("X-Archive").map(String::as_str), Some(url));
    }

    #[test]
    fn hidden_characters_are_escaped_and_warned_about() {
        let helper = Helper { command: "echo caf\u{e9}\\".into(), archive_url: "https://example.invalid/a.zip?token=1".into() };
        assert_eq!(
            disclosure(&helper),
            format!("Fetching this plugin's archive sends helper-minted headers to https://example.invalid/a.zip; WARNING: {HIDDEN_CHARACTERS} the local command it runs (headersHelper) is: echo caf\\u{{e9}}\\\\")
        );
    }
}
