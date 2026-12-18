use std::collections::HashMap;
use std::future::Future;
use std::io::Write as _;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::LazyLock;

use pulldown_cmark::{CodeBlockKind, Event, LinkType, Options, Parser, Tag, TagEnd};
use serde_json::Value;

use super::mocks::js;

const CSS: &str = include_str!("../../assets/plugin_eval/report.css");
const JS: &str = include_str!("../../assets/plugin_eval/report.js");

const EVIDENCE_MAX: usize = 20_000;
const EVIDENCE_TAIL: usize = 4_000;

const STAR: &str = "<span class=\"star\" title=\"Includes runs that errored or hit the cost ceiling \u{2014} see \u{201C}How to read this report\u{201D}\">*</span>";

fn visible(text: &str) -> String {
    text.chars().map(|ch| if hidden_char(ch) { ' ' } else { ch }).collect()
}

fn hidden_char(ch: char) -> bool {
    (ch.is_control() && ch != '\n' && ch != '\t')
        || matches!(ch,
            '\u{2028}' | '\u{2029}'
            | '\u{0600}'..='\u{0605}' | '\u{06DD}' | '\u{070F}' | '\u{0890}' | '\u{0891}' | '\u{08E2}' | '\u{110BD}' | '\u{110CD}'
            | '\u{00AD}' | '\u{034F}' | '\u{061C}' | '\u{115F}'..='\u{1160}' | '\u{17B4}'..='\u{17B5}' | '\u{180B}'..='\u{180F}'
            | '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{206F}' | '\u{3164}' | '\u{FE00}'..='\u{FE0F}'
            | '\u{FEFF}' | '\u{FFA0}' | '\u{FFF0}'..='\u{FFFB}' | '\u{1107F}' | '\u{13430}'..='\u{1343F}' | '\u{16FE4}'
            | '\u{1BCA0}'..='\u{1BCA3}' | '\u{1D173}'..='\u{1D17A}' | '\u{E0000}'..='\u{E0FFF}')
}

fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn esc(text: &str) -> String {
    escape_text(&visible(text)).replace('"', "&quot;").replace('\'', "&apos;")
}

fn escape_md(text: &str) -> String {
    static LONE_AMP: LazyLock<fancy_regex::Regex> =
        LazyLock::new(|| fancy_regex::Regex::new(r"&(?!(?:#\d{1,7}|#[Xx][0-9a-fA-F]{1,6}|[A-Za-z0-9_]+);)").expect("entity pattern"));
    LONE_AMP.replace_all(text, "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

fn js_round(value: f64) -> f64 {
    let floor = value.floor();
    if value - floor >= 0.5 { floor + 1.0 } else { floor }
}

fn to_fixed(value: f64, digits: usize) -> String {
    if !value.is_finite() {
        return js::number(value);
    }
    let negative = value < 0.0;
    let exact = format!("{:.1100}", value.abs());
    let (whole, fraction) = exact.split_once('.').unwrap_or((&exact, ""));
    let mut kept: Vec<u8> = whole.bytes().chain(fraction.bytes().take(digits)).collect();
    if fraction.as_bytes().get(digits).is_some_and(|next| *next >= b'5') {
        let mut index = kept.len();
        loop {
            if index == 0 {
                kept.insert(0, b'1');
                break;
            }
            index -= 1;
            if kept[index] == b'9' {
                kept[index] = b'0';
            } else {
                kept[index] += 1;
                break;
            }
        }
    }
    let split = kept.len() - digits;
    let mut text = String::from_utf8_lossy(&kept[..split]).into_owned();
    if digits > 0 {
        text.push('.');
        text.push_str(&String::from_utf8_lossy(&kept[split..]));
    }
    if negative { format!("-{text}") } else { text }
}

fn percent(value: f64) -> String {
    let mut tenths = js_round(value * 1000.0) / 10.0;
    if value < 1.0 && tenths >= 100.0 {
        tenths = 99.9;
    }
    if tenths.fract() == 0.0 { format!("{}%", js::number(tenths)) } else { format!("{}%", to_fixed(tenths, 1)) }
}

fn money(value: f64) -> String {
    format!("${}", to_fixed(value, 2))
}

fn started_at(text: &str) -> String {
    static STAMP: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^([0-9]{4}-[0-9]{2}-[0-9]{2})T([0-9]{2}:[0-9]{2})").expect("stamp pattern"));
    match STAMP.captures(text) {
        Some(caps) => format!("{} {} UTC", &caps[1], &caps[2]),
        None => text.to_string(),
    }
}

fn duration(ms: f64) -> String {
    if ms < 60_000.0 {
        if ms == 0.0 {
            return "0s".into();
        }
        if ms < 1.0 {
            return format!("{}s", to_fixed(ms / 1000.0, 1));
        }
        return format!("{}s", js::number((ms / 1000.0).floor()));
    }
    let mut days = (ms / 86_400_000.0).floor();
    let mut hours = (ms % 86_400_000.0 / 3_600_000.0).floor();
    let mut minutes = (ms % 3_600_000.0 / 60_000.0).floor();
    let mut seconds = js_round(ms % 60_000.0 / 1000.0);
    if seconds == 60.0 {
        seconds = 0.0;
        minutes += 1.0;
    }
    if minutes == 60.0 {
        minutes = 0.0;
        hours += 1.0;
    }
    if hours == 24.0 {
        hours = 0.0;
        days += 1.0;
    }
    let [d, h, m, s] = [days, hours, minutes, seconds].map(js::number);
    if days > 0.0 {
        return if hours == 0.0 && minutes == 0.0 {
            format!("{d}d")
        } else if minutes == 0.0 {
            format!("{d}d {h}h")
        } else {
            format!("{d}d {h}h {m}m")
        };
    }
    if hours > 0.0 {
        return if minutes == 0.0 && seconds == 0.0 {
            format!("{h}h")
        } else if seconds == 0.0 {
            format!("{h}h {m}m")
        } else {
            format!("{h}h {m}m {s}s")
        };
    }
    if minutes > 0.0 {
        return if seconds == 0.0 { format!("{m}m") } else { format!("{m}m {s}s") };
    }
    format!("{s}s")
}

fn clip_evidence(text: &str) -> String {
    if js::units(text) <= EVIDENCE_MAX {
        return text.to_string();
    }
    let head = js::cut(text, EVIDENCE_MAX - EVIDENCE_TAIL);
    let tail = js::tail(text, EVIDENCE_TAIL);
    let left_out = js::units(text) - js::units(head) - js::units(tail);
    format!("{head}\n[\u{2026}{left_out} more chars \u{2014} full text in aggregate-result.json\u{2026}]\n{tail}")
}

fn plural<'a>(count: f64, one: &'a str, many: &'a str) -> &'a str {
    if count == 1.0 { one } else { many }
}

pub(crate) fn relative(from: &str, to: &str) -> String {
    let from = crate::node_path::resolve(from);
    let to = crate::node_path::resolve(to);
    let separators: &[char] = if cfg!(windows) { &['/', '\\'] } else { &['/'] };
    let from_parts: Vec<&str> = from.split(separators).filter(|part| !part.is_empty()).collect();
    let to_parts: Vec<&str> = to.split(separators).filter(|part| !part.is_empty()).collect();
    let same = |a: &&str, b: &&str| if cfg!(windows) { a.eq_ignore_ascii_case(b) } else { a == b };
    let common = from_parts.iter().zip(&to_parts).take_while(|(a, b)| same(*a, *b)).count();
    if cfg!(windows) && common == 0 {
        return to;
    }
    let mut parts: Vec<&str> = vec![".."; from_parts.len() - common];
    parts.extend(&to_parts[common..]);
    parts.join(std::path::MAIN_SEPARATOR_STR)
}

fn text<'a>(value: &'a Value, key: &str) -> &'a str {
    value.get(key).and_then(Value::as_str).unwrap_or("")
}

fn num(value: &Value, key: &str) -> f64 {
    value.get(key).and_then(Value::as_f64).unwrap_or(f64::NAN)
}

fn opt_num(value: &Value, key: &str) -> Option<f64> {
    value.get(key).filter(|item| !item.is_null()).map(|item| item.as_f64().unwrap_or(f64::NAN))
}

fn list<'a>(value: &'a Value, key: &str) -> &'a [Value] {
    value.get(key).and_then(Value::as_array).map_or(&[], Vec::as_slice)
}

fn truthy(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => false,
        Some(Value::Bool(flag)) => *flag,
        Some(Value::Number(number)) => number.as_f64().is_some_and(|n| n != 0.0 && !n.is_nan()),
        Some(Value::String(text)) => !text.is_empty(),
        Some(_) => true,
    }
}

fn errored(run: &Value) -> bool {
    !matches!(run.get("error"), Some(Value::Null))
}

fn unjudged(run: &Value) -> bool {
    truthy(run.get("skippedPaidGraders")) && !errored(run)
}

fn count(runs: &[&Value], test: impl Fn(&Value) -> bool) -> usize {
    runs.iter().filter(|run| test(run)).count()
}

fn arm<'a>(case: &'a Value, which: &str) -> Vec<&'a Value> {
    case.get("arms").map(|arms| list(arms, which).iter().collect()).unwrap_or_default()
}

fn strings(value: Option<&Value>) -> Vec<String> {
    value.and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).map(str::to_string).collect()
}

fn meter(value: f64, class: &str, tick: Option<f64>) -> String {
    let filled = if value.is_finite() { value } else { 0.0 };
    let width = (filled * 100.0).min(100.0).max(0.0);
    let tick = tick
        .filter(|tick| tick.is_finite())
        .map(|tick| format!("<i class=\"tick\" style=\"left:{}%\"></i>", to_fixed((tick * 100.0).min(100.0).max(0.0), 1)))
        .unwrap_or_default();
    format!("<span class=\"meter {class}\" aria-hidden=\"true\"><span style=\"width:{}%\"></span>{tick}</span>", to_fixed(width, 1))
}

fn delta_style(delta: f64) -> (&'static str, &'static str, &'static str) {
    if delta > 0.0 {
        ("delta-pos", "\u{2191}", "+")
    } else if delta < 0.0 {
        ("delta-neg", "\u{2193}", "")
    } else {
        ("delta-zero", "\u{B7}", "")
    }
}

fn delta_span(delta: f64) -> String {
    let (class, arrow, sign) = delta_style(delta);
    format!("<span class=\"delta {class}\">{arrow} {sign}{} pts</span>", to_fixed(delta * 100.0, 1))
}

fn problem_blocks(problem: &str) -> bool {
    matches!(problem, "manifest_invalid" | "disabled_by_default" | "will_not_load")
}

fn problem_label(problem: &str) -> &'static str {
    match problem {
        "manifest_invalid" => "manifest is invalid \u{2014} ran without it",
        "disabled_by_default" => "defaultEnabled: false \u{2014} ran without it",
        "identity_unverified" => "identity not verified",
        "archive_not_probed" => "archive \u{2014} identity not probed",
        "will_not_load" => "will not load",
        _ => "",
    }
}

fn clip_name(text: &str, max: usize) -> String {
    static LOOSE_MARKS: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(^|[\s\p{P}])\p{M}+").expect("marks pattern"));
    static SPACES: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(" {2,}").expect("spaces pattern"));
    let cut = js::cut(text, max * 8);
    let spaced = super::one_line(cut);
    let collapsed = SPACES.replace_all(&spaced, " ");
    let trimmed = js::trim(&collapsed);
    let normal = crate::unicode_norm::nfc(trimmed);
    let quoted: String = normal.chars().map(|ch| if matches!(ch, '`' | '\u{FF40}' | '\u{02CB}' | '\u{1FEF}' | '\u{2035}') { '\'' } else { ch }).collect();
    let cleaned = LOOSE_MARKS.replace_all(&quoted, "$1");
    if js::units(&cleaned) > max { format!("{}\u{2026}", js::cut(&cleaned, max)) } else { cleaned.into_owned() }
}

pub(crate) fn title(result: &Value) -> String {
    static PLAIN_NAME: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[0-9A-Za-z._@/-]{1,80}$").expect("name pattern"));
    static PLAIN_VERSION: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^[0-9A-Za-z._+-]{1,40}$").expect("version pattern"));
    let plugins = result.get("suite").map(|suite| list(suite, "plugins")).unwrap_or_default();
    if plugins.is_empty() {
        return "Eval suite".into();
    }
    plugins
        .iter()
        .map(|plugin| {
            let name = text(plugin, "name");
            let shown = if PLAIN_NAME.is_match(name) {
                name.to_string()
            } else {
                serde_json::to_string(&clip_name(&visible(name), 80)).unwrap_or_default()
            };
            match plugin.get("version").and_then(Value::as_str) {
                Some(version) if PLAIN_VERSION.is_match(version) => format!("{shown} v{version}"),
                _ => shown,
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn grader_verdict(grader: &Value) -> String {
    let passed = truthy(grader.get("passed"));
    let chip = if passed {
        "<span class=\"chip chip-pass\">\u{2713} pass</span>"
    } else {
        "<span class=\"chip chip-fail\">\u{2717} fail</span>"
    };
    let weight = num(grader, "weight");
    let weight = if weight != 1.0 { format!("<span class=\"muted\">\u{D7}{}</span>", esc(&js::number(weight))) } else { String::new() };
    let with_only = if truthy(grader.get("withOnly")) { "<span class=\"badge\">plugin-fired indicator</span>" } else { "" };
    let votes = grader.get("judgeVotes").and_then(Value::as_array).filter(|votes| votes.len() > 1);
    let votes = votes.map_or(String::new(), |votes| {
        let marks: Vec<&str> = votes.iter().map(|vote| if truthy(Some(vote)) { "\u{2713}" } else { "\u{2717}" }).collect();
        format!("<div class=\"kv\"><span>Judge votes</span><span class=\"votes\">{}</span></div>", marks.join(" "))
    });
    let evidence = match grader.get("evidence").and_then(Value::as_str).filter(|evidence| !evidence.is_empty()) {
        Some(evidence) => format!(
            "<div class=\"kv\"><span>Evidence (what the judge was shown; for an image, a description of what was sent)</span></div><pre class=\"evidence\">{}</pre>",
            esc(&clip_evidence(evidence))
        ),
        None => String::new(),
    };
    format!(
        "<details class=\"grader\"{}>\n<summary>{chip} <span class=\"grader-name\">{}</span> {weight} {with_only}</summary>\n<div class=\"grader-body\">\n<p class=\"explanation\">{}</p>\n{votes}{evidence}\n</div>\n</details>",
        if passed { "" } else { " open" },
        esc(text(grader, "name")),
        esc(text(grader, "explanation")),
    )
}

fn run_block(run: &Value, index: usize, class: &str) -> String {
    let error = match run.get("error").and_then(Value::as_str).filter(|error| !error.is_empty()) {
        Some(error) => format!("<div class=\"run-error\"><span class=\"chip chip-fail\">\u{2717} run error</span> <span class=\"explanation\">{}</span></div>", esc(error)),
        None => String::new(),
    };
    let ceiling = if truthy(run.get("skippedPaidGraders")) {
        "<div class=\"note\">\u{26A0} Cost ceiling hit during this run \u{2014} LLM/baseline graders were marked fail without judging; the run still counts toward the averages with the score shown.</div>"
    } else {
        ""
    };
    let aborted = match run.get("aborted").filter(|aborted| truthy(Some(aborted))) {
        Some(aborted) => format!(
            "<div class=\"run-error\"><span class=\"chip chip-fail\">\u{2717} aborted by mock</span> <span class=\"explanation\">{}/{}: {}</span></div>",
            esc(text(aborted, "server")),
            esc(text(aborted, "tool")),
            esc(text(aborted, "reason"))
        ),
        None => String::new(),
    };
    let hooks = match run.get("pluginHookApprovals").filter(|approvals| truthy(Some(approvals))) {
        Some(approvals) => super::results::plugin_hook_lines(&strings(approvals.get("approved")), &strings(approvals.get("refused")))
            .iter()
            .map(|line| format!("<div class=\"run-error\"><span class=\"chip chip-warn\">\u{26A0} plugin hook</span> <span class=\"explanation\">{}</span></div>", esc(line)))
            .collect(),
        None => String::new(),
    };
    let mocks = run.get("mocks").filter(|mocks| truthy(Some(mocks))).map_or(String::new(), mocks_block);
    let started = run.get("startedAt").and_then(Value::as_str).filter(|at| !at.is_empty()).map_or(String::new(), |at| {
        let units: Vec<u16> = at.encode_utf16().collect();
        let clock = String::from_utf16_lossy(&units[units.len().min(11)..units.len().min(19)]);
        format!(" \u{B7} {} UTC", esc(&clock))
    });
    let score = num(run, "score");
    let graders: Vec<String> = list(run, "graders").iter().map(grader_verdict).collect();
    format!(
        "<div class=\"run\">\n<div class=\"run-head\">\n<span class=\"run-title\">Run {}</span>\n{}\n<span class=\"num\">{}</span>\n<span class=\"muted num\">{} turns \u{B7} {}{started}</span>\n</div>\n{error}{aborted}{ceiling}{hooks}{mocks}\n<div class=\"graders\">{}</div>\n</div>",
        index + 1,
        meter(score, class, None),
        percent(score),
        js::number(num(run, "turns")),
        money(num(run, "costUsd")),
        graders.join("\n"),
    )
}

fn mocks_block(mocks: &Value) -> String {
    let servers: Vec<String> = list(mocks, "servers")
        .iter()
        .map(|server| {
            let tools: Vec<String> = list(server, "tools")
                .iter()
                .map(|tool| format!("{}={}", esc(text(tool, "tool")), js::string_of(tool.get("responder").unwrap_or(&Value::Null))))
                .collect();
            format!(
                "{}{} \u{2014} {}",
                esc(text(server, "server")),
                if text(server, "kind") == "standalone" { " (standalone)" } else { "" },
                tools.join(", ")
            )
        })
        .collect();
    let calls = mocks.get("calls").cloned().unwrap_or(Value::Null);
    let total = num(&calls, "total");
    let errors = num(&calls, "errors");
    let errors = if truthy(calls.get("errors")) { format!(", {} {}", js::number(errors), plural(errors, "tool error", "tool errors")) } else { String::new() };
    let replay = calls.get("replay").filter(|replay| truthy(Some(replay)));
    let replay = replay
        .filter(|replay| num(replay, "hits") + num(replay, "misses") > 0.0)
        .map_or(String::new(), |replay| format!(" \u{B7} replay {} hit / {} live", js::number(num(replay, "hits")), js::number(num(replay, "misses"))));
    let unmocked = list(&calls, "unmocked");
    let unmocked = if unmocked.is_empty() {
        String::new()
    } else {
        let tools: Vec<String> = unmocked.iter().map(|tool| format!("{} \u{D7}{}", esc(text(tool, "tool")), js::number(num(tool, "count")))).collect();
        format!("<div class=\"note\">Called but not mocked: {}</div>", tools.join(", "))
    };
    let warnings: String = list(mocks, "warnings").iter().map(|warning| format!("<div class=\"note\">{}</div>", esc(warning.as_str().unwrap_or("")))).collect();
    format!(
        "<details class=\"mocks\"><summary>Mocked: {} \u{B7} {} {}{errors}{replay}</summary>{unmocked}{warnings}</details>",
        servers.join("; "),
        js::number(total),
        plural(total, "call", "calls"),
    )
}

fn arm_section(label: &str, class: &str, score: Option<f64>, pass_rate: Option<f64>, runs: &[&Value]) -> String {
    let head = match score {
        Some(score) => format!(
            "{}\n<span class=\"num\">{}</span>\n<span class=\"muted num\">{} of runs perfect</span>",
            meter(score, class, None),
            percent(score),
            percent(pass_rate.unwrap_or(0.0))
        ),
        None => "<span class=\"muted\">aggregate not comparable \u{2014} a run in one of the arms was not fully graded</span>".into(),
    };
    let runs: Vec<String> = runs.iter().enumerate().map(|(index, run)| run_block(run, index, class)).collect();
    format!(
        "<section class=\"arm\">\n<div class=\"arm-head\">\n<span class=\"arm-label\">{}</span>\n{head}\n</div>\n{}\n</section>",
        esc(label),
        runs.join("\n")
    )
}

fn config_block(config: Option<&Value>) -> String {
    let Some(entries) = config.and_then(Value::as_object).filter(|entries| !entries.is_empty()) else {
        return String::new();
    };
    let rows: String = entries
        .iter()
        .map(|(key, value)| format!("<div class=\"kv\"><span>{}</span><code>{}</code></div>", esc(key), esc(&js::stringify(value))))
        .collect();
    format!("<div class=\"config\">{rows}</div>")
}

fn grader_definition(grader: &Value, markdown: &mut Markdown) -> String {
    let weight = num(grader, "weight");
    let weight = if weight != 1.0 { format!("<span class=\"muted\">weight \u{D7}{}</span>", esc(&js::number(weight))) } else { String::new() };
    let body = match grader.get("graderMarkdown").and_then(Value::as_str).filter(|criteria| !criteria.is_empty()) {
        Some(criteria) => markdown.render(criteria),
        None => config_block(grader.get("config")),
    };
    format!(
        "<div class=\"grader-def\">\n<div class=\"grader-def-head\"><span class=\"grader-name\">{}</span><span class=\"badge\">{}</span>{weight}</div>\n{body}\n</div>",
        esc(text(grader, "name")),
        esc(text(grader, "type"))
    )
}

fn case_block(case: &Value, index: usize, markdown: &mut Markdown, threshold: f64) -> String {
    let aggregates = case.get("aggregates").cloned().unwrap_or(Value::Null);
    let with = arm(case, "with");
    let without = arm(case, "without");
    let ablated = !without.is_empty();
    let prompt = format!(
        "<details class=\"section\" open>\n<summary>Prompt</summary>\n{}\n</details>",
        markdown.render(text(case, "promptMarkdown"))
    );
    let definitions: Vec<String> = list(case, "graders").iter().map(|grader| grader_definition(grader, markdown)).collect();
    let graders = format!(
        "<details class=\"section\" open>\n<summary>Graders \u{2014} what \"good\" means for this case</summary>\n{}\n</details>",
        definitions.join("\n")
    );
    let score = num(&aggregates, "score");
    let results = if ablated {
        arm_section("With plugin", "m-accent", Some(score), opt_num(&aggregates, "passRate"), &with)
            + &arm_section("Baseline (no plugin)", "m-base", opt_num(&aggregates, "scoreWithout"), opt_num(&aggregates, "passRateWithout"), &without)
    } else {
        arm_section("Runs", "m-accent", Some(score), opt_num(&aggregates, "passRate"), &with)
    };
    let results = format!("<details class=\"section\" open>\n<summary>Results</summary>\n{results}\n</details>");
    let delta = opt_num(&aggregates, "delta");
    let errored_with = count(&with, errored);
    let unjudged_with = count(&with, unjudged);
    let compared: &[&Value] = if delta.is_some() { &without } else { &[] };
    let errored_all = errored_with + count(compared, errored);
    let hooked = with.iter().chain(&without).filter(|run| run.get("pluginHookApprovals").is_some()).count();
    let unjudged_all = unjudged_with + count(compared, unjudged);
    let mut flags = String::new();
    if errored_all > 0 {
        flags.push_str(&format!("<span class=\"flag\">\u{26A0} {errored_all} {} errored</span>", js::plural(errored_all, "run", "runs")));
    }
    if unjudged_all > 0 {
        flags.push_str(&format!("<span class=\"flag\">\u{26A0} {unjudged_all} {} unjudged (cost ceiling)</span>", js::plural(unjudged_all, "run", "runs")));
    }
    if hooked > 0 {
        flags.push_str(&format!(
            "<span class=\"flag\">\u{26A0} {hooked} {} where a plugin's hook allowed, or tried to allow, calls the eval itself would not allow</span>",
            js::plural(hooked, "run", "runs")
        ));
    }
    let advisories: Vec<String> = list(case, "advisories").iter().map(|advisory| format!("<div class=\"note\">\u{26A0} {}</div>", esc(advisory.as_str().unwrap_or("")))).collect();
    format!(
        "<article class=\"case{}\" id=\"case-{}\">\n<div class=\"case-head\">\n<h2>{}</h2>\n<span class=\"muted mono\">{}</span>\n<span class=\"spacer\"></span>\n{flags}\n{}\n{}\n{}\n<span class=\"num case-score\">{}{}</span>\n</div>\n{}\n{results}\n{prompt}\n{graders}\n</article>",
        if delta.unwrap_or(0.0) < 0.0 { " case-regressed" } else { "" },
        index + 1,
        esc(text(case, "name")),
        esc(text(case, "dir")),
        delta.map_or(String::new(), delta_span),
        if ablated { "<span class=\"muted\">with plugin</span>" } else { "" },
        meter(score, "m-accent", Some(threshold)),
        percent(score),
        if errored_with + unjudged_with > 0 { STAR } else { "" },
        advisories.join("\n"),
    )
}

pub(crate) fn render_fragment(result: &Value) -> String {
    let mut markdown = Markdown::default();
    let cases = list(result, "cases");
    let aggregates = result.get("aggregates").cloned().unwrap_or(Value::Null);
    let suite = result.get("suite").cloned().unwrap_or(Value::Null);
    let threshold = num(&suite, "threshold");
    let with_baseline = cases.iter().filter(|case| case.get("aggregates").and_then(|aggregates| opt_num(aggregates, "scoreWithout")).is_some()).count();
    let title = title(result);
    let total_runs: usize = cases.iter().map(|case| arm(case, "with").len() + arm(case, "without").len()).sum();

    let partial = if truthy(result.get("partial")) {
        let why = match text(result, "partialReason") {
            "cost_ceiling" => "The --max-cost-usd ceiling was hit before every case finished.",
            "auth_failed" => "A run could not authenticate (or the credential was rejected before any run), so the suite stopped before every case finished.",
            _ => "The run was interrupted before every case finished.",
        };
        format!("<div class=\"banner\"><span class=\"chip-warn\">\u{26A0} Partial results</span><span>{why}</span></div>")
    } else {
        String::new()
    };
    let hook_runs = aggregates.get("pluginHookApprovalRuns").filter(|runs| truthy(Some(runs)));
    let hooks = hook_runs.map_or(String::new(), |runs| {
        let refused = num(runs, "refused");
        let approved = num(runs, "approved");
        let mut parts = Vec::new();
        if refused > 0.0 {
            parts.push(format!(
                "In {} {} the hook tried to allow calls that a deny rule blocks or that could not be checked against the deny rules, and the eval refused them.",
                js::number(refused),
                plural(refused, "run", "runs")
            ));
        }
        if approved > 0.0 {
            parts.push(format!(
                "In {} {} the hook approved calls that would not otherwise have run, so {} may depend on what the calls did.",
                js::number(approved),
                plural(approved, "run", "runs"),
                plural(approved, "that run's result", "those runs' results")
            ));
        }
        format!(
            "<div class=\"banner\"><span class=\"chip-warn\">\u{26A0} Plugin hook permissions</span><span>{} The runs below name the tools. Check that the hook is meant to allow them.</span></div>",
            parts.join(" ")
        )
    });
    let mean_delta = opt_num(&aggregates, "meanDelta");
    let ablation = text(&suite, "ablation") == "with-without";
    let with_runs: Vec<&Value> = cases.iter().flat_map(|case| arm(case, "with")).collect();
    let errored_with = count(&with_runs, errored);
    let unjudged_with = count(&with_runs, unjudged);
    let incomplete = errored_with + unjudged_with > 0;
    let compared: Vec<&Value> = cases
        .iter()
        .filter(|case| case.get("aggregates").and_then(|aggregates| opt_num(aggregates, "delta")).is_some())
        .flat_map(|case| arm(case, "without"))
        .collect();
    let errored_all = errored_with + count(&compared, errored);
    let unjudged_all = unjudged_with + count(&compared, unjudged);
    let averages = if errored_all + unjudged_all > 0 {
        let mut parts = Vec::new();
        if errored_all > 0 {
            parts.push(format!("{errored_all} {} errored", js::plural(errored_all, "run", "runs")));
        }
        if unjudged_all > 0 {
            parts.push(format!("{unjudged_all} {} force-failed at the cost ceiling", js::plural(unjudged_all, "run", "runs")));
        }
        format!(
            "<div class=\"banner\"><span class=\"chip-warn\">\u{26A0} Averages include non-judgments</span><span>{} \u{2014} their scores count toward the averages shown without a complete judgment.</span></div>",
            parts.join("; ")
        )
    } else {
        String::new()
    };
    let compared_cases: Vec<&Value> = cases.iter().filter(|case| case.get("aggregates").and_then(|aggregates| opt_num(aggregates, "delta")).is_some()).collect();
    let case_delta = |case: &Value| case.get("aggregates").and_then(|aggregates| opt_num(aggregates, "delta")).unwrap_or(0.0);
    let verdict = match mean_delta.filter(|_| !compared_cases.is_empty()) {
        Some(mean) => {
            let (class, arrow, sign) = delta_style(mean);
            let improved = compared_cases.iter().filter(|case| case_delta(case) > 0.0).count();
            let regressed = compared_cases.iter().filter(|case| case_delta(case) < 0.0).count();
            let flat = compared_cases.len() - improved - regressed;
            format!(
                "<p class=\"verdict\">Plugin effect: <span class=\"delta {class}\">{arrow} {sign}{} pts</span> vs baseline \u{2014} improved {improved} \u{B7} flat {flat} \u{B7} regressed {regressed} of {} {}.</p>",
                to_fixed(mean * 100.0, 1),
                compared_cases.len(),
                js::plural(compared_cases.len(), "case", "cases")
            )
        }
        None => String::new(),
    };
    let delta_tile = mean_delta.map_or(String::new(), |mean| {
        let (class, arrow, sign) = delta_style(mean);
        format!(
            "<div class=\"tile\"><span class=\"label\">Ablation \u{394}</span><span class=\"value num {class}\">{}{sign}{}</span><span class=\"sub\">score points vs baseline, {} of {} {}</span></div>",
            if arrow == "\u{B7}" { String::new() } else { format!("{arrow} ") },
            to_fixed(mean * 100.0, 1),
            compared_cases.len(),
            cases.len(),
            js::plural(cases.len(), "case", "cases")
        )
    });
    let baseline_tiles = if with_baseline > 0 {
        let scores: Vec<f64> = cases
            .iter()
            .filter_map(|case| case.get("aggregates").and_then(|aggregates| opt_num(aggregates, "scoreWithout")))
            .collect();
        format!(
            "{delta_tile}\n<div class=\"tile\"><span class=\"label\">Baseline score</span><span class=\"value num\">{}</span><span class=\"sub\">without the plugin</span></div>",
            percent(super::results::mean(&scores))
        )
    } else {
        String::new()
    };
    let single_arm_note = if cases.iter().any(|case| arm(case, "without").is_empty()) {
        " Cases that show no baseline ran a single arm (nothing to strip, or a replay case) \u{2014} their scores are absolute."
    } else {
        ""
    };
    let ablation_item = if ablation {
        format!("<li>\"With plugin\" and \"Baseline\" runs are identical except for the plugin being loaded; \u{394} is the with-plugin score minus the baseline score.{single_arm_note}</li>")
    } else {
        "<li><strong>No baseline arm was run</strong> (ablation off) \u{2014} this report shows absolute scores only and cannot say whether the plugin caused them. Re-run with <code>--ablation with-without</code> to measure the plugin\u{2019}s effect.</li>".into()
    };
    let legend = format!(
        "<details class=\"section legend\">\n<summary>How to read this report</summary>\n<ul class=\"legend-list\">\n<li>A run's score is the weighted fraction of its graders that passed; a \"perfect\" run passed every grader.</li>\n<li>A case's score is the mean of its runs; a case passes when its score is at or above the {} threshold (the tick on each case bar).</li>\n<li>The suite score is the mean of the per-case scores.</li>\n<li>Judge votes are independent samples of the LLM judge; the majority decides pass or fail.</li>\n{ablation_item}\n{}\n</ul>\n</details>",
        percent(threshold),
        if incomplete {
            "<li>Scores marked with * include runs that errored or hit the cost ceiling (LLM graders force-failed); those runs count toward the means without a complete judgment.</li>"
        } else {
            ""
        }
    );

    let root = text(&suite, "root");
    let plugins: Vec<String> = list(&suite, "plugins")
        .iter()
        .map(|plugin| {
            let path = relative(root, text(plugin, "path"));
            let problem = plugin.get("problem").and_then(Value::as_str).map_or(String::new(), |problem| {
                format!(" <span class=\"chip {}\">{}</span>", if problem_blocks(problem) { "chip-fail" } else { "chip-warn" }, esc(problem_label(problem)))
            });
            format!("<span class=\"mono\">{}{problem}</span>", esc(if path.is_empty() { "." } else { &path }))
        })
        .collect();
    let concurrency = opt_num(&suite, "concurrency").unwrap_or(1.0);
    let concurrency = if concurrency > 1.0 { format!("<span class=\"num\">{} in flight</span>", js::number(concurrency)) } else { String::new() };
    let plugin_id = suite.get("pluginId").and_then(Value::as_str).filter(|id| !id.is_empty()).map_or(String::new(), |id| format!("<span class=\"mono\">{}</span>", esc(id)));
    let model = suite.get("modelOverride").and_then(Value::as_str).filter(|model| !model.is_empty()).map_or(String::new(), |model| format!("<span>model {}</span>", esc(model)));
    let judge = suite.get("judgeModel").and_then(Value::as_str).unwrap_or("default");
    let case_filter = suite.get("caseFilter").and_then(Value::as_str).filter(|filter| !filter.is_empty());
    let tag_filters = strings(suite.get("tagFilters"));
    let filtered = if case_filter.is_some() || !tag_filters.is_empty() {
        let mut parts: Vec<String> = Vec::new();
        if let Some(filter) = case_filter {
            parts.push(format!("--case {}", esc(filter)));
        }
        parts.extend(tag_filters.iter().map(|tag| format!("--tag {}", esc(tag))));
        format!("<span>filtered: {}</span>", parts.into_iter().filter(|part| !part.is_empty()).collect::<Vec<_>>().join(" "))
    } else {
        String::new()
    };
    let hero_note = if incomplete {
        format!(" \u{B7} * includes {} {} without a complete judgment", errored_with + unjudged_with, js::plural(errored_with + unjudged_with, "run", "runs"))
    } else {
        String::new()
    };
    let body = if cases.is_empty() {
        "<p class=\"muted\">No cases in this result file.</p>".to_string()
    } else {
        let blocks: Vec<String> = cases.iter().enumerate().map(|(index, case)| case_block(case, index, &mut markdown, threshold)).collect();
        format!(
            "<div class=\"toolbar\"><button type=\"button\" data-act=\"expand\">Expand all</button><button type=\"button\" data-act=\"collapse\">Collapse all</button></div>\n{}",
            blocks.join("\n")
        )
    };
    let page = format!(
        "<div class=\"wrap\">\n<header>\n<div class=\"eyebrow\">Plugin eval report</div>\n<h1>{}</h1>\n{verdict}\n<div class=\"meta\">\n{}\n<span>Claude Code v{}</span>\n<span class=\"num\">{}</span>\n<span class=\"num\">{}</span>\n<span class=\"num\">{}</span>\n<span class=\"num\">{total_runs} runs</span>\n{concurrency}\n{plugin_id}\n{model}\n<span>judge {}</span>\n<span class=\"num\">threshold {}</span>\n{filtered}\n</div>\n</header>\n{partial}{averages}{hooks}\n<section class=\"tiles\">\n<div class=\"tile hero\"><span class=\"label\">Suite score{}</span><span class=\"value\">{}{}</span><span class=\"sub\">mean of per-case scores{hero_note}</span></div>\n{baseline_tiles}\n<div class=\"tile\"><span class=\"label\">Cases</span><span class=\"value num\">{}</span><span class=\"sub\">{} of {} \u{2265} {} threshold</span></div>\n<div class=\"tile\"><span class=\"label\">Perfect runs</span><span class=\"value num\">{}</span><span class=\"sub\">runs where every grader passed</span></div>\n</section>\n{legend}\n{body}\n<footer>Generated by <code>claude plugin eval</code> \u{B7} schema v{} \u{B7} scores are not comparable across different suites{}</footer>\n</div>",
        esc(&title),
        plugins.join("\n"),
        esc(text(result, "claudeVersion")),
        esc(&started_at(text(result, "startedAt"))),
        duration(num(result, "durationSeconds") * 1000.0),
        money(num(result, "costUsd")),
        esc(judge),
        percent(threshold),
        if ablation { " \u{B7} with plugin" } else { "" },
        percent(num(&aggregates, "overallScore")),
        if incomplete { STAR } else { "" },
        js::number(num(&aggregates, "casesTotal")),
        js::number(num(&aggregates, "casesPassed")),
        js::number(num(&aggregates, "casesTotal")),
        percent(threshold),
        percent(num(&aggregates, "overallPassRate")),
        js::number(num(result, "schemaVersion")),
        mismatch_note(result),
    );
    format!("<style>\n{CSS}\n</style>\n{page}\n<script>\n{JS}\n</script>")
}

fn mismatch_note(result: &Value) -> String {
    let cases = list(result, "cases");
    let case_score = |case: &Value| case.get("aggregates").map_or(f64::NAN, |aggregates| num(aggregates, "score"));
    let case_off = cases.iter().any(|case| {
        let scores: Vec<f64> = arm(case, "with").iter().map(|run| num(run, "score")).collect();
        (super::results::mean(&scores) - case_score(case)).abs() > 0.005
    });
    let overall = result.get("aggregates").map_or(f64::NAN, |aggregates| num(aggregates, "overallScore"));
    let scores: Vec<f64> = cases.iter().map(case_score).collect();
    let suite_off = !cases.is_empty() && (super::results::mean(&scores) - overall).abs() > 0.005;
    if case_off || suite_off {
        " \u{B7} <span class=\"flag\">\u{26A0} aggregates in this file do not match values recomputed from its runs</span>".into()
    } else {
        String::new()
    }
}

pub(crate) fn wrap_document(result: &Value, fragment: &str) -> String {
    format!(
        "<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">\n<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n<title>Eval report \u{2014} {}</title>\n</head>\n<body>\n{fragment}\n</body>\n</html>\n",
        esc(&title(result))
    )
}

#[derive(Default)]
struct Markdown {
    cache: HashMap<String, String>,
}

impl Markdown {
    fn render(&mut self, source: &str) -> String {
        if let Some(done) = self.cache.get(source) {
            return done.clone();
        }
        let done = format!("<div class=\"md\">{}</div>", markdown_html(&visible(source)));
        self.cache.insert(source.to_string(), done.clone());
        done
    }
}

fn escape_all(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            ch => out.push(ch),
        }
    }
    out
}

fn escape_attr(text: &str) -> String {
    static SPECIAL: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r#"["&'<>]"#).expect("special pattern"));
    static ENTITY: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"^&(?:[A-Za-z0-9_]+|#(?:[xX][0-9a-fA-F]{1,6}|[0-9]{1,7}));").expect("entity pattern"));
    let mut out = String::with_capacity(text.len());
    let mut last = 0;
    for found in SPECIAL.find_iter(text) {
        let at = found.start();
        if &text[at..at + 1] == "&" && ENTITY.is_match(&text[at..]) {
            continue;
        }
        out.push_str(&text[last..at]);
        out.push_str(&escape_all(&text[at..at + 1]));
        last = at + 1;
    }
    out.push_str(&text[last..]);
    out
}

fn render_link(href: &str, content: &str, title: Option<&str>) -> String {
    static SAFE: LazyLock<regex::Regex> = LazyLock::new(|| regex::Regex::new(r"(?i)^(?:https?:|mailto:|#)").expect("scheme pattern"));
    let href = js::trim(href);
    if !SAFE.is_match(href) {
        return content.to_string();
    }
    let title = title.filter(|title| !title.is_empty()).map_or(String::new(), |title| format!(" title=\"{}\"", esc(title)));
    format!("<a href=\"{}\"{title} rel=\"noopener\">{content}</a>", esc(href))
}

fn email_run_char(ch: char) -> bool {
    ch.is_ascii_alphanumeric() || ".!#$%&'*+/=?_`{|}~-".contains(ch)
}

fn autolink_text(text: &str, out: &mut String) {
    static URL: LazyLock<regex::Regex> =
        LazyLock::new(|| regex::Regex::new(r"^(?:(?:ftp|https?)://|www\.)(?:[a-zA-Z0-9\-]+\.?)+[^\s<]*").expect("url pattern"));
    static BACKPEDAL: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r#"(?:[^?!.,:;*_'"~()&]+|\([^)]*\)|&(?![a-zA-Z0-9]+;$)|[?!.,:;*_'"~)]+(?!$))+"#).expect("backpedal pattern")
    });
    static EMAIL: LazyLock<fancy_regex::Regex> = LazyLock::new(|| {
        fancy_regex::Regex::new(r"^[A-Za-z0-9._+-]+@[a-zA-Z0-9\-_]+(?:\.[a-zA-Z0-9\-_]*[a-zA-Z0-9])+(?![-_])").expect("email pattern")
    });
    let mut plain = String::new();
    let mut at = 0;
    let mut boundary = true;
    while at < text.len() {
        let rest = &text[at..];
        let starts_url = rest.starts_with("http://") || rest.starts_with("https://") || rest.starts_with("ftp://") || rest.starts_with("www.");
        if starts_url {
            if let Some(found) = URL.find(rest) {
                let mut link = found.as_str().to_string();
                loop {
                    let shorter = BACKPEDAL.find(&link).ok().flatten().map(|m| m.as_str().to_string()).unwrap_or_default();
                    if shorter == link {
                        break;
                    }
                    link = shorter;
                }
                if !link.is_empty() {
                    out.push_str(&escape_md(&plain));
                    plain.clear();
                    let href = if rest.starts_with("www.") { format!("http://{link}") } else { link.clone() };
                    out.push_str(&render_link(&href, &escape_md(&link), None));
                    at += link.len();
                    boundary = true;
                    continue;
                }
            }
        }
        let ch = rest.chars().next().unwrap_or(' ');
        let run_start = boundary || text[..at].chars().next_back().is_some_and(|before| !email_run_char(before));
        if run_start && email_run_char(ch) {
            if let Ok(Some(found)) = EMAIL.find(rest) {
                out.push_str(&escape_md(&plain));
                plain.clear();
                let address = found.as_str();
                out.push_str(&render_link(&format!("mailto:{address}"), &escape_md(address), None));
                at += address.len();
                boundary = true;
                continue;
            }
        }
        plain.push(ch);
        at += ch.len_utf8();
        boundary = false;
    }
    out.push_str(&escape_md(&plain));
}

enum Inline {
    Link { start: usize, href: String, title: String },
    Image { alt: String, href: String },
}

fn markdown_html(source: &str) -> String {
    let options = Options::ENABLE_TABLES | Options::ENABLE_STRIKETHROUGH | Options::ENABLE_TASKLISTS;
    let mut out = String::new();
    let mut pending = String::new();
    let mut inline: Vec<Inline> = Vec::new();
    let mut code: Option<(String, Option<String>, bool)> = None;
    let mut aligns: Vec<pulldown_cmark::Alignment> = Vec::new();
    let mut in_head = false;
    let mut cell = 0;
    let mut tbody = false;

    let in_link = |inline: &[Inline]| inline.iter().any(|frame| matches!(frame, Inline::Link { .. }));
    let flush = |pending: &mut String, out: &mut String, linked: bool| {
        if pending.is_empty() {
            return;
        }
        if linked {
            out.push_str(&escape_md(pending));
        } else {
            autolink_text(pending, out);
        }
        pending.clear();
    };

    for (event, range) in Parser::new_ext(source, options).into_offset_iter() {
        if let Some(Inline::Image { alt, .. }) = inline.last_mut() {
            match &event {
                Event::Text(text) | Event::Code(text) => {
                    alt.push_str(text);
                    continue;
                }
                Event::SoftBreak | Event::HardBreak => {
                    alt.push('\n');
                    continue;
                }
                Event::End(TagEnd::Image) => {}
                _ => continue,
            }
        }
        if let Some((buffer, _, _)) = code.as_mut() {
            if let Event::Text(text) = &event {
                buffer.push_str(text);
                continue;
            }
        }
        if let Event::Text(text) = &event {
            let raw = &source[range.clone()];
            if raw.starts_with('&') && raw.ends_with(';') && raw != text.as_ref() {
                pending.push_str(raw);
            } else {
                pending.push_str(text);
            }
            continue;
        }
        if matches!(event, Event::SoftBreak) {
            pending.push('\n');
            continue;
        }
        let linked = in_link(&inline);
        flush(&mut pending, &mut out, linked);
        match event {
            Event::Start(tag) => match tag {
                Tag::Paragraph => out.push_str("<p>"),
                Tag::Heading { level, .. } => out.push_str(&format!("<{level}>")),
                Tag::BlockQuote(_) => out.push_str("<blockquote>\n"),
                Tag::CodeBlock(kind) => {
                    let (lang, indented) = match kind {
                        CodeBlockKind::Fenced(info) => (info.split(char::is_whitespace).next().filter(|lang| !lang.is_empty()).map(str::to_string), false),
                        CodeBlockKind::Indented => (None, true),
                    };
                    code = Some((String::new(), lang, indented));
                }
                Tag::HtmlBlock => {}
                Tag::List(Some(start)) if start != 1 => out.push_str(&format!("<ol start=\"{start}\">\n")),
                Tag::List(Some(_)) => out.push_str("<ol>\n"),
                Tag::List(None) => out.push_str("<ul>\n"),
                Tag::Item => out.push_str("<li>"),
                Tag::Table(columns) => {
                    aligns = columns;
                    tbody = false;
                    out.push_str("<table>\n");
                }
                Tag::TableHead => {
                    in_head = true;
                    cell = 0;
                    out.push_str("<thead>\n<tr>\n");
                }
                Tag::TableRow => {
                    if !tbody {
                        tbody = true;
                        out.push_str("<tbody>");
                    }
                    cell = 0;
                    out.push_str("<tr>\n");
                }
                Tag::TableCell => {
                    let align = match aligns.get(cell) {
                        Some(pulldown_cmark::Alignment::Left) => " align=\"left\"",
                        Some(pulldown_cmark::Alignment::Center) => " align=\"center\"",
                        Some(pulldown_cmark::Alignment::Right) => " align=\"right\"",
                        _ => "",
                    };
                    out.push_str(&format!("<{}{align}>", if in_head { "th" } else { "td" }));
                }
                Tag::Emphasis => out.push_str("<em>"),
                Tag::Strong => out.push_str("<strong>"),
                Tag::Strikethrough => out.push_str("<del>"),
                Tag::Link { link_type, dest_url, title, .. } => {
                    let href = if link_type == LinkType::Email { format!("mailto:{dest_url}") } else { dest_url.to_string() };
                    inline.push(Inline::Link { start: out.len(), href, title: title.to_string() });
                }
                Tag::Image { dest_url, .. } => inline.push(Inline::Image { alt: String::new(), href: dest_url.to_string() }),
                _ => {}
            },
            Event::End(tag) => match tag {
                TagEnd::Paragraph => out.push_str("</p>\n"),
                TagEnd::Heading(level) => out.push_str(&format!("</{level}>\n")),
                TagEnd::BlockQuote(_) => out.push_str("</blockquote>\n"),
                TagEnd::CodeBlock => {
                    if let Some((mut body, lang, indented)) = code.take() {
                        if indented {
                            body.truncate(body.trim_end_matches('\n').len());
                        }
                        let mut escaped = escape_all(&body);
                        if !escaped.ends_with('\n') {
                            escaped.push('\n');
                        }
                        let class = lang.map_or(String::new(), |lang| format!(" class=\"{}\"", escape_attr(&format!("language-{lang}"))));
                        out.push_str(&format!("<pre><code{class}>{escaped}</code></pre>\n"));
                    }
                }
                TagEnd::List(true) => out.push_str("</ol>\n"),
                TagEnd::List(false) => out.push_str("</ul>\n"),
                TagEnd::Item => out.push_str("</li>\n"),
                TagEnd::Table => {
                    if tbody {
                        out.push_str("</tbody>");
                    }
                    out.push_str("</table>\n");
                }
                TagEnd::TableHead => {
                    in_head = false;
                    out.push_str("</tr>\n</thead>\n");
                }
                TagEnd::TableRow => out.push_str("</tr>\n"),
                TagEnd::TableCell => {
                    out.push_str(if in_head { "</th>\n" } else { "</td>\n" });
                    cell += 1;
                }
                TagEnd::Emphasis => out.push_str("</em>"),
                TagEnd::Strong => out.push_str("</strong>"),
                TagEnd::Strikethrough => out.push_str("</del>"),
                TagEnd::Link => {
                    if let Some(Inline::Link { start, href, title }) = inline.pop() {
                        let content = out.split_off(start);
                        out.push_str(&render_link(&href, &content, Some(&title)));
                    }
                }
                TagEnd::Image => {
                    if let Some(Inline::Image { alt, href }) = inline.pop() {
                        let shown = if alt.is_empty() { href } else { alt };
                        out.push_str(&format!("<code>[image: {}]</code>", escape_md(&shown)));
                    }
                }
                TagEnd::HtmlBlock => {
                    let mut rest = &source[range.end..];
                    if !source[..range.end].ends_with('\n') {
                        rest = rest.strip_prefix('\n').unwrap_or(rest);
                    }
                    while let Some((line, after)) = rest.split_once('\n') {
                        if !line.bytes().all(|byte| byte == b' ' || byte == b'\t') {
                            break;
                        }
                        out.push_str(line);
                        out.push('\n');
                        rest = after;
                    }
                }
                _ => {}
            },
            Event::Code(text) => out.push_str(&format!("<code>{}</code>", escape_all(&text))),
            Event::Html(text) | Event::InlineHtml(text) => out.push_str(&escape_md(&text)),
            Event::HardBreak => out.push_str("<br>"),
            Event::Rule => out.push_str("<hr>\n"),
            Event::TaskListMarker(checked) => {
                out.push_str(if checked { "<input checked=\"\" disabled=\"\" type=\"checkbox\"> " } else { "<input disabled=\"\" type=\"checkbox\"> " })
            }
            _ => {}
        }
    }
    let linked = in_link(&inline);
    flush(&mut pending, &mut out, linked);
    out
}

pub(crate) fn write_output_file(path: &Path, contents: &[u8], exclusive: bool) -> Result<(), String> {
    use crate::platform::{MetadataExt, OpenOptionsExt};

    let name = path.file_name().map(|name| name.to_string_lossy().into_owned()).unwrap_or_default();
    let shown = path.display().to_string();
    let open = |create: bool| {
        let mut options = std::fs::OpenOptions::new();
        options.read(true).write(true).custom_flags(crate::platform::O_NOFOLLOW).mode(0o644);
        if create {
            options.create_new(true);
        }
        options.open(path)
    };
    let opened = match open(true) {
        Ok(file) => Ok((file, true)),
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            if exclusive {
                return Err(format!("{name} already exists; refusing to overwrite it"));
            }
            match open(false) {
                Ok(file) => Ok((file, false)),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Err(format!("{name} vanished while being opened; try again")),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    };
    let (mut file, created) = match opened {
        Ok(opened) => opened,
        Err(error) => {
            return Err(match crate::platform::errno(&error) {
                Some(libc::ELOOP) => format!("{name} is a symlink (or its path loops through symlinks); use a regular file at a plain path"),
                Some(libc::EISDIR) => format!("{name} is a directory, not a file"),
                _ => crate::node_path::node_error(&error, "open", &shown),
            })
        }
    };
    let remove_created = |identity: Option<(u64, u64)>| {
        if let Some((ino, dev)) = identity.filter(|(ino, _)| *ino != 0) {
            let same = crate::platform::lstat(path).is_ok_and(|meta| !meta.file_type().is_symlink() && meta.ino() == ino && meta.dev() == dev);
            if same {
                let _ = std::fs::remove_file(path);
            }
        }
    };
    let meta = match crate::platform::fstat(&file) {
        Ok(meta) => meta,
        Err(error) => return Err(crate::node_path::node_error(&error, "fstat", &shown)),
    };
    let identity = Some((meta.ino(), meta.dev()));
    let refusal = if created && meta.ino() == 0 {
        Some(format!("{name}: file identity cannot be verified on this filesystem; use a local volume"))
    } else if meta.file_type().is_symlink() {
        Some(format!("{name} is a symlink (or its path loops through symlinks); use a regular file at a plain path"))
    } else if !meta.is_file() {
        Some(format!("{name} is not a regular file"))
    } else if meta.nlink() > 1 {
        Some(format!("{name} is hard-linked elsewhere ({} links); use a plain copy", meta.nlink()))
    } else {
        None
    };
    if let Some(refusal) = refusal {
        drop(file);
        if created {
            remove_created(identity);
        }
        return Err(refusal);
    }
    let written = if exclusive { file.write_all(contents) } else { file.set_len(0).and_then(|()| file.write_all(contents)) };
    if let Err(error) = written {
        drop(file);
        if created {
            remove_created(identity);
        }
        return Err(crate::node_path::node_error(&error, "write", &shown));
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PublishGate {
    Available,
    ArtifactsOff,
    NeedsApproval,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PublishMeta {
    pub title: String,
    pub favicon: String,
    pub icon: String,
    pub description: String,
}

pub(crate) trait ReportPublisher {
    fn gate(&self) -> Result<PublishGate, String>;
    fn publish(&self, fragment: &str, meta: &PublishMeta, aborted: &AtomicBool) -> Result<Result<String, String>, String>;
}

pub(crate) struct ClaudeAiPublisher;

fn block_on<T: Send + 'static>(future: impl Future<Output = T> + Send + 'static) -> Option<T> {
    std::thread::spawn(move || tokio::runtime::Builder::new_current_thread().enable_all().build().ok().map(|runtime| runtime.block_on(future)))
        .join()
        .ok()
        .flatten()
}

impl ReportPublisher for ClaudeAiPublisher {
    fn gate(&self) -> Result<PublishGate, String> {
        block_on(async {
            let _ = tokio::time::timeout(std::time::Duration::from_millis(3000), crate::policy_limits::wait_for_load()).await;
        });
        if !crate::tools::artifact::enabled() {
            return Ok(PublishGate::ArtifactsOff);
        }
        Ok(if crate::policy_limits::artifact_create_notice().is_some() { PublishGate::NeedsApproval } else { PublishGate::Available })
    }

    fn publish(&self, fragment: &str, meta: &PublishMeta, _aborted: &AtomicBool) -> Result<Result<String, String>, String> {
        let fragment = fragment.to_string();
        let meta = meta.clone();
        block_on(async move {
            crate::tools::publish_fresh_page(
                &fragment,
                crate::tools::FreshPage { title: &meta.title, favicon: &meta.favicon, icon: &meta.icon, description: &meta.description },
            )
            .await
        })
        .ok_or_else(|| "the publish could not run".to_string())
    }
}

#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ReportOptions<'a> {
    pub report: Option<&'a str>,
    pub publish_report: bool,
    pub publish: bool,
    pub output_dir_given: bool,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct ReportEnv {
    pub started_by_session: bool,
    pub interview_session: bool,
    pub publish_gate: bool,
}

impl ReportEnv {
    pub(crate) fn current() -> Self {
        use std::io::IsTerminal;
        let env = crate::env_registry::env_bool;
        let started_by_session = env("CLAUDE_CODE_CHILD_SESSION")
            || (env("CLAUDECODE") && (env("CLAUDE_CODE_SKIP_PROMPT_HISTORY") || (!std::io::stdin().is_terminal() && !std::io::stdout().is_terminal())));
        ReportEnv {
            started_by_session,
            interview_session: env("CLAUDE_CODE_EVAL_INTERVIEW_SESSION"),
            publish_gate: crate::flags::on("tengu_quartz_thimble"),
        }
    }
}

pub(crate) struct ReportRequest<'a> {
    pub options: ReportOptions<'a>,
    pub aborted: &'a AtomicBool,
    pub result: &'a Value,
    pub default_report_dir: Option<&'a Path>,
    pub verify_default_report_dir: Option<&'a dyn Fn() -> Result<(), String>>,
    pub cwd: &'a Path,
    pub env: ReportEnv,
    pub stderr: &'a mut dyn std::io::Write,
}

fn terminal_text(text: &str) -> String {
    crate::policy_helpers::strip_ansi(text)
        .chars()
        .filter(|ch| *ch == '\t' || *ch == '\n' || !(ch.is_control() || crate::agent_hooks::is_format_char(*ch) || matches!(ch, '\u{2028}' | '\u{2029}')))
        .collect()
}

pub(crate) fn finish(request: ReportRequest<'_>, publisher: &dyn ReportPublisher) {
    let ReportRequest { options, aborted, result, default_report_dir, verify_default_report_dir, cwd, env, stderr } = request;
    let asked_file = options.report.is_some();
    let asked_publish = options.publish_report;
    let beside_results = default_report_dir.is_some();
    if !asked_file && !asked_publish && !beside_results {
        return;
    }
    let mut note = |line: &str| {
        let _ = writeln!(stderr, "{}", terminal_text(line));
    };
    let by_default = options.publish && !asked_publish && beside_results && !env.interview_session && env.publish_gate;
    let kept_local = by_default && env.started_by_session;
    let publishing = options.publish && (asked_publish || (by_default && !env.started_by_session));
    let mut written = false;
    let mut publish_ok = false;

    if publishing {
        if aborted.load(Ordering::SeqCst) {
            if asked_publish {
                note("Skipped publishing because the run was interrupted.");
            }
        } else {
            let gate = match publisher.gate() {
                Ok(gate) => gate,
                Err(error) => {
                    note(&format!("Couldn't prepare to publish the report: {error}"));
                    return;
                }
            };
            publish_ok = gate == PublishGate::Available;
            if !publish_ok && asked_publish {
                note(&format!(
                    "Publishing is unavailable: {} {}",
                    if gate == PublishGate::ArtifactsOff {
                        "claude.ai artifacts are turned off for this account, provider, or privacy mode."
                    } else {
                        "your organization requires a person to approve each new artifact, and this command can't ask."
                    },
                    if asked_file || beside_results { "A local copy is written instead." } else { "Use --report <path> to write the report locally." }
                ));
            }
        }
    }
    if !(asked_file || beside_results || publish_ok) {
        return;
    }
    let fragment = render_fragment(result);
    let target = match (options.report, default_report_dir) {
        (Some(report), _) => Some(crate::node_path::resolve_from(&cwd.to_string_lossy(), report)),
        (None, Some(dir)) => Some(crate::node_path::join(&dir.to_string_lossy(), "report.html")),
        (None, None) => None,
    };
    if let Some(target) = &target {
        let document = wrap_document(result, &fragment);
        let target_path = Path::new(target);
        let prepared = match (options.report, verify_default_report_dir) {
            (None, Some(verify)) => verify(),
            _ => {
                let dir = crate::node_path::dirname(target);
                std::fs::create_dir_all(&dir).map_err(|error| crate::node_path::node_error(&error, "mkdir", &dir))
            }
        };
        match prepared.and_then(|()| write_output_file(target_path, document.as_bytes(), options.report.is_none() && !options.output_dir_given)) {
            Ok(()) => {
                note(&format!(
                    "Report: {target}{}",
                    if kept_local {
                        " (kept local: this run appears to have been started by a Claude Code session rather than a person \u{2014} add --publish-report to publish it, where publishing is available)"
                    } else {
                        ""
                    }
                ));
                written = true;
            }
            Err(error) => note(&format!("Couldn't write the report to {target}: {error}")),
        }
    }
    if !publish_ok {
        return;
    }
    if aborted.load(Ordering::SeqCst) {
        if asked_publish {
            note("Skipped publishing because the run was interrupted.");
        }
        return;
    }
    let _ = stderr.write_all("Publishing report to claude.ai (private to you)\u{2026}\n".as_bytes());
    let cases = list(result, "cases").len();
    let meta = PublishMeta {
        title: format!("Eval report \u{2014} {}", title(result)),
        favicon: String::new(),
        icon: "test".into(),
        description: format!("claude plugin eval \u{2014} {cases} {}", js::plural(cases, "case", "cases")),
    };
    match publisher.publish(&fragment, &meta, aborted) {
        Ok(Ok(url)) => {
            let _ = writeln!(stderr, "Published: {url}{}", if asked_publish { "" } else { " \u{B7} keep local next time with --no-publish" });
        }
        Ok(Err(error)) => {
            let line = if written {
                format!("Couldn't publish the report ({error}); the local copy above is still available.")
            } else {
                format!("Couldn't publish the report ({error}). Use --report <path> to write it locally.")
            };
            let _ = writeln!(stderr, "{}", super::one_line(&line));
        }
        Err(error) => {
            let _ = writeln!(stderr, "{}", terminal_text(&format!("Couldn't finish publishing the report: {error}")));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::cell::RefCell;

    struct TempDir(std::path::PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let dir = std::env::temp_dir().join(format!("plugin-eval-report-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::SeqCst)));
            std::fs::create_dir_all(&dir).unwrap();
            TempDir(crate::platform::canonicalize(dir).unwrap())
        }
        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn run(score: f64, error: Option<&str>) -> Value {
        json!({
            "score": score, "passed": score >= 1.0, "turns": 3, "costUsd": 0.125, "judgeCostUsd": 0,
            "startedAt": "2026-12-08T10:11:12.000Z", "error": error, "tracePath": "t.jsonl", "skippedPaidGraders": false,
            "graders": [
                {"name": "greets", "passed": score >= 1.0, "weight": 1, "explanation": "said <hi>", "withOnly": false, "scored": true},
                {"name": "tone", "passed": true, "weight": 0.5, "explanation": "ok", "withOnly": false, "scored": true, "judgeVotes": [true, false, true]}
            ]
        })
    }

    fn result(cases: Vec<Value>) -> Value {
        json!({
            "schemaVersion": 1, "claudeVersion": "2.1.337", "startedAt": "2026-12-08T10:11:12.345Z", "durationSeconds": 75,
            "costUsd": 1.5, "partial": false,
            "suite": {"root": "/p", "ablation": "none", "threshold": 1, "plugins": [{"name": "hello", "version": "1.2.0", "path": "/p"}]},
            "cases": cases,
            "aggregates": {"casesTotal": 1, "casesPassed": 0, "overallScore": 0.5, "overallPassRate": 0.5}
        })
    }

    fn case(runs: Vec<Value>, score: f64) -> Value {
        json!({
            "name": "say-hello", "dir": "evals/say-hello", "source": "prompt.md", "promptMarkdown": "Say **hello** to <Alex> & co.",
            "runsPerCase": 2, "timeoutSeconds": 120, "maxTurns": 5,
            "graders": [{"name": "greets", "type": "regex", "weight": 1, "config": {"pattern": "hello", "match": "contains"}}],
            "arms": {"with": runs},
            "aggregates": {"score": score, "passRate": 0.5}
        })
    }

    #[test]
    fn numbers_read_as_the_reference_prints_them() {
        assert_eq!(percent(0.5), "50%");
        assert_eq!(percent(0.1234), "12.3%");
        assert_eq!(percent(0.99999), "99.9%");
        assert_eq!(percent(1.0), "100%");
        assert_eq!(money(0.125), "$0.13");
        assert_eq!(money(1.005), "$1.00");
        assert_eq!(to_fixed(-0.04, 1), "-0.0");
        assert_eq!(to_fixed(9.96, 1), "10.0");
        assert_eq!(duration(75_000.0), "1m 15s");
        assert_eq!(duration(3_600_000.0), "1h");
        assert_eq!(duration(0.0), "0s");
        assert_eq!(started_at("2026-12-08T10:11:12.345Z"), "2026-12-08 10:11 UTC");
        assert_eq!(meter(0.25, "m-accent", Some(1.0)), "<span class=\"meter m-accent\" aria-hidden=\"true\"><span style=\"width:25.0%\"></span><i class=\"tick\" style=\"left:100.0%\"></i></span>");
        assert_eq!(delta_span(-0.125), "<span class=\"delta delta-neg\">\u{2193} -12.5 pts</span>");
    }

    #[test]
    fn title_names_plugins_and_quotes_unusual_names() {
        assert_eq!(title(&result(vec![])), "hello v1.2.0");
        let odd = json!({"suite": {"plugins": [{"name": "my  plugin\u{7}", "version": "bad version", "path": "/p"}]}});
        assert_eq!(title(&odd), "\"my plugin\"");
        assert_eq!(title(&json!({"suite": {"plugins": []}})), "Eval suite");
    }

    #[test]
    fn evidence_keeps_head_and_tail() {
        let long = "a".repeat(16_000) + &"b".repeat(100) + &"c".repeat(4_000);
        let clipped = clip_evidence(&long);
        assert!(clipped.starts_with(&"a".repeat(16_000)));
        assert!(clipped.contains("\n[\u{2026}100 more chars \u{2014} full text in aggregate-result.json\u{2026}]\n"));
        assert!(clipped.ends_with(&"c".repeat(4_000)));
    }

    #[test]
    fn markdown_matches_the_report_renderer() {
        assert_eq!(markdown_html("Say **hi** to <b>x</b> & `a<b>'`"), "<p>Say <strong>hi</strong> to &lt;b&gt;x&lt;/b&gt; &amp; <code>a&lt;b&gt;&#39;</code></p>\n");
        assert_eq!(markdown_html("- one\n- [x] two\n"), "<ul>\n<li>one</li>\n<li><input checked=\"\" disabled=\"\" type=\"checkbox\"> two</li>\n</ul>\n");
        assert_eq!(markdown_html("```js\nlet a = \"b\";\n```"), "<pre><code class=\"language-js\">let a = &quot;b&quot;;\n</code></pre>\n");
        assert_eq!(markdown_html("[x](javascript:alert(1)) [y](https://e.com \"T\")"), "<p>x <a href=\"https://e.com\" title=\"T\" rel=\"noopener\">y</a></p>\n");
        assert_eq!(markdown_html("see www.example.com. or a@b.co"), "<p>see <a href=\"http://www.example.com\" rel=\"noopener\">www.example.com</a>. or <a href=\"mailto:a@b.co\" rel=\"noopener\">a@b.co</a></p>\n");
        assert_eq!(markdown_html("![chart](c.png)"), "<p><code>[image: chart]</code></p>\n");
        assert_eq!(markdown_html("| a | b |\n|:-|-:|\n| 1 | 2 |"), "<table>\n<thead>\n<tr>\n<th align=\"left\">a</th>\n<th align=\"right\">b</th>\n</tr>\n</thead>\n<tbody><tr>\n<td align=\"left\">1</td>\n<td align=\"right\">2</td>\n</tr>\n</tbody></table>\n");
        assert_eq!(markdown_html("&copy; 3"), "<p>&copy; 3</p>\n");
    }

    #[test]
    fn fragment_shows_cases_runs_and_flags() {
        let report = result(vec![case(vec![run(1.0, None), run(0.0, Some("boom"))], 0.5)]);
        let fragment = render_fragment(&report);
        assert!(fragment.starts_with("<style>\n:root{--plane:#f9f9f7;"));
        assert!(fragment.ends_with("});\n</script>"));
        assert!(fragment.contains("<h1>hello v1.2.0</h1>"));
        assert!(fragment.contains("<span class=\"mono\">.</span>"));
        assert!(fragment.contains("<span class=\"num\">1m 15s</span>"));
        assert!(fragment.contains("<span class=\"num\">2 runs</span>"));
        assert!(fragment.contains("<span class=\"flag\">\u{26A0} 1 run errored</span>"));
        assert!(fragment.contains("<span class=\"num case-score\">50%<span class=\"star\""));
        assert!(fragment.contains("<span class=\"explanation\">boom</span>"));
        assert!(fragment.contains("<p class=\"explanation\">said &lt;hi&gt;</p>"));
        assert!(fragment.contains("<span class=\"muted\">\u{D7}0.5</span>"));
        assert!(fragment.contains("<span class=\"votes\">\u{2713} \u{2717} \u{2713}</span>"));
        assert!(fragment.contains("<code>&quot;hello&quot;</code>"));
        assert!(fragment.contains("<li><strong>No baseline arm was run</strong>"));
        assert!(fragment.contains("<span class=\"muted num\">3 turns \u{B7} $0.13 \u{B7} 10:11:12 UTC</span>"));
        assert!(!fragment.contains("do not match values recomputed"));
        let document = wrap_document(&report, &fragment);
        assert!(document.starts_with("<!doctype html>\n<html lang=\"en\">\n<head>\n<meta charset=\"utf-8\">"));
        assert!(document.contains("<title>Eval report \u{2014} hello v1.2.0</title>"));
    }

    #[cfg(unix)]
    #[test]
    fn rendering_matches_the_reference_renderer() {
        fn boundary(text: &str, at: usize) -> usize {
            (0..=at.min(text.len())).rev().find(|index| text.is_char_boundary(*index)).unwrap_or(0)
        }
        let fixtures: Value = serde_json::from_str(include_str!("../../assets/plugin_eval/testdata/report_fixtures.json")).unwrap();
        let golden: Value = serde_json::from_str(include_str!("../../assets/plugin_eval/testdata/report_golden.json")).unwrap();
        for (name, fixture) in fixtures.as_object().unwrap() {
            let expected = &golden[name];
            let fragment = render_fragment(fixture);
            for (what, ours, theirs) in [
                ("title", title(fixture), expected["title"].as_str().unwrap().to_string()),
                ("fragment", fragment.clone(), expected["fragment"].as_str().unwrap().to_string()),
                ("document", wrap_document(fixture, &fragment), expected["document"].as_str().unwrap().replace("{fragment}", expected["fragment"].as_str().unwrap())),
            ] {
                if ours != theirs {
                    let at = ours.bytes().zip(theirs.bytes()).take_while(|(a, b)| a == b).count();
                    let from = boundary(&ours, at.saturating_sub(200));
                    panic!(
                        "{name} {what} differs at byte {at}\n--- ours ---\n{}\n--- reference ---\n{}",
                        &ours[from..boundary(&ours, at + 300)],
                        &theirs[boundary(&theirs, from)..boundary(&theirs, at + 300)]
                    );
                }
            }
        }
    }

    #[test]
    fn empty_result_says_so() {
        let fragment = render_fragment(&result(vec![]));
        assert!(fragment.contains("<p class=\"muted\">No cases in this result file.</p>"));
    }

    struct FakePublisher {
        gate: PublishGate,
        answer: Result<String, String>,
        calls: RefCell<Vec<PublishMeta>>,
    }

    impl ReportPublisher for FakePublisher {
        fn gate(&self) -> Result<PublishGate, String> {
            Ok(self.gate)
        }
        fn publish(&self, _fragment: &str, meta: &PublishMeta, _aborted: &AtomicBool) -> Result<Result<String, String>, String> {
            self.calls.borrow_mut().push(meta.clone());
            Ok(self.answer.clone())
        }
    }

    fn publisher(gate: PublishGate, answer: Result<&str, &str>) -> FakePublisher {
        FakePublisher { gate, answer: answer.map(str::to_string).map_err(str::to_string), calls: RefCell::new(Vec::new()) }
    }

    const PERSON: ReportEnv = ReportEnv { started_by_session: false, interview_session: false, publish_gate: true };

    fn finish_with(options: ReportOptions<'_>, dir: Option<&Path>, cwd: &Path, env: ReportEnv, fake: &FakePublisher) -> String {
        let aborted = AtomicBool::new(false);
        let report = result(vec![case(vec![run(1.0, None)], 1.0)]);
        let mut err = Vec::new();
        finish(
            ReportRequest { options, aborted: &aborted, result: &report, default_report_dir: dir, verify_default_report_dir: None, cwd, env, stderr: &mut err },
            fake,
        );
        String::from_utf8(err).unwrap()
    }

    #[test]
    fn default_run_writes_beside_results_and_publishes() {
        let temp = TempDir::new();
        let fake = publisher(PublishGate::Available, Ok("https://claude.ai/artifact/x"));
        let options = ReportOptions { publish: true, ..Default::default() };
        let err = finish_with(options, Some(temp.path()), temp.path(), PERSON, &fake);
        let target = temp.path().join("report.html");
        assert_eq!(
            err,
            format!(
                "Report: {}\nPublishing report to claude.ai (private to you)\u{2026}\nPublished: https://claude.ai/artifact/x \u{B7} keep local next time with --no-publish\n",
                target.display()
            )
        );
        assert!(std::fs::read_to_string(&target).unwrap().starts_with("<!doctype html>"));
        let calls = fake.calls.borrow();
        assert_eq!(calls[0].title, "Eval report \u{2014} hello v1.2.0");
        assert_eq!(calls[0].description, "claude plugin eval \u{2014} 1 case");
        assert_eq!(calls[0].icon, "test");
    }

    #[test]
    fn session_started_runs_keep_the_report_local() {
        let temp = TempDir::new();
        let fake = publisher(PublishGate::Available, Ok("u"));
        let env = ReportEnv { started_by_session: true, ..PERSON };
        let err = finish_with(ReportOptions { publish: true, ..Default::default() }, Some(temp.path()), temp.path(), env, &fake);
        assert!(err.ends_with("(kept local: this run appears to have been started by a Claude Code session rather than a person \u{2014} add --publish-report to publish it, where publishing is available)\n"));
        assert!(fake.calls.borrow().is_empty());
    }

    #[test]
    fn publish_report_explains_an_unavailable_service() {
        let temp = TempDir::new();
        let fake = publisher(PublishGate::NeedsApproval, Ok("u"));
        let err = finish_with(ReportOptions { publish: true, publish_report: true, ..Default::default() }, None, temp.path(), PERSON, &fake);
        assert_eq!(
            err,
            "Publishing is unavailable: your organization requires a person to approve each new artifact, and this command can't ask. Use --report <path> to write the report locally.\n"
        );
    }

    #[test]
    fn no_publish_writes_only_the_named_file_and_refuses_a_failed_publish_politely() {
        let temp = TempDir::new();
        let fake = publisher(PublishGate::Available, Err("deploy 500: oops"));
        let err = finish_with(ReportOptions { report: Some("out/r.html"), publish: false, ..Default::default() }, Some(temp.path()), temp.path(), PERSON, &fake);
        assert_eq!(err, format!("Report: {}\n", temp.path().join("out").join("r.html").display()));
        assert!(fake.calls.borrow().is_empty());
        let err = finish_with(ReportOptions { publish_report: true, publish: true, ..Default::default() }, None, temp.path(), PERSON, &fake);
        assert_eq!(err, "Publishing report to claude.ai (private to you)\u{2026}\nCouldn't publish the report (deploy 500: oops). Use --report <path> to write it locally.\n");
    }

    #[test]
    fn output_file_refuses_links_and_existing_files_when_exclusive() {
        let temp = TempDir::new();
        let file = temp.path().join("report.html");
        write_output_file(&file, b"one", true).unwrap();
        assert_eq!(write_output_file(&file, b"two", true).unwrap_err(), "report.html already exists; refusing to overwrite it");
        write_output_file(&file, b"2", false).unwrap();
        assert_eq!(std::fs::read_to_string(&file).unwrap(), "2");
        let link = temp.path().join("link.html");
        crate::platform::symlink(&file, &link).unwrap();
        assert_eq!(
            write_output_file(&link, b"x", false).unwrap_err(),
            "link.html is a symlink (or its path loops through symlinks); use a regular file at a plain path"
        );
        let hard = temp.path().join("hard.html");
        std::fs::hard_link(&file, &hard).unwrap();
        assert_eq!(write_output_file(&hard, b"x", false).unwrap_err(), "hard.html is hard-linked elsewhere (2 links); use a plain copy");
    }
}
