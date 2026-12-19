use std::sync::{Arc, atomic::{AtomicBool, Ordering}};
use tokio::sync::mpsc;

use crossterm::event::{KeyCode, KeyEvent, KeyModifiers};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use serde_json::{json, Value};

use super::{guide, head, wrap, App, MiscPanel, UiItem};
use crate::tui::dialog_guide::Escape;
use crate::tui::markdown::Theme;

#[derive(Clone, Copy, Debug)]
pub(in crate::tui) enum Scope { Session, Day, Week }

impl Scope {
    fn text(self) -> &'static str {
        match self {
            Self::Session => "this session only",
            Self::Day => "this session + this project’s other sessions from the last 24 hours",
            Self::Week => "this session + this project’s other sessions from the last 7 days",
        }
    }
}

pub(in crate::tui) enum Action { Stay, Cancel, Submit, Close { text: String, issue: Option<String> } }

enum Step { Description, Scope, Consent, Working, Success { id: String, path: Option<String>, warning: Option<String>, title: Option<String> }, Failure(String) }

enum Event {
    Saved { id: String, path: Option<String>, warning: Option<String>, title: Option<String> },
    Title(String),
    Failed(String),
    Cancelled,
}

pub(in crate::tui) struct Dialog {
    pub description: String,
    pub scope: Scope,
    pub bundle: bool,
    pub whole_transcript: bool,
    step: Step,
    cursor: usize,
    selection: usize,
    validation: bool,
    cancel: Arc<AtomicBool>,
    sender: mpsc::UnboundedSender<Event>,
    events: mpsc::UnboundedReceiver<Event>,
}

impl Dialog {
    pub fn new(description: &str, bundle: bool, whole_transcript: bool) -> Self {
        let description = if description.trim() == "public" { "" } else { description };
        let (sender, events) = mpsc::unbounded_channel();
        Self { description: description.to_string(), scope: Scope::Session, bundle, whole_transcript, step: Step::Description, cursor: description.len(), selection: 0, validation: false, cancel: Arc::new(AtomicBool::new(false)), sender, events }
    }

    pub fn key(&mut self, key: KeyEvent) -> Action {
        match &self.step {
            Step::Success { id, path, warning, title } => match key.code {
                KeyCode::Up | KeyCode::Down if title.is_some() => self.selection = 1 - self.selection,
                KeyCode::Enter | KeyCode::Esc => {
                    let issue = title.as_deref().filter(|_| key.code == KeyCode::Enter && self.selection == 1).map(|title| issue_url(id, title, &self.description));
                    let text = match (path, warning) {
                        (Some(path), Some(warning)) => format!("Feedback bundle saved to `{path}`. {warning}"),
                        (Some(path), None) => format!("Feedback bundle saved to `{path}`"),
                        (None, _) => "Feedback / bug report submitted".into(),
                    };
                    return Action::Close { text, issue };
                }
                _ => {}
            },
            Step::Working => if key.code == KeyCode::Esc { return Action::Cancel; },
            Step::Failure(_) => match key.code {
                KeyCode::Esc => return Action::Cancel,
                KeyCode::Enter => { self.step = Step::Description; self.validation = false; }
                _ => {}
            },
            Step::Description => match key.code {
                KeyCode::Esc => return Action::Cancel,
                KeyCode::Enter if key.modifiers.contains(KeyModifiers::SHIFT) => { self.description.insert(self.cursor, '\n'); self.cursor += 1; }
                KeyCode::Enter => {
                    if self.description.trim().is_empty() { self.validation = true; }
                    else { self.step = Step::Scope; self.selection = 0; self.validation = false; }
                }
                KeyCode::Char(ch) if !key.modifiers.intersects(KeyModifiers::CONTROL | KeyModifiers::ALT) => {
                    self.description.insert(self.cursor, ch); self.cursor += ch.len_utf8(); self.validation = false;
                }
                KeyCode::Backspace if self.cursor > 0 => {
                    let prev = self.description[..self.cursor].char_indices().next_back().unwrap().0;
                    self.description.drain(prev..self.cursor); self.cursor = prev;
                }
                KeyCode::Delete if self.cursor < self.description.len() => { let next = self.cursor + self.description[self.cursor..].chars().next().unwrap().len_utf8(); self.description.drain(self.cursor..next); }
                KeyCode::Left if self.cursor > 0 => self.cursor = self.description[..self.cursor].char_indices().next_back().unwrap().0,
                KeyCode::Right if self.cursor < self.description.len() => self.cursor += self.description[self.cursor..].chars().next().unwrap().len_utf8(),
                _ => {}
            },
            Step::Scope => match key.code {
                KeyCode::Esc => return Action::Cancel,
                KeyCode::Left => { self.step = Step::Description; self.cursor = self.description.len(); }
                KeyCode::Up => self.selection = (self.selection + 2) % 3,
                KeyCode::Down => self.selection = (self.selection + 1) % 3,
                KeyCode::Char(ch @ '1'..='3') => { self.selection = ch as usize - '1' as usize; self.choose_scope(); }
                KeyCode::Enter => self.choose_scope(),
                _ => {}
            },
            Step::Consent => match key.code {
                KeyCode::Esc => return Action::Cancel,
                KeyCode::Left => { self.step = Step::Scope; self.selection = match self.scope { Scope::Session => 0, Scope::Day => 1, Scope::Week => 2 }; }
                KeyCode::Up | KeyCode::Down => self.selection = 1 - self.selection,
                KeyCode::Enter if self.selection == 0 => { self.step = Step::Description; self.cursor = self.description.len(); }
                KeyCode::Enter => { self.step = Step::Working; return Action::Submit; }
                _ => {}
            },
        }
        Action::Stay
    }

    fn choose_scope(&mut self) {
        self.scope = match self.selection { 1 => Scope::Day, 2 => Scope::Week, _ => Scope::Session };
        self.selection = 0;
        self.step = Step::Consent;
    }

    pub fn success(&mut self, id: String, path: Option<String>, warning: Option<String>, title: Option<String>) {
        self.selection = 0;
        self.step = Step::Success { id, path, warning, title };
    }
    pub fn failure(&mut self, text: String) { self.step = Step::Failure(text); }

    pub fn lines(&self, width: usize, theme: &Theme) -> Vec<Line<'static>> {
        let accent = theme.suggestion;
        let mut out = head(width, "Submit feedback / bug report", accent);
        out.push(Line::default());
        match &self.step {
            Step::Description => {
                out.push(Line::from("  Describe the issue"));
                out.push(Line::from(vec![Span::raw(format!("  > {}", &self.description[..self.cursor])), Span::styled(" ", Style::default().add_modifier(Modifier::REVERSED)), Span::raw(self.description[self.cursor..].to_string())]));
                if self.validation { out.push(Line::from(Span::styled("  Describe the issue first.", Style::default().fg(theme.error)))); }
                out.push(Line::default()); out.push(guide("Enter to continue · Esc to cancel", Escape::Cancel, theme));
            }
            Step::Scope => {
                out.push(Line::from("  How much session history should we include?")); out.push(Line::default());
                for (i, text) in ["This session only", "This session + the last 24 hours", "This session + the last 7 days"].into_iter().enumerate() {
                    let focus = i == self.selection;
                    let mut row = Line::from(vec![Span::raw("  "), Span::styled(if focus { "❯ " } else { "  " }, Style::default().fg(accent)), Span::styled(format!("{}. {text}", i + 1), if focus { Style::default().fg(accent) } else { Style::default() })]);
                    // The scope list shows its indexes, so its digit picks the row.
                    tag(&mut row, "feedback-scope", vec![KeyEvent::new(KeyCode::Char(char::from(b'1' + i as u8)), KeyModifiers::NONE)], width);
                    out.push(row);
                }
                out.push(Line::default()); out.push(guide("Enter to confirm · Esc to cancel", Escape::Cancel, theme));
            }
            Step::Consent => {
                out.push(Line::from(if self.bundle { "  An archive will be saved to disk containing:" } else { "  This report will include:" }));
                // `r.terminal` is `null` outside a known terminal, which React draws as nothing.
                let environment = format!("{}, {}, v{}", crate::platform::node_platform(), crate::tips::terminal().unwrap_or_default(), crate::config::VERSION);
                let details = [
                    ("- Your feedback / bug description:", self.description.as_str()),
                    ("- Environment info:", environment.as_str()),
                    ("- Session transcript:", self.scope.text()),
                    ("- Recent error messages:", "up to the last 100 since you launched Claude Code (may include file paths)"),
                ];
                let dim = theme.dim_style();
                for (label, value) in details {
                    let label = format!("{label} ");
                    for (index, row) in wrap(&format!("{label}{value}"), width.saturating_sub(4).max(1)).into_iter().enumerate() {
                        let line = match row.strip_prefix(label.as_str()) {
                            Some(rest) if index == 0 => vec![Span::raw("    "), Span::raw(label.clone()), Span::styled(rest.to_string(), dim)],
                            _ => vec![Span::raw("    "), Span::styled(row, dim)],
                        };
                        out.push(Line::from(line));
                    }
                }
                out.push(Line::default());
                let footer = if self.bundle { "  Nothing leaves this machine until you send the bundle file. Secrets (API keys, tokens, credentials) are redacted before writing." } else { "  We may use these to debug related issues and improve Claude Code." };
                for row in wrap(footer.trim_start(), width.saturating_sub(2).max(1)) { out.push(Line::from(vec![Span::raw("  "), Span::styled(row, dim)])); }
                out.push(Line::default());
                let choices = ["No, edit the report", if self.bundle { "Yes, save it" } else { "Yes, send it" }];
                self.choices(&mut out, "feedback-consent", &choices, width, accent);
                out.push(Line::default()); out.push(guide("← to go back · Enter to confirm · Esc to cancel", Escape::Cancel, theme));
            }
            Step::Working => out.push(Line::from(if self.bundle { "  Saving bundle…" } else { "  Submitting report…" })),
            Step::Failure(error) => { out.push(Line::from(format!("  {error}"))); out.push(Line::default()); out.push(guide("Edit and press Enter to retry, or Esc to cancel", Escape::Cancel, theme)); }
            Step::Success { id, path, warning, title } => {
                // `st` with `status: "success"`: the tick in its two-column slot, then the line, both `success`.
                let success = Style::default().fg(theme.success);
                let dim = theme.dim_style();
                out.push(Line::from(vec![Span::raw("  "), Span::styled("\u{2714} ", success), Span::styled(if path.is_some() { "Feedback bundle saved" } else { "Feedback sent" }, success)]));
                out.push(Line::default());
                if let Some(path) = path { out.push(Line::from(vec![Span::raw("  Bundle: "), Span::styled(path.clone(), dim)])); }
                out.push(Line::from(vec![Span::raw("  Reference ID: "), Span::styled(id.clone(), dim)]));
                if let Some(warning) = warning {
                    out.push(Line::default());
                    for row in wrap(warning, width.saturating_sub(2).max(1)) { out.push(Line::from(format!("  {row}"))); }
                }
                out.push(Line::default());
                let message = if path.is_some() { "Send this file to your Anthropic account representative or attach it to your support request." } else { "If you're working with Anthropic support, include the ID above." };
                for row in wrap(message, width.saturating_sub(2).max(1)) { out.push(Line::from(format!("  {row}"))); }
                out.push(Line::default());
                let choices: &[&str] = if title.is_some() { &["Close", "Open a GitHub issue"] } else { &["Close"] };
                self.choices(&mut out, "feedback-done", choices, width, accent);
            }
        }
        out
    }

    fn choices(&self, out: &mut Vec<Line<'static>>, menu: &'static str, choices: &[&str], width: usize, accent: ratatui::style::Color) {
        for (i, text) in choices.iter().enumerate() {
            let focus = i == self.selection;
            let mut row = Line::from(vec![Span::raw("  "), Span::styled(if focus { "❯ " } else { "  " }, Style::default().fg(accent)), Span::styled(text.to_string(), if focus { Style::default().fg(accent) } else { Style::default() })]);
            let mut keys = crate::tui::hit::tab_steps(KeyCode::Down, self.selection, i, choices.len());
            keys.push(KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE));
            tag(&mut row, menu, keys, width);
            out.push(row);
        }
    }
}

fn tag(row: &mut Line<'static>, menu: &'static str, keys: Vec<KeyEvent>, width: usize) {
    crate::tui::hit::tag_rows(std::slice::from_mut(row), &crate::tui::hit::Target::option(menu, keys), 2, width.saturating_sub(2));
}

const ISSUES: &str = "https://github.com/anthropics/claude-code/issues";
const LINK_LIMIT: usize = 7250;
const TITLE_LIMIT: usize = 200;

fn head_units(units: &[u16], limit: usize) -> &[u16] {
    if units.len() <= limit {
        return units;
    }
    let cut = &units[..limit];
    if cut.last().is_some_and(|unit| (0xD800..=0xDBFF).contains(unit)) { &cut[..limit - 1] } else { cut }
}

fn fallback_title(description: &str) -> String {
    let line = description.split('\n').next().unwrap_or_default();
    let units: Vec<u16> = line.encode_utf16().collect();
    if units.len() <= 60 && units.len() > 5 {
        return line.to_string();
    }
    let mut cut = head_units(&units, 60);
    let mut title = if units.len() > 60 {
        if let Some(space) = cut.iter().rposition(|unit| *unit == u16::from(b' ')).filter(|space| *space > 30) {
            cut = &cut[..space];
        }
        String::from_utf16_lossy(cut) + "..."
    } else {
        String::from_utf16_lossy(cut)
    };
    if title.encode_utf16().count() < 10 {
        title = "Bug Report".into();
    }
    title
}

fn refused(title: &str) -> bool {
    let title = title.trim().to_lowercase();
    title.is_empty()
        || ["i can't", "i can’t", "i cannot", "i'm unable", "i’m unable", "i am unable", "i'm sorry", "i’m sorry", "i am sorry", "i apologize", "sorry,"]
            .iter()
            .any(|lead| title.starts_with(lead))
}

fn issue_url(feedback_id: &str, title: &str, description: &str) -> String {
    let encode = crate::claudeai_plugins::uri_component;
    let title: Vec<u16> = crate::redact_secrets::redact_str(title).encode_utf16().collect();
    let title = String::from_utf16_lossy(head_units(&title, TITLE_LIMIT));
    let description = crate::redact_secrets::redact_str(description);
    let base = format!("{ISSUES}/new?title={}&labels=user-reported,bug&body=", encode(&title));
    let lead = encode("**Bug Description**\n");
    let code_mode = if crate::code_mode::active() { format!("- {}: on\n", crate::code_mode::text::TITLE) } else { String::new() };
    let environment = encode(&format!(
        "\n\n**Environment Info**\n- Platform: {}\n- Terminal: {}\n- Version: {}\n{code_mode}- Feedback ID: {feedback_id}\n",
        crate::platform::node_platform(),
        crate::tips::terminal().as_deref().unwrap_or("null"),
        crate::config::VERSION,
    ));
    let mut body = encode(&description);
    let room = LINK_LIMIT as isize - (base.len() + lead.len() + environment.len()) as isize;
    if body.len() as isize > room {
        let note = encode("\u{2026}\n\n**Note:** The description was shortened to fit GitHub's link length limit. The full description was sent to Anthropic with the feedback report; its Feedback ID is below.");
        let budget = room - note.len() as isize - 50;
        body.clear();
        for ch in description.chars() {
            let piece = encode(ch.encode_utf8(&mut [0; 4]));
            if (body.len() + piece.len()) as isize > budget {
                break;
            }
            body.push_str(&piece);
        }
        body.push_str(&note);
    }
    base + &lead + &body + &environment
}

const TITLE_PROMPT: [&str; 12] = [
    "Generate a concise, technical issue title (max 80 chars) for a public GitHub issue based on this bug report for Claude Code.",
    "Claude Code is an agentic coding CLI based on the Anthropic API.",
    "The title should:",
    "- Include the type of issue [Bug] or [Feature Request] as the first thing in the title",
    "- Be concise, specific and descriptive of the actual problem",
    "- Use technical terminology appropriate for a software issue",
    "- For error messages, extract the key error (e.g., \"Missing Tool Result Block\" rather than the full message)",
    "- Be direct and clear for developers to understand the problem",
    "- If you cannot determine a clear issue, use \"Bug Report: [brief description]\"",
    "- Any LLM API errors are from the Anthropic API, not from any other model provider",
    "Your response will be directly used as the title of the Github issue, and as such should not contain any other commentary or explaination",
    "Examples of good titles include: \"[Bug] Auto-Compact triggers to soon\", \"[Bug] Anthropic API Error: Missing Tool Result Block\", \"[Bug] Error: Invalid Model Name for Opus\"",
];

async fn issue_title(rt: &crate::tools::Runtime, description: &str) -> String {
    if !crate::privacy::background() { return fallback_title(description); }
    let api = &rt.api;
    let model = crate::plugin_eval::graders::small_fast_model();
    let Ok(scope) = api.request_scope() else { return fallback_title(description) };
    let mut system = vec![
        json!({"type": "text", "text": crate::prompt::billing_header(&crate::prompt::billing_fingerprint(description), api.entrypoint())}),
        json!({"type": "text", "text": "You are Claude Code, Anthropic's official CLI for Claude."}),
    ];
    system.extend(TITLE_PROMPT.iter().map(|line| json!({"type": "text", "text": line})));
    let mut body = json!({
        "model": model,
        "messages": [{"role": "user", "content": [{"type": "text", "text": description}]}],
        "system": system,
        "tools": [],
        "metadata": {"user_id": json!({
            "device_id": crate::config::machine_id(),
            "account_uuid": api.account_uuid(),
            "session_id": scope.session_id(),
        }).to_string()},
        "max_tokens": crate::config::max_output_tokens(&model),
        "stream": true,
    });
    if !crate::model::rejects_disabled_thinking(&model) {
        body["thinking"] = json!({"type": "disabled"});
    }
    match api.side_query(&body, &api.helper_betas(&model), api.is_bearer(), None, Some(&scope)).await {
        Ok(reply) if !refused(&reply.text) => reply.text,
        _ => fallback_title(description),
    }
}

fn issue_offered() -> bool {
    crate::config::growthbook_feature("tengu_amber_lynx") != Some(Value::Bool(true))
}

pub(super) fn key(app: &mut App, key: KeyEvent) {
    let Some(MiscPanel::Feedback(dialog)) = app.misc_panel.as_mut() else { return };
    let was_working = matches!(dialog.step, Step::Working);
    let bundle = dialog.bundle;
    match dialog.key(key) {
        Action::Stay => {}
        Action::Cancel => {
            dialog.cancel.store(true, Ordering::Relaxed);
            app.misc_panel = None;
            let text = if was_working && !bundle {
                "Stopped sending the report · Anthropic may already have it"
            } else {
                "Feedback cancelled"
            };
            app.push_system(text.to_string());
        }
        Action::Close { text, issue } => {
            app.misc_panel = None;
            app.items.push(UiItem::CommandResult(text));
            if let Some(url) = issue {
                tokio::spawn(async move { let _ = crate::platform::opener::open_url_async(&url).await; });
            }
        }
        Action::Submit => {
            let input = crate::feedback::report::ReportInput {
                description: dialog.description.clone(),
                scope: match dialog.scope {
                    Scope::Session => crate::feedback::report::Scope::Session,
                    Scope::Day => crate::feedback::report::Scope::Day,
                    Scope::Week => crate::feedback::report::Scope::Week,
                },
                surface: "cli".to_string(),
                survey: None,
                whole_transcript: dialog.whole_transcript,
                exclude_third_party: !bundle,
            };
            let rt = app.rt.clone();
            let messages = app.messages.clone();
            let sender = dialog.sender.clone();
            let cancel = dialog.cancel.clone();
            tokio::spawn(async move {
                let event = if bundle {
                    if let crate::feedback::gate::Mode::Disabled { reason } = crate::feedback::gate::select("/feedback") {
                        if !crate::feedback::gate::local_save_allowed() {
                            let _ = sender.send(Event::Failed(reason));
                            return;
                        }
                    }
                    match crate::feedback::report::build_with_messages(&rt, &input, &messages) {
                        Ok(report) => match crate::feedback::report::write_bundle(&report, &crate::config::config_dir(), &cancel).await {
                            Ok(result) => {
                                use crate::feedback::report::BundleWarning;
                                let warning = result.warnings.first().map(|warning| match warning {
                                    BundleWarning::TranscriptMissing => "This session has no transcript on disk, so the bundle has the report only.",
                                    BundleWarning::TranscriptIncomplete => "The session transcript couldn't be read in full, so the bundle is missing some or all of it.",
                                    BundleWarning::TranscriptOverZipLimit => "The session transcript is too large for one archive, so the bundle has only the start of it.",
                                }.to_string());
                                Event::Saved { id: result.bundle_id, path: Some(result.path.display().to_string()), warning, title: None }
                            }
                            Err(error) => Event::Failed(format!("Couldn't save the feedback bundle to disk: {error}")),
                        },
                        Err(error) => Event::Failed(format!("Couldn't save the feedback bundle to disk: {error}")),
                    }
                } else {
                    use crate::feedback::send::SendOutcome;
                    match crate::feedback::send::post_with_messages(&rt, &input, &messages, &cancel).await {
                        SendOutcome::Sent { feedback_id } if issue_offered() => {
                            let _ = sender.send(Event::Saved { id: feedback_id, path: None, warning: None, title: Some(fallback_title(&input.description)) });
                            tokio::select! {
                                title = issue_title(&rt, &input.description) => { let _ = sender.send(Event::Title(title)); }
                                () = sender.closed() => {}
                            }
                            return;
                        }
                        SendOutcome::Sent { feedback_id } => Event::Saved { id: feedback_id, path: None, warning: None, title: None },
                        SendOutcome::NotSignedIn => Event::Failed("Couldn't send feedback: not signed in. Run /login, then retry.".into()),
                        SendOutcome::PolicyDisabled => Event::Failed("Feedback is disabled by your organization's policy.".into()),
                        SendOutcome::Cancelled => Event::Cancelled,
                        SendOutcome::Failed(detail) => Event::Failed(format!("Couldn't send feedback{}. If it keeps failing, you can file at https://github.com/anthropics/claude-code/issues instead.", detail.map(|s| format!(": {s}")).unwrap_or_default())),
                    }
                };
                let _ = sender.send(event);
            });
        }
    }
    app.repin();
}

pub(super) fn service(app: &mut App) {
    let Some(MiscPanel::Feedback(dialog)) = app.misc_panel.as_mut() else { return };
    let Ok(event) = dialog.events.try_recv() else { return };
    match event {
        Event::Saved { id, path, warning, title } => dialog.success(id, path, warning, title),
        Event::Title(generated) => if let Step::Success { title: Some(title), .. } = &mut dialog.step { *title = generated; },
        Event::Failed(error) => dialog.failure(error),
        Event::Cancelled => {
            app.misc_panel = None;
            app.push_system("Feedback cancelled".to_string());
        }
    }
    app.repin();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_argument_opens_the_form_with_it_as_the_description() {
        let dialog = Dialog::new("the diff pane is stale", false, false);
        assert_eq!(dialog.description, "the diff pane is stale");
        assert_eq!(dialog.cursor, "the diff pane is stale".len());
        assert!(matches!(dialog.step, Step::Description));
        let dialog = Dialog::new(" public ", true, false);
        assert_eq!(dialog.description, "");
        assert_eq!(dialog.cursor, 0);
    }

    fn press(dialog: &mut Dialog, code: KeyCode) -> Action {
        dialog.key(KeyEvent::new(code, KeyModifiers::NONE))
    }

    #[test]
    fn a_sent_report_offers_the_issue_and_a_bundle_only_closes() {
        let mut dialog = Dialog::new("the diff pane is stale", false, false);
        dialog.success("fb-1".into(), None, None, Some("[Bug] Diff pane is stale".into()));
        assert!(matches!(press(&mut dialog, KeyCode::Down), Action::Stay));
        let Action::Close { text, issue: Some(url) } = press(&mut dialog, KeyCode::Enter) else { panic!("the issue choice opens the issue") };
        assert_eq!(text, "Feedback / bug report submitted");
        assert!(url.starts_with("https://github.com/anthropics/claude-code/issues/new?title=%5BBug%5D%20Diff%20pane%20is%20stale&labels=user-reported,bug&body=**Bug%20Description**%0Athe%20diff%20pane%20is%20stale%0A%0A**Environment%20Info**%0A-%20Platform%3A%20"), "{url}");
        assert!(url.ends_with("-%20Feedback%20ID%3A%20fb-1%0A"), "{url}");

        let mut dialog = Dialog::new("broken", true, false);
        dialog.success("b-1".into(), Some("/tmp/b.zip".into()), Some("This session has no transcript on disk, so the bundle has the report only.".into()), None);
        assert!(matches!(press(&mut dialog, KeyCode::Down), Action::Stay));
        let Action::Close { text, issue: None } = press(&mut dialog, KeyCode::Enter) else { panic!("a bundle only closes") };
        assert_eq!(text, "Feedback bundle saved to `/tmp/b.zip`. This session has no transcript on disk, so the bundle has the report only.");
    }

    #[test]
    fn the_fallback_title_is_the_first_line_cut_to_sixty_units() {
        assert_eq!(fallback_title("diff pane is stale\nmore detail"), "diff pane is stale");
        assert_eq!(fallback_title("crash"), "Bug Report");
        let long = "the diff pane keeps showing the previous turn's changes after a rewind of the session";
        assert_eq!(fallback_title(long), "the diff pane keeps showing the previous turn's changes...");
        assert_eq!(fallback_title(&"x".repeat(70)), format!("{}...", "x".repeat(60)));
        assert!(refused("  I’m sorry, I can't help") && refused("") && !refused("[Bug] Diff pane is stale"));
    }

    #[test]
    fn a_long_issue_link_cuts_the_description_and_says_so() {
        let kept_title = "ab ".repeat(66) + "a";
        let url = issue_url("fb-2", &format!("{kept_title}\u{1F600}"), &"\u{e9}".repeat(3000));
        assert!(url.contains(&format!("title={}&labels", crate::claudeai_plugins::uri_component(&kept_title))), "{url}");
        assert!(url.len() <= LINK_LIMIT - 50, "{}", url.len());
        let body = url.split("body=**Bug%20Description**%0A").nth(1).unwrap();
        let (kept, rest) = body.split_once("%E2%80%A6%0A%0A**Note%3A**%20The%20description%20was%20shortened").expect("the note");
        assert!(!kept.is_empty() && kept.len() % 6 == 0 && kept.split("%C3%A9").all(str::is_empty), "{kept}");
        assert!(rest.ends_with("-%20Feedback%20ID%3A%20fb-2%0A"));
    }

    #[test]
    fn a_click_on_the_issue_row_opens_the_issue() {
        use ratatui::buffer::Buffer;
        use ratatui::layout::Rect;
        use ratatui::widgets::{Paragraph, Widget};
        let theme = Theme::for_name("dark");
        let mut dialog = Dialog::new("the diff pane is stale", false, false);
        dialog.success("fb-3".into(), None, None, Some("Diff pane is stale".into()));
        crate::tui::hit::begin(true);
        let lines = dialog.lines(60, &theme);
        let row = lines.iter().position(|line| line.to_string().contains("Open a GitHub issue")).expect("issue row") as u16;
        let mut buffer = Buffer::empty(Rect::new(0, 0, 60, lines.len() as u16));
        Paragraph::new(lines).render(buffer.area, &mut buffer);
        crate::tui::hit::finish(&mut buffer, &theme, false);
        std::thread::sleep(std::time::Duration::from_millis(310));
        assert_eq!(crate::tui::hit::click(0, row, false), crate::tui::hit::Click::Missed, "the padding is not the row");
        let crate::tui::hit::Click::Act(action) = crate::tui::hit::click(40, row, false) else { panic!("the row takes the click") };
        let mut outcome = Action::Stay;
        for key in action.keys() {
            outcome = dialog.key(key);
        }
        assert!(matches!(outcome, Action::Close { issue: Some(url), .. } if url.contains("title=Diff%20pane%20is%20stale&")));
    }
}
