use anyhow::Result;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::backend::CrosstermBackend;
use ratatui::buffer::Buffer;
use ratatui::layout::Rect;
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::Paragraph;
use ratatui::{Frame, Terminal};
use serde::Deserialize;
use std::io::IsTerminal;
use std::path::Path;
use std::time::{Duration, Instant};
use tokio::sync::mpsc::{unbounded_channel, UnboundedReceiver, UnboundedSender};
use bun_width::{CharWidth, StringWidth};

use crate::config;

pub(crate) mod added_folders;
pub(crate) mod aws_http;
pub use external_includes::ExternalIncludesGate;
pub(crate) mod provider;
mod external_includes;
mod terminal_step;
pub(crate) mod trust;
mod truecolor;
mod welcome;

use provider::{Probe, Reason, Verified, TIER_LABELS};

static ONBOARDING_ACTIVE: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ONBOARDING_DISCONNECTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ONBOARDING_EXITING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

static ONBOARDING_SHOWN: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

pub(crate) fn onboarding_shown() -> bool {
    ONBOARDING_SHOWN.load(std::sync::atomic::Ordering::SeqCst)
}

const POWERUP_BODY: &str = "Quick lessons on the things power users do \u{2014} plan mode, undo, subagents, memory. About 5 minutes. Come back any time with /powerup.";

fn powerup_env() -> Option<String> {
    config::launch_env("CLAUDE_CODE_POWERUP_ONBOARDING")
}

pub(crate) fn powerup_arm() -> String {
    if let Some(value) = powerup_env().filter(|value| matches!(value.as_str(), "banner" | "step")) {
        return value;
    }
    match config::growthbook_feature("tengu_birch_lantern") {
        Some(serde_json::Value::String(arm)) => arm,
        _ => "off".into(),
    }
}

pub(crate) fn powerup_banner() -> Option<&'static str> {
    (ONBOARDING_SHOWN.load(std::sync::atomic::Ordering::SeqCst) && powerup_arm() == "banner").then_some(POWERUP_BANNER)
}

const POWERUP_BANNER: &str = "New here? Type /powerup for a 5-minute tour \u{2014} modes, undo, @-mentions, and how to teach Claude your rules.";

#[cfg(unix)]
enum OnboardingInput {
    Stdin,
    Output(libc::c_int),
    Tty(std::fs::File),
}

#[cfg(unix)]
static ONBOARDING_INPUT: std::sync::Mutex<Option<OnboardingInput>> =
    std::sync::Mutex::new(None);

#[cfg(unix)]
pub(crate) fn terminal_disconnected() -> bool {
    use std::os::fd::AsRawFd;
    let input = ONBOARDING_INPUT.lock().unwrap_or_else(|e| e.into_inner());
    let input_fd = match input.as_ref() {
        Some(OnboardingInput::Stdin) => libc::STDIN_FILENO,
        Some(OnboardingInput::Output(fd)) => *fd,
        Some(OnboardingInput::Tty(file)) => file.as_raw_fd(),
        None => return false,
    };
    crate::platform::hung_up(input_fd)
}

#[cfg(not(unix))]
pub(crate) fn terminal_disconnected() -> bool {
    false
}

pub(crate) fn disconnected_during_onboarding() -> bool {
    ONBOARDING_DISCONNECTED.load(std::sync::atomic::Ordering::SeqCst)
        || (ONBOARDING_ACTIVE.load(std::sync::atomic::Ordering::SeqCst) && terminal_disconnected())
        || ONBOARDING_DISCONNECTED.load(std::sync::atomic::Ordering::SeqCst)
}

#[derive(Debug)]
pub(crate) struct TerminalDisconnected;

impl std::fmt::Display for TerminalDisconnected {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("onboarding terminal disconnected")
    }
}

impl std::error::Error for TerminalDisconnected {}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AgentsTrust {
    Skip,
    Trusted,
    Ask,
}

pub(crate) fn agents_trust_decision(cwd: &Path) -> AgentsTrust {
    // Demo mode asks like any other start; only CLAUBBIT never does.
    if crate::demo_mode::claubbit() {
        AgentsTrust::Skip
    } else if config::project_trusted(cwd) && !config::startup_backstop_due(cwd) {
        AgentsTrust::Trusted
    } else {
        AgentsTrust::Ask
    }
}

pub(crate) async fn ensure_agents_workspace_trust() -> Result<()> {
    use crossterm::event::{DisableBracketedPaste, DisableFocusChange, EnableBracketedPaste, EnableFocusChange};
    let cwd = std::env::current_dir()?;
    config::gate_launch_folder(&cwd);
    if agents_trust_decision(&cwd) != AgentsTrust::Ask {
        return Ok(());
    }
    config::quiet_trust_notices();
    let mut wizard = Wizard::agents_trust(&cwd);
    let _block = crate::bg_rv::StartupDialogBlock::mark();
    crossterm::terminal::enable_raw_mode()?;
    let _ = crossterm::execute!(std::io::stdout(), EnableBracketedPaste, crossterm::style::Print("\x1b[?2031h"), EnableFocusChange);
    let mut onboarding_terminal = OnboardingTerminal::new()?;
    let outcome = wizard.run(onboarding_terminal.terminal()).await;
    drop(onboarding_terminal);
    let leaving = outcome.as_ref().map_or(true, |outcome| outcome.quit);
    if leaving && !disconnected_during_onboarding() {
        let _ = crate::tui::write_exit_teardown(false, true, true);
    } else {
        let _ = crossterm::execute!(std::io::stdout(), DisableFocusChange, crossterm::style::Print("\x1b[?2031l"), DisableBracketedPaste);
    }
    let _ = crossterm::terminal::disable_raw_mode();
    if outcome?.quit {
        return Err(TerminalDisconnected.into());
    }
    Ok(())
}

pub(crate) struct OnboardingWriter {
    inner: crate::ansi::AnsiStdout,
    muted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

static PENDING_SCROLL: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
static PENDING_CLEAR: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(0);
static PENDING_SHRINK: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

impl OnboardingWriter {
    fn apply_requests(&mut self) -> std::io::Result<()> {
        let clear = PENDING_CLEAR.swap(0, std::sync::atomic::Ordering::Relaxed);
        let request = PENDING_SCROLL.swap(0, std::sync::atomic::Ordering::Relaxed);
        let shrink = PENDING_SHRINK.swap(0, std::sync::atomic::Ordering::Relaxed);
        if self.muted.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        if clear != 0 {
            self.inner.clear_rows(clear)?;
        }
        if request != 0 {
            self.inner.scroll_up((request >> 16) as u16, request as u16)?;
        }
        if shrink != 0 {
            self.inner.erase_rows_up((shrink >> 16) as u16, shrink as u16)?;
        }
        Ok(())
    }
}

impl OnboardingWriter {
    fn erase_rows_below(&mut self, from: u16, rows: u16) -> std::io::Result<()> {
        self.apply_requests()?;
        if self.muted.load(std::sync::atomic::Ordering::Relaxed) {
            return Ok(());
        }
        self.inner.erase_rows_below(from, rows)
    }
}

impl std::io::Write for OnboardingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.muted.load(std::sync::atomic::Ordering::Relaxed) {
            Ok(buf.len())
        } else {
            self.apply_requests()?;
            std::io::Write::write(&mut self.inner, buf)
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        if self.muted.load(std::sync::atomic::Ordering::Relaxed) {
            Ok(())
        } else {
            self.apply_requests()?;
            std::io::Write::flush(&mut self.inner)
        }
    }
}

fn scrolled(screen: &Buffer, area: Rect, rows: u16) -> Buffer {
    let mut out = Buffer::empty(area);
    if screen.area != area {
        return out;
    }
    let width = area.width as usize;
    let kept = (area.height.saturating_sub(rows) as usize) * width;
    let from = (rows as usize * width).min(screen.content.len());
    out.content[..kept].clone_from_slice(&screen.content[from..from + kept]);
    out
}

fn parked_cursor(screen: &Buffer, rows: u16) -> ratatui::layout::Position {
    let width = screen.area.width.max(1) as usize;
    let at = |index: usize| ratatui::layout::Position::new((index % width) as u16, (index / width) as u16);
    let cells = &screen.content;
    cells
        .iter()
        .position(|cell| cell.modifier.contains(Modifier::REVERSED))
        .or_else(|| cells.iter().position(|cell| cell.symbol() == "❯"))
        .map_or(ratatui::layout::Position::new(0, rows), at)
}

pub(crate) struct OnboardingTerminal {
    terminal: Terminal<CrosstermBackend<OnboardingWriter>>,
    muted: std::sync::Arc<std::sync::atomic::AtomicBool>,
}

impl OnboardingTerminal {
    pub(crate) fn new() -> Result<Self> {
        Self::with_links(crate::ansi::links_supported())
    }

    pub(crate) fn with_links(links: bool) -> Result<Self> {
        let muted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let inner = crate::ansi::AnsiStdout::inline(links);
        let writer = OnboardingWriter { inner, muted: muted.clone() };
        let terminal = Terminal::new(CrosstermBackend::new(writer))?;
        #[cfg(unix)]
        {
            let input = if std::io::stdin().is_terminal() {
                OnboardingInput::Stdin
            } else {
                // A retained /dev/tty descriptor reports POLLNVAL even while
                // connected on Darwin. Use a standard stream only when it
                // belongs to this process's controlling-terminal session.
                let session = unsafe { libc::getsid(0) };
                let output = [libc::STDOUT_FILENO, libc::STDERR_FILENO]
                    .into_iter()
                    .find(|&fd| session > 0 && unsafe { libc::tcgetsid(fd) } == session);
                match output {
                    Some(fd) => OnboardingInput::Output(fd),
                    None => OnboardingInput::Tty(std::fs::OpenOptions::new().read(true).write(true).open("/dev/tty")?),
                }
            };
            *ONBOARDING_INPUT.lock().unwrap_or_else(|e| e.into_inner()) = Some(input);
        }
        ONBOARDING_DISCONNECTED.store(false, std::sync::atomic::Ordering::SeqCst);
        ONBOARDING_ACTIVE.store(true, std::sync::atomic::Ordering::SeqCst);
        Ok(Self { terminal, muted })
    }

    pub(crate) fn terminal(&mut self) -> &mut Terminal<CrosstermBackend<OnboardingWriter>> {
        &mut self.terminal
    }
}

impl Drop for OnboardingTerminal {
    fn drop(&mut self) {
        if terminal_disconnected() {
            ONBOARDING_DISCONNECTED.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        if ONBOARDING_EXITING.swap(false, std::sync::atomic::Ordering::SeqCst) {
            self.muted.store(true, std::sync::atomic::Ordering::Relaxed);
        } else if self.terminal.show_cursor().is_err() && terminal_disconnected() {
            ONBOARDING_DISCONNECTED.store(true, std::sync::atomic::Ordering::SeqCst);
            // Don't retry cursor restoration on the disconnected terminal in Drop.
            self.muted.store(true, std::sync::atomic::Ordering::Relaxed);
            let _ = self.terminal.show_cursor();
        }
        ONBOARDING_ACTIVE.store(false, std::sync::atomic::Ordering::SeqCst);
        #[cfg(unix)]
        {
            *ONBOARDING_INPUT.lock().unwrap_or_else(|e| e.into_inner()) = None;
        }
    }
}

const THEMES: [(&str, &str); 7] = [
    ("auto", "Auto (match terminal)"),
    ("dark", "Dark mode"),
    ("light", "Light mode"),
    ("dark-daltonized", "Dark mode (colorblind-friendly)"),
    ("light-daltonized", "Light mode (colorblind-friendly)"),
    ("dark-ansi", "Dark mode (ANSI colors only)"),
    ("light-ansi", "Light mode (ANSI colors only)"),
];

fn unset_theme() -> &'static str {
    unset_theme_for(&config::read_global_root())
}

fn unset_theme_for(global: &serde_json::Value) -> &'static str {
    let completed = global.get("hasCompletedOnboarding").and_then(serde_json::Value::as_bool).unwrap_or(false);
    if !completed && global.get("lastOnboardingVersion").is_none() {
        "auto"
    } else {
        "dark"
    }
}

const ART_MIN_HEIGHT: u16 = 30;

pub(crate) fn welcome_rows(theme: &str, area: Rect) -> Vec<Line<'static>> {
    let asset = Assets::load().get(theme);
    let apple = crate::tips::terminal().as_deref() == Some("Apple_Terminal");
    let mut lines = welcome::rows(crate::system_theme::resolve(theme), &asset, area.height >= ART_MIN_HEIGHT && area.width >= 60, apple);
    if crate::daemon_client::color_level(std::io::stdout().is_terminal()) >= 3 {
        for line in &mut lines {
            truecolor::remap(crate::system_theme::resolve(theme), &mut line.spans);
        }
    }
    lines
}

const EXIT_CONFIRM_WINDOW: Duration = Duration::from_millis(800);

const EXIT_KEYS: [&str; 2] = ["Ctrl-C", "Ctrl-D"];

#[derive(Default)]
pub(crate) struct ExitPresses {
    deadlines: [Option<Instant>; 2],
    pub(crate) notice: Option<&'static str>,
}

impl ExitPresses {
    pub(crate) fn expire(&mut self, now: Instant) {
        for deadline in &mut self.deadlines {
            if deadline.is_some_and(|at| at < now) {
                *deadline = None;
                self.notice = None;
            }
        }
    }

    pub(crate) fn press(&mut self, key: usize, now: Instant) -> bool {
        self.expire(now);
        if self.deadlines[key].is_some() {
            return true;
        }
        self.deadlines[key] = Some(now + EXIT_CONFIRM_WINDOW);
        self.notice = Some(EXIT_KEYS[key]);
        false
    }
}

fn row_cells(line: &Line<'_>) -> Vec<(char, Style)> {
    let mut cells: Vec<(char, Style)> = line
        .spans
        .iter()
        .flat_map(|span| {
            let style = line.style.patch(span.style);
            span.content.chars().map(move |ch| (ch, style))
        })
        .collect();
    while cells.last().is_some_and(|&(ch, style)| ch == ' ' && style == Style::default()) {
        cells.pop();
    }
    cells
}

#[derive(Default)]
struct LastFrame {
    rows: Vec<Vec<(char, Style)>>,
    area: Rect,
    scrolled_out: usize,
    top: usize,
}

impl LastFrame {
    fn repaint(&mut self, next: &[Line<'_>], area: Rect) -> bool {
        let next: Vec<Vec<(char, Style)>> = next.iter().map(row_cells).collect();
        let (prev, count, height) = (self.rows.len(), next.len(), area.height as usize);
        // The cursor parks below the frame, so a frame as tall as the
        // terminal has scrolled its own first row away.
        let filled = prev > 0 && prev >= self.area.height as usize;
        let above = (prev + usize::from(filled)).saturating_sub(height).max(self.scrolled_out);
        let full = (prev > 0 && area != self.area)
            || (count < prev
                && ((filled && count <= height)
                    || prev - count > height
                    || (0..above.min(prev)).any(|row| next.get(row) != Some(&self.rows[row]))));
        // The cursor parks on the row below the frame, so a frame shows
        // whole only when it is at least one row shorter than the terminal.
        let fit = (count + 1).saturating_sub(height);
        self.top = if full || prev == 0 {
            fit
        } else if count < prev {
            self.top.min(count.saturating_sub(1))
        } else {
            self.top.max(fit)
        };
        self.scrolled_out = if full { 0 } else { above };
        self.rows = next;
        self.area = area;
        full
    }
}

#[derive(Deserialize, Clone, Debug, Default)]
struct Run {
    fg: Option<u8>,
    bg: Option<u8>,
    #[serde(default)]
    bold: bool,
    #[serde(default)]
    dim: bool,
    #[serde(default)]
    italic: bool,
    text: String,
}

#[derive(Deserialize, Clone, Debug, Default)]
struct CodeLine {
    runs: Vec<Run>,
    fill: Option<u8>,
}

#[derive(Deserialize, Clone, Debug, Default)]
struct Plain {
    num_fg: Option<u8>,
    #[serde(default)]
    num_dim: bool,
    body_fg: Option<u8>,
    del_bg: Option<u8>,
    del_word_bg: Option<u8>,
    add_bg: Option<u8>,
    add_word_bg: Option<u8>,
}

#[derive(Deserialize, Clone, Debug, Default)]
struct Asset {
    header: Vec<Run>,
    art: Vec<Vec<Run>>,
    title: Vec<Run>,
    sub: Vec<Run>,
    sub_fg: Option<u8>,
    sub_dim: bool,
    accent: Option<u8>,
    check: Option<u8>,
    rule_fg: Option<u8>,
    code: Vec<CodeLine>,
    syntax: Vec<Run>,
    #[serde(default)]
    plain: Option<Plain>,
}

struct Assets(std::collections::HashMap<String, Asset>);

impl Assets {
    fn load() -> Assets {
        let text = crate::bundled_assets::ONBOARDING_THEMES.decode();
        Assets(serde_json::from_str(&text).unwrap_or_default())
    }

    fn get(&self, name: &str) -> Asset {
        if let Some(asset) = self.0.get(name) {
            return asset.clone();
        }
        if name == "auto" {
            return self.get(crate::system_theme::resolve(name));
        }
        Asset::default()
    }
}

fn fg(color: Option<u8>) -> Color {
    color.map(Color::Indexed).unwrap_or(Color::Reset)
}

fn bg(color: Option<u8>) -> Color {
    color.map(Color::Indexed).unwrap_or(Color::Reset)
}

fn spans(runs: &[Run]) -> Vec<Span<'static>> {
    runs.iter()
        .map(|run| {
            let mut style = Style::default().fg(fg(run.fg)).bg(bg(run.bg));
            if run.bold {
                style = style.add_modifier(Modifier::BOLD);
            }
            if run.dim {
                style = style.add_modifier(Modifier::DIM);
            }
            if run.italic {
                style = style.add_modifier(Modifier::ITALIC);
            }
            Span::styled(run.text.clone(), style)
        })
        .collect()
}

fn fill_interword_foregrounds(spans: &mut [Span<'_>]) {
    for index in 1..spans.len().saturating_sub(1) {
        let before = spans[index - 1].style.fg;
        if matches!(spans[index].style.fg, None | Some(Color::Reset))
            && spans[index].content.chars().all(char::is_whitespace)
            && before == spans[index + 1].style.fg
            && !matches!(before, None | Some(Color::Reset))
        {
            spans[index].style.fg = before;
        }
    }
}

fn theme_spans(runs: &[Run]) -> Vec<Span<'static>> {
    fill_theme_spans(spans(runs))
}

fn fill_theme_spans(mut spans: Vec<Span<'static>>) -> Vec<Span<'static>> {
    // A space between two runs of one style is part of that run's text.
    for index in 1..spans.len().saturating_sub(1) {
        let style = spans[index - 1].style;
        if spans[index].style == Style::default()
            && style != Style::default()
            && spans[index].content.chars().all(char::is_whitespace)
            && spans[index + 1].style == style
        {
            spans[index].style = style;
        }
    }
    fill_interword_foregrounds(&mut spans);
    for index in 1..spans.len().saturating_sub(1) {
        if spans[index].content.chars().all(char::is_whitespace)
            && spans[index - 1].style.add_modifier.contains(Modifier::DIM)
            && spans[index].style.fg == spans[index - 1].style.fg
            && spans[index].style.fg == spans[index + 1].style.fg
        {
            spans[index].style = spans[index - 1].style;
        }
    }
    spans
}

fn plain(text: impl Into<String>) -> Line<'static> {
    Line::from(text.into())
}

fn dim() -> Style {
    Style::default().fg(Color::Indexed(246))
}

fn success() -> Style {
    Style::default().fg(Color::Indexed(114))
}

fn error_style() -> Style {
    Style::default().fg(Color::Indexed(211))
}

pub fn config_theme_labels() -> &'static [(&'static str, &'static str)] {
    &THEMES
}

fn changed_code_line(line: &CodeLine) -> bool {
    let text: String = line.runs.iter().map(|run| run.text.as_str()).collect();
    let mut chars = text.trim_start().chars().peekable();
    while chars.peek().is_some_and(char::is_ascii_digit) {
        chars.next();
    }
    while chars.peek() == Some(&' ') {
        chars.next();
    }
    matches!(chars.next(), Some('-' | '+'))
}

fn pad_code_row(spans: &mut Vec<Span<'static>>, width: u16, used: usize, fill: Option<Color>) {
    let pad = (width as usize).saturating_sub(5).saturating_sub(used);
    if pad == 0 {
        return;
    }
    let last = spans.last().map(|span| span.style).unwrap_or_default();
    let mut style = Style::default().fg(last.fg.unwrap_or(Color::Reset));
    if last.add_modifier.contains(Modifier::DIM) {
        style = style.add_modifier(Modifier::DIM);
    }
    if let Some(fill) = fill {
        style = style.bg(fill);
    }
    spans.push(Span::styled(" ".repeat(pad), style));
}

fn plain_preview(asset: &Asset, width: u16, inset: usize) -> Vec<Line<'static>> {
    let plain = asset.plain.clone().unwrap_or_default();
    let body = Style::default().fg(fg(plain.body_fg));
    let num = {
        let mut style = Style::default().fg(fg(plain.num_fg));
        if plain.num_dim {
            style = style.add_modifier(Modifier::DIM);
        }
        style
    };
    let del = body.bg(bg(plain.del_bg));
    let del_word = body.bg(bg(plain.del_word_bg));
    let add = body.bg(bg(plain.add_bg));
    let add_word = body.bg(bg(plain.add_word_bg));
    let inner = (width as usize).saturating_sub(6);
    let lead = " ".repeat(inset);
    let row = |pieces: &[(&str, Style)]| {
        let mut spans = vec![Span::raw(lead.clone())];
        let mut used = 0;
        for (text, style) in pieces {
            used += text.chars().count();
            spans.push(Span::styled((*text).to_string(), *style));
        }
        if used < inner {
            let pad_style = pieces.last().map(|(_, style)| *style).unwrap_or(body);
            spans.push(Span::styled(" ".repeat(inner - used), pad_style));
        }
        Line::from(spans)
    };
    vec![
        row(&[(" 1  ", num), ("function greet() {", body)]),
        row(&[
            (" 2 -  console.log(\"Hello, ", del),
            ("World", del_word),
            ("!\");", del),
        ]),
        row(&[
            (" 2 +  console.log(\"Hello, ", add),
            ("Claude", add_word),
            ("!\");", add),
        ]),
        row(&[(" 3  ", num), ("}", body)]),
    ]
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Step {
    Connectivity,
    Theme,
    ApiKey,
    Security,
    TerminalSetup,
    PowerupStep,
    PowerupTour,
    Login,
    ConsoleLogin,
    ThirdParty,
    OAuth,
    Trust,
    AddedFolderTrust,
    BedrockAuth,
    BedrockProfilePick,
    BedrockText,
    BedrockKeys,
    BedrockVerify,
    BedrockPin,
    BedrockPinTier,
    BedrockConfirm,
    VertexAuth,
    VertexProjectPick,
    VertexText,
    VertexVerify,
    VertexPin,
    VertexPinTier,
    VertexConfirm,
    Saved,
    ModelUpgrade,
}

#[derive(Clone, Debug)]
enum Connectivity {
    Checking,
    Failed(ConnectivityFailure),
}

#[derive(Clone, Debug)]
struct ConnectivityFailure {
    error: String,
    proxy: Option<String>,
    ssl_hint: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum TextKind {
    BedrockProfile,
    BedrockApiKey,
    BedrockRegion,
    VertexProject,
    VertexKeyPath,
    VertexRegion,
}

impl TextKind {
    fn provider(self) -> &'static str {
        match self {
            TextKind::BedrockProfile | TextKind::BedrockApiKey | TextKind::BedrockRegion => {
                "Set up Amazon Bedrock"
            }
            _ => "Set up Google Vertex AI",
        }
    }

    fn title(self) -> &'static str {
        match self {
            TextKind::BedrockProfile => "AWS profile name",
            TextKind::BedrockApiKey => "Bedrock API key",
            TextKind::BedrockRegion => "AWS region",
            TextKind::VertexProject => "GCP project ID",
            TextKind::VertexKeyPath => "Service account key",
            TextKind::VertexRegion => "Vertex AI region",
        }
    }

    fn help(self) -> &'static [&'static str] {
        match self {
            TextKind::BedrockProfile => &[
                "The name from ~/.aws/config (after [profile …]).",
                "If this is an SSO profile, run `aws sso login --profile NAME` first.",
            ],
            TextKind::BedrockApiKey => &[
                "Paste your Bedrock API key.",
                "Generate one in the AWS console under Bedrock → API keys.",
            ],
            TextKind::BedrockRegion => &[
                "Where your Bedrock models are enabled.",
                "Claude Code reads this from AWS_REGION, not ~/.aws/config — set it explicitly even if your profile has a region.",
            ],
            TextKind::VertexProject => &[
                "The project where Vertex AI is enabled.",
                "Find it with `gcloud config get-value project` or in the GCP console header.",
            ],
            TextKind::VertexKeyPath => &[
                "Path to the service account JSON key file.",
                "Download one from the GCP console under IAM → Service Accounts → Keys → Add key.",
            ],
            TextKind::VertexRegion => &[
                "Where Claude models are served from.",
                "Use 'global', 'us', or 'eu' for a multi-region endpoint (recommended), or a specific location like us-east5 if you have regional quota.",
            ],
        }
    }

    fn placeholder(self) -> &'static str {
        match self {
            TextKind::BedrockProfile => "my-bedrock-profile",
            TextKind::BedrockApiKey => "bedrock-api-key-…",
            TextKind::BedrockRegion => "us-east-1",
            TextKind::VertexProject => "my-gcp-project",
            TextKind::VertexKeyPath => "~/keys/my-project-vertex.json",
            TextKind::VertexRegion => "global",
        }
    }

    fn label(self) -> &'static str {
        match self {
            TextKind::BedrockProfile => "Profile name",
            TextKind::BedrockApiKey => "API key",
            TextKind::BedrockRegion | TextKind::VertexRegion => "Region",
            TextKind::VertexProject => "Project ID",
            TextKind::VertexKeyPath => "Path",
        }
    }

    fn required(self) -> &'static str {
        match self {
            TextKind::BedrockProfile => "Profile name is required",
            TextKind::BedrockApiKey => "API key is required",
            TextKind::BedrockRegion => "Region is required",
            TextKind::VertexProject => "Project ID is required",
            TextKind::VertexKeyPath => "Path is required",
            TextKind::VertexRegion => "Region is required",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum BedrockMethod {
    Profile,
    ApiKey,
    Keys,
    Environment,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum VertexMethod {
    Adc,
    ServiceAccount,
    Environment,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Provider {
    Bedrock,
    Vertex,
}

#[derive(Default)]
struct ListSelect {
    values: Vec<String>,
    focus: usize,
    from: usize,
}

const VISIBLE_OPTIONS: usize = 5;

impl ListSelect {
    fn new(values: Vec<String>) -> ListSelect {
        ListSelect { values, focus: 0, from: 0 }
    }

    fn visible(&self) -> usize {
        VISIBLE_OPTIONS.min(self.values.len())
    }

    fn to(&self) -> usize {
        (self.from + self.visible()).min(self.values.len())
    }

    fn focused(&self) -> Option<&str> {
        self.values.get(self.focus).map(String::as_str)
    }

    fn sync(&mut self, values: Vec<String>) {
        if values == self.values {
            return;
        }
        let current = self.focused().map(str::to_string);
        let (from, to) = (self.from, self.to());
        self.values = values;
        let size = self.values.len();
        let count = self.visible();
        match current.and_then(|value| self.values.iter().position(|known| *known == value)) {
            Some(index) => {
                self.focus = index;
                let (mut start, mut end);
                if index >= from && index < to {
                    start = from;
                    end = size.min(start + count);
                    if index >= end {
                        end = size.min(index + 1);
                        start = end.saturating_sub(count);
                    }
                    if end - start < count {
                        start = end.saturating_sub(count);
                    }
                } else if index < from {
                    start = index;
                    end = size.min(start + count);
                    if end - start < count {
                        start = end.saturating_sub(count);
                    }
                } else {
                    end = size.min(index + 1);
                    start = end.saturating_sub(count);
                }
                self.from = start.min(size.saturating_sub(1));
            }
            None => {
                self.focus = 0;
                self.from = 0;
            }
        }
    }

    fn next(&mut self) {
        let size = self.values.len();
        if size == 0 {
            return;
        }
        if self.focus + 1 >= size {
            self.focus = 0;
            self.from = 0;
            return;
        }
        self.focus += 1;
        if self.focus >= self.to() {
            let end = size.min(self.to() + 1);
            self.from = end - self.visible();
        }
    }

    fn prev(&mut self) {
        let size = self.values.len();
        if size == 0 {
            return;
        }
        if self.focus == 0 {
            self.focus = size - 1;
            self.from = size.saturating_sub(VISIBLE_OPTIONS);
            return;
        }
        self.focus -= 1;
        if self.focus <= self.from {
            self.from = self.from.saturating_sub(1);
        }
    }

    fn digit(&self, key: KeyCode) -> Option<usize> {
        match key {
            KeyCode::Char(c @ '1'..='9') => {
                let index = c as usize - '1' as usize;
                (index < self.values.len()).then_some(index)
            }
            _ => None,
        }
    }
}

const LIST_LIMIT: usize = 12;

fn menu_key(choice: &mut usize, count: usize, key: KeyEvent) -> Option<usize> {
    let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
    match (key.code, ctrl) {
        (KeyCode::Up, _) | (KeyCode::Char('k'), false) | (KeyCode::Char('p'), true) => {
            *choice = (*choice + count - 1) % count;
        }
        (KeyCode::Down, _) | (KeyCode::Char('j'), false) | (KeyCode::Char('n'), true) => {
            *choice = (*choice + 1) % count;
        }
        (KeyCode::Home | KeyCode::PageUp, _) => *choice = 0,
        (KeyCode::End | KeyCode::PageDown, _) => *choice = count - 1,
        (KeyCode::Enter, _) => return Some(*choice),
        (KeyCode::Char(digit @ '1'..='9'), false) => {
            let index = digit as usize - '1' as usize;
            if index < count {
                return Some(index);
            }
        }
        _ => {}
    }
    None
}

enum Message {
    Verified(u64, Verified),
    Summary(u64, usize, String, Probe),
    Candidate(u64, String, Probe),
}

struct PinStep {
    epoch: u64,
    tiers: [(String, String); 4],
    existing: [Option<String>; 4],
    states: [Option<Probe>; 4],
    summary: ListSelect,
    picker: Option<Picker>,
}

struct Picker {
    tier: usize,
    ids: Vec<String>,
    states: Vec<Option<Probe>>,
    select: ListSelect,
    settled: bool,
    default: Option<String>,
}

impl PinStep {
    fn ok(&self, tier: usize) -> bool {
        matches!(self.states[tier], Some(Ok(())))
    }

    fn options(&self) -> Vec<String> {
        let settled = self.states.iter().all(Option::is_some);
        let pin = settled && (0..4).any(|tier| self.ok(tier));
        let long = pin && (0..4).any(|tier| self.ok(tier) && provider::supports_1m(&self.tiers[tier].0));
        let mut values = Vec::new();
        if pin {
            values.push("pin".to_string());
        }
        if long {
            values.push("pin1m".to_string());
        }
        values.push("manual".to_string());
        values.push("skip".to_string());
        values
    }
}

impl Picker {
    fn state(&self, id: &str) -> Option<Probe> {
        self.ids.iter().position(|known| known == id).and_then(|index| self.states[index])
    }
}

const SPINNER: [&str; 6] = ["·", "✢", "✳", "✶", "✻", "✽"];

pub(crate) struct OauthFlow {
    endpoints: crate::oauth::Endpoints,
    pub(crate) url: String,
    verifier: String,
    state: String,
    claude_ai: bool,
    org_uuid: Option<String>,
    console_profile: Option<(bool, bool)>,
}

pub(crate) enum OauthFailure {
    InvalidCode,
    Failed(String),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum SessionAuth {
    Fresh,
    Previous,
    None,
}

pub(crate) struct StorageFailure {
    pub(crate) backend: &'static str,
    pub(crate) session: SessionAuth,
    pub(crate) transient: bool,
}

impl StorageFailure {
    pub(crate) fn store_name(&self) -> &'static str {
        match self.backend {
            "keychain" => "the macOS Keychain",
            "secret-service" => "the Linux Secret Service",
            "windows-credman" => "Windows Credential Manager",
            "plaintext" => "the credentials file",
            _ => "secure storage",
        }
    }

    pub(crate) fn headline(&self) -> String {
        let store = self.store_name();
        match (self.session, self.transient) {
            (SessionAuth::Fresh, true) => format!("Logged in for now, but Claude Code couldn't confirm your new credentials were saved to {store}."),
            (SessionAuth::Fresh, false) => format!("Logged in for now, but your new credentials could not be saved to {store}."),
            (SessionAuth::Previous, _) => format!("Sign-in completed in the browser, but your new credentials could not be saved to {store} \u{2014} a previous login's credentials are still in place and will be used instead."),
            (SessionAuth::None, _) => format!("Sign-in completed in the browser, but your credentials could not be saved to {store} \u{2014} you are not logged in."),
        }
    }
}

pub(crate) struct SignedIn {
    pub(crate) scopes: Vec<String>,
    pub(crate) storage: Option<StorageFailure>,
    pub(crate) departing_login_may_remain: bool,
}

pub(crate) enum SignInError {
    Message(String),
    Verbatim(String),
}

impl SignInError {
    pub(crate) fn text(self) -> String {
        match self {
            SignInError::Message(text) | SignInError::Verbatim(text) => text,
        }
    }
}

pub(crate) const LOGIN_NOT_SAVED: &str = if cfg!(target_os = "macos") {
    "Couldn't save your login. If your Mac's keychain is locked, unlock it and log in again."
} else {
    "Couldn't save your login. Try logging in again."
};

impl OauthFlow {
    pub(crate) fn begin(claude_ai: bool) -> Result<OauthFlow> {
        let flow = OauthFlow::prepare(claude_ai, None)?;
        open_browser(&flow.url);
        Ok(flow)
    }

    pub(crate) fn prepare(claude_ai: bool, org_uuid: Option<String>) -> Result<OauthFlow> {
        OauthFlow::build(crate::oauth::endpoints()?, claude_ai, org_uuid, None)
    }

    pub(crate) fn prepare_login(claude_ai: bool, org_uuid: Option<String>) -> Result<OauthFlow> {
        let mut endpoints = crate::oauth::endpoints()?;
        if claude_ai {
            endpoints.also_request_settings_grant();
        }
        OauthFlow::build(endpoints, claude_ai, org_uuid, None)
    }

    pub(crate) fn prepare_console_profile(org_uuid: Option<String>, key_approved: bool, api_key_helper: bool) -> Result<OauthFlow> {
        let mut endpoints = crate::oauth::endpoints()?;
        endpoints.client_id = crate::oauth::CONSOLE_PROFILE_CLIENT.into();
        endpoints.scopes = crate::oauth::CONSOLE_PROFILE_SCOPES.iter().map(|scope| scope.to_string()).collect();
        OauthFlow::build(endpoints, false, org_uuid, Some((key_approved, api_key_helper)))
    }

    fn build(endpoints: crate::oauth::Endpoints, claude_ai: bool, org_uuid: Option<String>, console_profile: Option<(bool, bool)>) -> Result<OauthFlow> {
        let built = crate::oauth::build_auth_url(
            &endpoints,
            &crate::oauth::AuthOptions {
                manual: true,
                port: 0,
                login_with_claude_ai: claude_ai,
                login_hint: None,
                login_method: None,
                org_uuid: org_uuid.as_deref(),
            },
        );
        Ok(OauthFlow { endpoints, url: built.url, verifier: built.verifier, state: built.state, claude_ai, org_uuid, console_profile })
    }

    pub(crate) fn callback_url(&self, port: u16) -> String {
        crate::oauth::build_auth_url_with(
            &self.endpoints,
            &crate::oauth::AuthOptions {
                manual: false,
                port,
                login_with_claude_ai: self.claude_ai,
                login_hint: None,
                login_method: None,
                org_uuid: self.org_uuid.as_deref(),
            },
            self.verifier.clone(),
            self.state.clone(),
        )
        .url
    }

    pub(crate) fn state(&self) -> &str {
        &self.state
    }

    pub(crate) fn landing_url(&self, scopes: Option<&[String]>) -> String {
        match scopes {
            Some(scopes) if !scopes.iter().any(|scope| scope == "user:inference") => self.endpoints.console_success_url.clone(),
            _ => self.endpoints.claude_ai_success_url.clone(),
        }
    }

    pub(crate) fn pasted_code(pasted: &str) -> Option<&str> {
        let mut parts = pasted.split('#');
        let code = parts.next().filter(|code| !code.is_empty())?;
        parts.next().filter(|state| !state.is_empty())?;
        Some(code)
    }

    pub(crate) async fn complete(&self, pasted: &str) -> Result<(), OauthFailure> {
        let code = OauthFlow::pasted_code(pasted.trim()).ok_or(OauthFailure::InvalidCode)?;
        let redirect = self.endpoints.manual_redirect_url.clone();
        match self.redeem(code, &redirect).await {
            Ok(SignedIn { storage: Some(failure), .. }) if failure.session != SessionAuth::Fresh => Err(OauthFailure::Failed(failure.headline())),
            Ok(_) => Ok(()),
            Err(error) => Err(OauthFailure::Failed(error.text())),
        }
    }

    pub(crate) fn manual_redirect(&self) -> &str {
        &self.endpoints.manual_redirect_url
    }

    pub(crate) async fn redeem(&self, code: &str, redirect: &str) -> Result<SignedIn, SignInError> {
        let pasted = redirect == self.endpoints.manual_redirect_url;
        let tokens = crate::oauth::exchange_code(&self.endpoints, code, &self.verifier, &self.state, redirect).await.map_err(|error| {
            SignInError::Message(if pasted && crate::oauth::pasted_code_refused(&error) {
                crate::oauth::PASTED_CODE_REFUSED.into()
            } else {
                crate::oauth::sign_in_request_message(&error).unwrap_or_else(|| error.to_string())
            })
        })?;
        let profile = crate::oauth::fetch_profile(&self.endpoints, &tokens.access_token).await;
        if let Some((key_approved, api_key_helper)) = self.console_profile {
            return self.keep_console_profile(&tokens, profile.as_ref(), key_approved, api_key_helper).await;
        }
        let departing = crate::oauth::clear_for_sign_in(&self.endpoints, &tokens, profile.as_ref())
            .await
            .map_err(|refusal| SignInError::Message(refusal.into()))?;
        crate::oauth::store_account(profile.as_ref(), &tokens).map_err(|error| SignInError::Message(error.to_string()))?;
        let saved = crate::oauth::save_sign_in_tokens(&tokens, profile.as_ref());
        let env_token = std::env::var_os("CLAUDE_CODE_OAUTH_TOKEN").is_some_and(|token| !token.is_empty());
        if env_token {
            if saved.is_ok() {
                std::env::remove_var("CLAUDE_CODE_OAUTH_TOKEN");
            } else {
                std::env::set_var("CLAUDE_CODE_OAUTH_TOKEN", &tokens.access_token);
            }
        }
        if saved == Err(true) && !env_token {
            return Err(SignInError::Message(LOGIN_NOT_SAVED.into()));
        }
        if let Some(roles) = crate::oauth::fetch_roles(&self.endpoints, &tokens.access_token).await {
            let _ = crate::oauth::merge_roles(&roles);
        }
        if crate::oauth::inference_scope(&tokens.scopes) {
            let _ = crate::oauth::fetch_first_token_date(&self.endpoints, &tokens.access_token).await;
        } else {
            match crate::oauth::create_api_key(&self.endpoints, &tokens.access_token).await {
                Ok(Some(_)) => {}
                Ok(None) => return Err(SignInError::Message("Unable to create API key. The server accepted the request but did not return a key.".into())),
                Err(crate::oauth::KeyMintFailure::Verbatim(text)) => return Err(SignInError::Verbatim(text)),
                Err(crate::oauth::KeyMintFailure::Other(text)) => return Err(SignInError::Message(text)),
            }
        }
        let storage = saved.err().map(|transient| StorageFailure {
            backend: crate::oauth::storage_backend(),
            session: if env_token {
                SessionAuth::Fresh
            } else if crate::oauth::load().is_some() {
                SessionAuth::Previous
            } else {
                SessionAuth::None
            },
            transient,
        });
        Ok(SignedIn { scopes: tokens.scopes, storage, departing_login_may_remain: departing.may_remain })
    }

    async fn keep_console_profile(
        &self,
        tokens: &crate::oauth::TokenSet,
        profile: Option<&crate::oauth::Profile>,
        key_approved: bool,
        api_key_helper: bool,
    ) -> Result<SignedIn, SignInError> {
        let client = Some(crate::oauth::CONSOLE_PROFILE_CLIENT);
        let force_console = crate::config::merged_setting("forceLoginMethod").as_ref().and_then(serde_json::Value::as_str) == Some("console");
        if let Some(message) = console_profile_refusal(tokens, profile, force_console) {
            if !tokens.refresh_token.is_empty() {
                crate::oauth::revoke(&self.endpoints, &tokens.refresh_token, client).await;
            }
            return Err(SignInError::Message(message));
        }
        if let Some(stored) = crate::oauth::load() {
            if let Some(refresh) = stored.refresh_token.as_deref() {
                crate::oauth::revoke(&self.endpoints, refresh, stored.client_id.as_deref()).await;
                let _ = crate::oauth::mutate_credentials(|root| root.as_object_mut().is_some_and(|object| object.remove("claudeAiOauth").is_some()));
            }
        }
        let departing = crate::oauth::clear_for_sign_in(&self.endpoints, tokens, profile)
            .await
            .map_err(|refusal| SignInError::Message(refusal.into()))?;
        crate::oauth::store_account(profile, tokens).map_err(|error| SignInError::Message(error.to_string()))?;
        let raw = profile.map(|profile| &profile.raw);
        let field = |value: Option<&serde_json::Value>, key: &str| value.and_then(|value| value.get(key)).and_then(serde_json::Value::as_str).map(str::to_string);
        let account = tokens.account.as_ref();
        let from_token = |value: Option<&serde_json::Value>, key: &str| account.and(field(value, key));
        let sign_in = crate::oauth::ProfileSignIn {
            access_token: &tokens.access_token,
            refresh_token: &tokens.refresh_token,
            expires_at_ms: chrono::Utc::now().timestamp_millis() + tokens.expires_in * 1000,
            scopes: &tokens.scopes,
            organization_uuid: from_token(tokens.organization.as_ref(), "uuid").or_else(|| field(raw.and_then(|raw| raw.get("organization")), "uuid")),
            organization_name: from_token(tokens.organization.as_ref(), "name").or_else(|| field(raw.and_then(|raw| raw.get("organization")), "name")),
            account_email: field(account, "email_address").or_else(|| field(raw.and_then(|raw| raw.get("account")), "email")),
            workspace_id: from_token(tokens.workspace.as_ref(), "id"),
            workspace_name: from_token(tokens.workspace.as_ref(), "name"),
        };
        if let Err(error) = crate::oauth::write_console_profile(&sign_in, key_approved, api_key_helper) {
            if !crate::oauth::console_profile_holds(&tokens.refresh_token) {
                crate::oauth::revoke(&self.endpoints, &tokens.refresh_token, client).await;
            }
            return Err(SignInError::Message(error.to_string()));
        }
        if let Some(roles) = crate::oauth::fetch_roles(&self.endpoints, &tokens.access_token).await {
            let _ = crate::oauth::merge_roles(&roles);
        }
        Ok(SignedIn { scopes: tokens.scopes.clone(), storage: None, departing_login_may_remain: departing.may_remain })
    }
}

fn console_profile_refusal(tokens: &crate::oauth::TokenSet, profile: Option<&crate::oauth::Profile>, force_console: bool) -> Option<String> {
    let organization_type = profile.and_then(|profile| profile.raw.pointer("/organization/organization_type")).and_then(serde_json::Value::as_str).filter(|kind| !kind.is_empty());
    if organization_type.is_some_and(|kind| kind != "api_individual" && kind != "api_team") {
        let next = if force_console {
            "This computer's settings require a Console sign-in (forceLoginMethod). Sign in again with a Console account. To get one, go to https://platform.claude.com or ask your administrator."
        } else {
            "To use a Claude subscription, sign in again and select \"Claude account with subscription\". To pay for API usage, set up a Console account at https://platform.claude.com and sign in again."
        };
        return Some(format!("This sign-in isn't for an Anthropic Console account, so Claude Code can't use it. Nothing on this computer changed. {next}"));
    }
    if !crate::oauth::inference_scope(&tokens.scopes) {
        return Some("The organization didn't grant inference access to this sign-in, so Claude Code can't use it.".into());
    }
    if tokens.refresh_token.is_empty() {
        return Some("The sign-in came back without a refresh token, so it would stop working within hours. Try again.".into());
    }
    if !tokens.expires_known {
        return Some("The sign-in came back without the token's expiry, so it can't be refreshed on time. Try again.".into());
    }
    None
}

pub struct Outcome {
    pub theme_name: String,
    pub quit: bool,
    pub relaunch: bool,
}

pub struct Wizard {
    assets: Assets,
    cursor: usize,
    active: usize,
    exit: ExitPresses,
    frame: InlineFrame,
    truecolor: bool,
    step: Step,
    connectivity: Option<Connectivity>,
    key_choice: usize,
    login_choice: usize,
    console_choice: usize,
    third_choice: usize,
    trust_choice: usize,
    terminal_choice: usize,
    terminal_offer: Option<crate::terminal_setup::Offer>,
    terminal_result: Option<String>,
    powerup_choice: usize,
    powerup_tour: Option<crate::tui::powerup_panel::Dialog>,
    model_upgrade: Option<crate::model::upgrade::Dialog>,
    relaunch: bool,
    onboarding_shown: bool,
    trust_facts: std::sync::OnceLock<trust::Facts>,
    backstop: bool,
    added: added_folders::Prompts,
    syntax_disabled: bool,
    api_key: Option<String>,
    oauth: Option<OauthFlow>,
    oauth_input: String,
    oauth_error: Option<String>,
    oauth_copied: Option<(crate::tui::login_dialog::Copied, Instant)>,
    signed_in: bool,
    done: bool,
    quit: bool,
    theme_name: String,
    theme_watch: crate::system_theme::Watch,
    bedrock_choice: usize,
    vertex_choice: usize,
    text_kind: TextKind,
    text: String,
    text_error: Option<String>,
    bedrock_method: BedrockMethod,
    vertex_method: VertexMethod,
    b_profile: String,
    b_api_key: String,
    b_region: String,
    b_access_key_id: String,
    b_secret: String,
    b_session_token: String,
    v_project: String,
    v_key_path: String,
    v_region: String,
    access_focus: usize,
    access_error: Option<String>,
    failed_choice: usize,
    confirm_choice: usize,
    save_error: Option<String>,
    session_id: Option<String>,
    messages: UnboundedSender<Message>,
    inbox: UnboundedReceiver<Message>,
    epoch: u64,
    verified: Option<Verified>,
    verified_identity: Option<String>,
    discovered: Vec<String>,
    pins: [Option<String>; 4],
    pin: Option<PinStep>,
    profiles: ListSelect,
    list_hint: Option<(usize, Option<String>)>,
    vertex_picked: bool,
    projects: Vec<String>,
    project_cursor: usize,
    spinner_start: Instant,
    saved_message: Option<String>,
    reading: Option<(&'static str, &'static str)>,
    abandoned: bool,
    last_input: Instant,
    declined: bool,
    erase_on_done: bool,
    embedded: bool,
    agents_only: bool,
}

pub(crate) struct ProviderSetup {
    wizard: Wizard,
    reading_fresh: bool,
}

pub(crate) enum SetupOutcome {
    Back,
    Done(String),
}

impl ProviderSetup {
    pub(crate) fn new(vertex: bool, session_id: &str) -> ProviderSetup {
        let cwd = std::env::current_dir().unwrap_or_default();
        let theme_name = config::load_settings(&cwd, None, None, false).merged.theme.clone().unwrap_or_else(|| "dark".into());
        let mut wizard = Wizard::base(theme_name, None);
        wizard.embedded = true;
        wizard.set_session_id(session_id);
        wizard.start_provider(if vertex { Step::VertexAuth } else { Step::BedrockAuth });
        ProviderSetup { wizard, reading_fresh: false }
    }

    pub(crate) async fn key(&mut self, key: KeyEvent) {
        let cwd = std::env::current_dir().unwrap_or_default();
        let _ = self.wizard.handle_key(key, &cwd).await;
        self.reading_fresh = self.wizard.reading.is_some();
    }

    pub(crate) fn paste(&mut self, text: &str) {
        let wizard = &mut self.wizard;
        match wizard.step {
            Step::BedrockText | Step::VertexText => {
                wizard.text.push_str(text);
                wizard.text_error = None;
            }
            Step::BedrockKeys => match wizard.access_focus {
                0 => wizard.b_access_key_id.push_str(text),
                1 => wizard.b_secret.push_str(text),
                2 => wizard.b_session_token.push_str(text),
                _ => {}
            },
            _ => {}
        }
    }

    pub(crate) fn poll(&mut self) {
        while let Ok(message) = self.wizard.inbox.try_recv() {
            self.wizard.receive(message);
        }
        if std::mem::take(&mut self.reading_fresh) {
            return;
        }
        self.wizard.reading = None;
    }

    pub(crate) fn outcome(&self) -> Option<SetupOutcome> {
        match self.wizard.step {
            Step::ThirdParty | Step::Login => Some(SetupOutcome::Back),
            Step::Saved => Some(SetupOutcome::Done(self.wizard.saved_message.clone().unwrap_or_default())),
            _ => None,
        }
    }

    pub(crate) fn lines(&self, width: u16) -> Vec<Line<'static>> {
        let height = crossterm::terminal::size().map_or(24, |(_, rows)| rows);
        let mut lines = self.wizard.lines(Rect::new(0, 0, width.saturating_add(1), height));
        for line in &mut lines {
            if let Some(first) = line.spans.first_mut() {
                if let Some(rest) = first.content.strip_prefix(' ') {
                    first.content = rest.to_string().into();
                }
            }
        }
        lines
    }
}

impl Wizard {
    pub fn new() -> Option<Wizard> {
        config::quiet_trust_notices();
        let cwd = std::env::current_dir().ok()?;
        let launch = crate::worktree_launch::launch_dir().unwrap_or(&cwd);
        // Demo mode skips every other start-up step, but a folder without
        // `hasTrustDialogAccepted` still gets the trust dialog.
        if crate::demo_mode::is_demo() {
            return (!config::project_trusted(launch)).then(|| Wizard::agents_trust(launch));
        }
        // `CLAUDE_CODE_POWERUP_ONBOARDING=banner|step` runs the onboarding
        // again on a profile that finished it.
        let onboarding = !config::onboarding_complete() || matches!(powerup_env().as_deref(), Some("banner" | "step"));
        let trusted = crate::demo_mode::claubbit() || config::project_trusted(launch);
        let backstop = trusted && !crate::demo_mode::claubbit() && config::startup_backstop_due(launch);
        let key_pending = Wizard::env_key_pending();
        let upgrade_pending = crate::model::upgrade::has_pending();
        if !onboarding && trusted && !backstop && !key_pending && !upgrade_pending && !added_folders::Prompts::due() {
            return None;
        }
        let theme_name = config::load_settings(&cwd, None, None, false).merged.theme.clone().unwrap_or_else(|| unset_theme().into());
        let api_key = std::env::var("ANTHROPIC_API_KEY")
            .ok()
            .filter(|v| !v.trim().is_empty());
        let mut wizard = Wizard::base(theme_name, api_key);
        wizard.backstop = backstop;
        Some(wizard.at_start(onboarding))
    }

    fn agents_trust(cwd: &Path) -> Wizard {
        let theme_name = config::load_settings(cwd, None, None, false).merged.theme.clone().unwrap_or_else(|| unset_theme().into());
        let mut wizard = Wizard::base(theme_name, None);
        wizard.backstop = config::project_trusted(cwd) && config::startup_backstop_due(cwd);
        wizard.agents_only = true;
        wizard.step = Step::Trust;
        wizard
    }

    fn env_key_pending() -> bool {
        crate::tips::provider() == "firstParty"
            && std::env::var("ANTHROPIC_API_KEY")
                .ok()
                .filter(|value| !value.is_empty())
                .is_some_and(|key| config::key_response(&key).is_none())
    }

    fn at_start(mut self, onboarding: bool) -> Wizard {
        self.onboarding_shown = onboarding;
        if onboarding {
            ONBOARDING_SHOWN.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        self.step = if !onboarding {
            let cwd = std::env::current_dir().unwrap_or_default();
            let launch = crate::worktree_launch::launch_dir().unwrap_or(&cwd);
            if crate::demo_mode::claubbit() || (config::project_trusted(launch) && !self.backstop) {
                if self.added.next(false) {
                    Step::AddedFolderTrust
                } else if Wizard::env_key_pending() {
                    Step::ApiKey
                } else {
                    self.model_upgrade = crate::model::upgrade::take_dialog();
                    Step::ModelUpgrade
                }
            } else {
                Step::Trust
            }
        } else if Wizard::connectivity_due() {
            Step::Connectivity
        } else {
            Step::Theme
        };
        self
    }

    fn connectivity_due() -> bool {
        crate::tips::provider() == "firstParty"
            && crate::oauth::load().is_none()
            && !crate::config::env_key_approved()
    }

    async fn connectivity_check() -> Option<ConnectivityFailure> {
        let endpoints = crate::oauth::endpoints().ok()?;
        let api = format!("{}/api/hello", endpoints.base_api_url.trim_end_matches('/'));
        let token_origin = reqwest::Url::parse(&endpoints.token_url)
            .ok()
            .map(|url| url.origin().ascii_serialization())
            .unwrap_or_else(|| "https://platform.claude.com".into());
        let oauth = format!("{token_origin}/v1/oauth/hello");
        let (api_result, oauth_result) = tokio::join!(Wizard::connectivity_probe(&api), Wizard::connectivity_probe(&oauth));
        api_result.or(oauth_result)
    }

    async fn connectivity_probe(url: &str) -> Option<ConnectivityFailure> {
        let parsed = reqwest::Url::parse(url).ok()?;
        let host = parsed.host_str().unwrap_or("api.anthropic.com").to_string();
        let proxy = proxy_source(parsed.scheme());
        let client = crate::onboarding::provider::extra_roots(reqwest::Client::builder())
            .timeout(std::time::Duration::from_secs(10))
            .build()
            .ok()?;
        let request = client
            .get(url)
            .header("user-agent", format!("claude-code/{}", crate::config::VERSION));
        match request.send().await {
            Ok(response) => {
                if response.status().as_u16() == 200 {
                    None
                } else {
                    Some(ConnectivityFailure {
                        error: format!("Failed to connect to {host}: Status {}", response.status().as_u16()),
                        proxy,
                        ssl_hint: None,
                    })
                }
            }
            Err(error) => {
                if error.is_timeout() {
                    return Some(ConnectivityFailure {
                        error: format!("Connection to {host} timed out after 10 seconds"),
                        proxy,
                        ssl_hint: None,
                    });
                }
                let code = connectivity_code(&error);
                Some(ConnectivityFailure {
                    error: format!("Failed to connect to {host}: {code}"),
                    proxy,
                    // The TLS hint's wording is unmeasured; the generic block
                    // shows until a capture provides it.
                    ssl_hint: None,
                })
            }
        }
    }

    fn screen_connectivity(&self, lines: &mut Vec<Line<'static>>, area: Rect) {
        let Some(state) = &self.connectivity else { return };
        // The block's column has one cell of left padding and no right one.
        let width = area.width.saturating_sub(1).max(1) as usize;
        match state {
            Connectivity::Checking => {
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::raw(crate::tui::spinner_glyph()),
                    Span::raw("Checking connectivity..."),
                ]));
            }
            Connectivity::Failed(failure) => {
                let mut children: Vec<Vec<Line<'static>>> = Vec::new();
                children.push(vec![Line::from(Span::styled(
                    "Unable to connect to Anthropic services",
                    error_style(),
                ))]);
                children.push(vec![Line::from(Span::styled(failure.error.clone(), error_style()))]);
                if let Some(hint) = &failure.ssl_hint {
                    let mut block = wrap(hint, width).into_iter().map(styled_urls).collect::<Vec<_>>();
                    block.extend(wrap(
                        "See https://code.claude.com/docs/en/network-config",
                        width,
                    ).into_iter().map(styled_urls));
                    children.push(block);
                } else {
                    if let Some(proxy) = &failure.proxy {
                        let text = format!(
                            "A proxy is configured via {proxy}. Check that it allows connections to the host above. See https://code.claude.com/docs/en/network-config"
                        );
                        children.push(wrap(&text, width).into_iter().map(styled_proxy_tail).collect());
                    }
                    children.push(wrap("Check your internet connection and network settings.", width)
                        .into_iter().map(styled_urls).collect());
                    children.push(wrap(
                        "Claude Code might not be available in your country. Check supported countries at https://anthropic.com/supported-countries",
                        width,
                    ).into_iter().map(styled_urls).collect());
                }
                for (index, child) in children.into_iter().enumerate() {
                    if index > 0 {
                        lines.push(plain(""));
                    }
                    for line in child {
                        let mut spans = vec![Span::raw(" ")];
                        spans.extend(line.spans);
                        lines.push(Line::from(spans));
                    }
                }
            }
        }
    }

    fn base(theme_name: String, api_key: Option<String>) -> Wizard {
        let saved = THEMES.iter().position(|(name, _)| *name == theme_name);
        let active = saved.unwrap_or(usize::MAX);
        let (messages, inbox) = unbounded_channel();
        Wizard {
            assets: Assets::load(),
            cursor: saved.unwrap_or(0),
            active,
            exit: ExitPresses::default(),
            frame: InlineFrame::default(),
            truecolor: crate::daemon_client::color_level(std::io::stdout().is_terminal()) >= 3,
            step: Step::Theme,
            connectivity: None,
            key_choice: 1,
            login_choice: 0,
            console_choice: 0,
            third_choice: 0,
            trust_choice: 0,
            terminal_choice: 0,
            terminal_offer: None,
            terminal_result: None,
            powerup_choice: 0,
            powerup_tour: None,
            model_upgrade: None,
            relaunch: false,
            onboarding_shown: false,
            trust_facts: std::sync::OnceLock::new(),
            backstop: false,
            added: added_folders::Prompts::default(),
            syntax_disabled: false,
            api_key,
            oauth: None,
            oauth_input: String::new(),
            oauth_error: None,
            oauth_copied: None,
            signed_in: false,
            done: false,
            quit: false,
            theme_watch: Default::default(),
            theme_name,
            bedrock_choice: 0,
            vertex_choice: 0,
            text_kind: TextKind::BedrockProfile,
            text: String::new(),
            text_error: None,
            bedrock_method: BedrockMethod::Environment,
            vertex_method: VertexMethod::Adc,
            b_profile: String::new(),
            b_api_key: String::new(),
            b_region: "us-east-1".into(),
            b_access_key_id: String::new(),
            b_secret: String::new(),
            b_session_token: String::new(),
            v_project: String::new(),
            v_key_path: String::new(),
            v_region: "global".into(),
            access_focus: 0,
            access_error: None,
            failed_choice: 0,
            confirm_choice: 0,
            save_error: None,
            session_id: None,
            messages,
            inbox,
            epoch: 0,
            verified: None,
            verified_identity: None,
            discovered: Vec::new(),
            pins: [None, None, None, None],
            pin: None,
            profiles: ListSelect::default(),
            list_hint: None,
            vertex_picked: false,
            projects: Vec::new(),
            project_cursor: 0,
            spinner_start: Instant::now(),
            saved_message: None,
            reading: None,
            abandoned: false,
            last_input: Instant::now(),
            declined: false,
            erase_on_done: false,
            embedded: false,
            agents_only: false,
        }
    }

    fn preview(&self) -> &str {
        THEMES[self.cursor].0
    }

    fn asset(&self) -> Asset {
        self.assets.get(self.preview())
    }

    pub fn set_session_id(&mut self, id: &str) {
        self.session_id = Some(id.to_string());
    }

    pub async fn run(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>,
    ) -> Result<Outcome> {
        let outcome = self.frames(terminal).await;
        // The session's renderer starts from a screen of its own.
        crate::ansi::set_frame_rows(0);
        crate::tui::mark_dialogs_done();
        outcome
    }

    async fn frames(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>,
    ) -> Result<Outcome> {
        let cwd = std::env::current_dir()?;
        if self.step == Step::Connectivity {
            self.connectivity_step(terminal).await?;
        }
        loop {
            if self.done {
                if self.erase_on_done {
                    let height = terminal.size()?.height;
                    let rows = self.frame.visible_rows(height);
                    let mut erase = String::new();
                    let down = rows.saturating_sub(self.frame.parked_row as usize);
                    if down > 0 {
                        erase.push_str(&format!("\x1b[{down}B"));
                    }
                    for row in 0..=rows {
                        erase.push_str("\x1b[2K");
                        erase.push_str(if row < rows { "\x1b[1A" } else { "\x1b[G" });
                    }
                    std::io::Write::write_all(terminal.backend_mut(), erase.as_bytes())?;
                    ratatui::backend::Backend::flush(terminal.backend_mut())?;
                }
                return Ok(Outcome {
                    theme_name: self.theme_name.clone(),
                    quit: false,
                    relaunch: self.relaunch,
                });
            }
            if self.abandoned {
                crossterm::terminal::disable_raw_mode()?;
                std::future::pending::<()>().await;
            }
            if self.declined || self.quit {
                std::io::Write::write_all(terminal.backend_mut(), b"\x1b[?1006l\x1b[?1003l\x1b[?1002l\x1b[?1000l")?;
                let height = terminal.size()?.height;
                self.frame.park_below(terminal, height)?;
                ONBOARDING_EXITING.store(true, std::sync::atomic::Ordering::SeqCst);
                ratatui::backend::Backend::flush(terminal.backend_mut())?;
                if self.step == Step::Trust && !self.backstop {
                    eprint!("\r\n{}\r\n", trust::DECLINED_MESSAGE.replace('\n', "\r\n"));
                }
                if let Some(line) = self.added.exit_line.as_deref().filter(|_| self.step == Step::AddedFolderTrust) {
                    eprint!("\r\n{line}\r\n");
                }
            }
            if self.declined {
                return Err(TerminalDisconnected.into());
            }
            if self.quit {
                return Ok(Outcome {
                    theme_name: self.theme_name.clone(),
                    quit: true,
                    relaunch: false,
                });
            }
            while let Ok(message) = self.inbox.try_recv() {
                self.receive(message);
                tokio::task::yield_now().await;
            }
            // The theme step draws the highlighted theme; later steps the chosen one.
            let on_screen = if matches!(self.step, Step::Theme) { self.preview() } else { self.theme_name.as_str() };
            let auto = on_screen == "auto";
            self.theme_watch.follow(auto);
            self.exit.expire(Instant::now());
            if let Some(finish) = self.model_upgrade.as_mut().and_then(|dialog| dialog.tick(Instant::now())) {
                self.upgrade_finished(finish);
            }
            self.paint(terminal)?;
            if event::poll(Duration::from_millis(40))? {
                let event = event::read()?;
                if !matches!(event, Event::Resize(_, _)) {
                    self.input_arrived();
                }
                self.theme_watch.handle(&event);
                match event {
                    Event::Key(key)
                        if key.kind == KeyEventKind::Press
                            || key.kind == KeyEventKind::Repeat =>
                    {
                        let before = self.step;
                        self.handle_key(key, &cwd).await?;
                        // The trust dialog mounts afresh; the onboarding's
                        // exit timers unmount with it.
                        if self.step == Step::Trust && before != Step::Trust {
                            self.exit = ExitPresses::default();
                        }
                    }
                    Event::Resize(_, _) => {}
                    Event::Paste(text) => match self.step {
                        Step::OAuth => {
                            self.oauth_input.push_str(text.trim());
                            self.oauth_typed_changed();
                        }
                        Step::BedrockText | Step::VertexText => {
                            self.text.push_str(&text);
                            self.text_error = None;
                        }
                        Step::BedrockKeys => match self.access_focus {
                            0 => self.b_access_key_id.push_str(&text),
                            1 => self.b_secret.push_str(&text),
                            2 => self.b_session_token.push_str(&text),
                            _ => {}
                        },
                        _ => {}
                    },
                    _ => {}
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn input_arrived(&mut self) {
        let now = Instant::now();
        if now.duration_since(self.last_input) > Duration::from_millis(5000) {
            use std::io::Write;
            let mut stdout = std::io::stdout();
            let _ = stdout.write_all(b"\x1b(B\x0f\x1b[?2004h");
            let _ = stdout.flush();
        }
        self.last_input = now;
    }

    fn paint(&mut self, terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>) -> Result<()> {
        let size = terminal.size()?;
        let area = Rect::new(0, 0, size.width, size.height);
        let mut lines = self.screen(area);
        if self.truecolor {
            // The theme step colours with the theme under the cursor.
            let shown = if self.step == Step::Theme { self.preview() } else { self.theme_name.as_str() };
            let theme = crate::system_theme::resolve(shown);
            for line in &mut lines {
                truecolor::remap(theme, &mut line.spans);
            }
        }
        self.frame.draw(terminal, area, lines)?;
        self.reading = None;
        Ok(())
    }
}

#[derive(Default)]
pub(crate) struct InlineFrame {
    last_frame: LastFrame,
    on_screen: Buffer,
    parked_row: u16,
}

impl InlineFrame {
    fn visible_rows(&self, height: u16) -> usize {
        self.last_frame.rows.len().saturating_sub(self.last_frame.top).min(height as usize)
    }

    pub(crate) fn park_below(&self, terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>, height: u16) -> Result<()> {
        terminal.set_cursor_position((0, self.visible_rows(height.saturating_sub(1)) as u16))?;
        Ok(())
    }

    pub(crate) fn draw(&mut self, terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>, area: Rect, lines: Vec<Line<'static>>) -> Result<()> {
        use ratatui::backend::Backend;
        use ratatui::widgets::Widget;
        let top = self.last_frame.top;
        let previous = self.last_frame.rows.len();
        let mut given_up = 0u16;
        let backend = terminal.backend_mut();
        if self.last_frame.repaint(&lines, area) {
            PENDING_CLEAR.store(area.height.max(1), std::sync::atomic::Ordering::Relaxed);
            self.on_screen = Buffer::empty(area);
        } else if self.last_frame.top > top {
            let rows = (self.last_frame.top - top) as u16;
            PENDING_SCROLL.store((u32::from(rows) << 16) | u32::from(area.height), std::sync::atomic::Ordering::Relaxed);
            self.on_screen = scrolled(&self.on_screen, area, rows);
        } else if lines.len() < previous {
            // The rows given up are erased from the frame's cursor row (the
            // row below it, or the bottom row) upwards, and again below the
            // frame once it is painted.
            let from = (previous - top).min(area.height.saturating_sub(1) as usize) as u16;
            let count = (previous - lines.len()) as u16;
            PENDING_SHRINK.store((u32::from(from) << 16) | u32::from(count), std::sync::atomic::Ordering::Relaxed);
            given_up = count;
            if self.on_screen.area == area {
                for row in from.saturating_sub(count.saturating_sub(1))..=from {
                    for col in 0..area.width {
                        if let Some(cell) = self.on_screen.cell_mut((col, row)) {
                            cell.reset();
                        }
                    }
                }
            }
        }
        let visible: Vec<Line> = lines.into_iter().skip(self.last_frame.top).take(area.height as usize).collect();
        let rows = visible.len() as u16;
        crate::ansi::set_frame_rows(rows);
        let mut next = Buffer::empty(area);
        Paragraph::new(visible).render(area, &mut next);
        if self.on_screen.area != area {
            self.on_screen = Buffer::empty(area);
        }
        backend.draw(self.on_screen.diff(&next).into_iter())?;
        if given_up > 0 {
            // The frame parks on the row below its last line; the pass erases
            // the rows the previous frame leaves there, as far as the screen
            // reaches.
            let below = given_up.min(area.height.saturating_sub(rows));
            if below > 0 {
                backend.writer_mut().erase_rows_below(rows, below)?;
            }
        }
        let parked = parked_cursor(&next, rows);
        if parked.y < rows && usize::from(rows) > previous.saturating_sub(top) {
            // Reserve the row below the input even at the bottom margin.
            backend.set_cursor_position((0, rows))?;
        }
        self.parked_row = parked.y;
        backend.set_cursor_position(parked)?;
        backend.hide_cursor()?;
        Backend::flush(backend)?;
        self.on_screen = next;
        Ok(())
    }
}

impl Wizard {
    async fn handle_key(&mut self, key: KeyEvent, cwd: &Path) -> Result<()> {
        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
        let exit_key = match key.code {
            KeyCode::Char('c' | 'C') if ctrl => Some(0),
            KeyCode::Char('d' | 'D') if ctrl => Some(1),
            _ => None,
        };
        if let Some(exit_key) = exit_key {
            if self.exit.press(exit_key, Instant::now()) {
                if matches!(self.step, Step::Trust | Step::AddedFolderTrust) {
                    self.declined = true;
                } else {
                    self.abandoned = true;
                }
            }
            return Ok(());
        }
        match self.step {
            Step::Connectivity => {}
            Step::Theme => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.cursor = self.cursor.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.cursor = (self.cursor + 1).min(THEMES.len() - 1);
                }
                KeyCode::Char('t') if ctrl => {
                    self.syntax_disabled = !self.syntax_disabled;
                    config::set_config_setting(
                        "syntaxHighlightingDisabled",
                        serde_json::Value::Bool(self.syntax_disabled),
                    );
                }
                KeyCode::Enter => {
                    let name = self.preview().to_string();
                    config::set_config_setting("theme", serde_json::Value::String(name.clone()));
                    self.theme_name = name;
                    if self.syntax_disabled {
                        config::set_config_setting(
                            "syntaxHighlightingDisabled",
                            serde_json::Value::Bool(true),
                        );
                    }
                    self.advance_from_theme();
                }
                _ => {}
            },
            Step::ModelUpgrade => {
                if let Some(finish) = self.model_upgrade.as_mut().and_then(|dialog| dialog.key(key)) {
                    self.upgrade_finished(finish);
                }
            }
            Step::ApiKey => match key.code {
                KeyCode::Up | KeyCode::Down | KeyCode::Char('k') | KeyCode::Char('j') => {
                    self.key_choice = 1 - self.key_choice;
                }
                KeyCode::Enter => {
                    if let Some(key) = self.api_key.clone() {
                        let approve = self.key_choice == 0;
                        config::record_key_response(&key, approve);
                        if !self.onboarding_shown {
                            self.after_trust();
                        } else if approve {
                            self.signed_in = true;
                            self.step = Step::Security;
                        } else {
                            self.step = Step::Login;
                        }
                    }
                }
                KeyCode::Esc => {
                    if let Some(key) = self.api_key.clone() {
                        config::record_key_response(&key, false);
                    }
                    if self.onboarding_shown {
                        self.step = Step::Login;
                    } else {
                        self.after_trust();
                    }
                }
                _ => {}
            },
            Step::Security => {
                if matches!(key.code, KeyCode::Enter) {
                    self.after_security();
                }
            }
            Step::TerminalSetup => self.terminal_setup_key(key),
            Step::PowerupStep | Step::PowerupTour => self.powerup_key(key),
            Step::Login => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.login_choice = self.login_choice.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.login_choice = (self.login_choice + 1).min(2);
                }
                KeyCode::Enter => match self.login_choice {
                    0 => self.start_oauth(true)?,
                    1 => self.step = Step::ConsoleLogin,
                    _ => self.step = Step::ThirdParty,
                },
                KeyCode::Esc => self.quit = true,
                _ => {}
            },
            Step::ConsoleLogin => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.console_choice = self.console_choice.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.console_choice = (self.console_choice + 1).min(2);
                }
                KeyCode::Enter => match self.console_choice {
                    0 | 1 => self.start_oauth(false)?,
                    _ => self.step = Step::Login,
                },
                KeyCode::Esc => self.step = Step::Login,
                _ => {}
            },
            Step::ThirdParty => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.third_choice = self.third_choice.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.third_choice = (self.third_choice + 1).min(3);
                }
                KeyCode::Enter => match self.third_choice {
                    0 => self.start_provider(Step::BedrockAuth),
                    1 => {
                        crate::platform::opener::spawn_url("https://code.claude.com/docs/en/microsoft-foundry");
                        self.step = Step::Login;
                    }
                    2 => self.start_provider(Step::VertexAuth),
                    _ => self.step = Step::Login,
                },
                KeyCode::Esc => self.step = Step::Login,
                _ => {}
            },
            Step::BedrockAuth => {
                if key.code == KeyCode::Esc {
                    self.step = Step::ThirdParty;
                } else if let Some(choice) = menu_key(&mut self.bedrock_choice, 4, key) {
                    match choice {
                        0 => {
                            self.bedrock_method = BedrockMethod::Profile;
                            self.enter_profile();
                        }
                        1 => {
                            self.bedrock_method = BedrockMethod::ApiKey;
                            self.enter_text(TextKind::BedrockApiKey);
                        }
                        2 => {
                            self.bedrock_method = BedrockMethod::Keys;
                            self.access_focus = 0;
                            self.access_error = None;
                            self.step = Step::BedrockKeys;
                        }
                        _ => {
                            self.bedrock_method = BedrockMethod::Environment;
                            self.enter_text(TextKind::BedrockRegion);
                        }
                    }
                }
            }
            Step::VertexAuth => {
                if key.code == KeyCode::Esc {
                    self.step = Step::ThirdParty;
                } else if let Some(choice) = menu_key(&mut self.vertex_choice, 3, key) {
                    self.vertex_picked = true;
                    match choice {
                        0 => {
                            self.vertex_method = VertexMethod::Adc;
                            self.enter_project();
                        }
                        1 => {
                            self.vertex_method = VertexMethod::ServiceAccount;
                            self.enter_text(TextKind::VertexKeyPath);
                        }
                        _ => {
                            self.vertex_method = VertexMethod::Environment;
                            self.enter_project();
                        }
                    }
                }
            }
            Step::BedrockText | Step::VertexText => match key.code {
                KeyCode::Enter => self.commit_text(),
                KeyCode::Backspace => {
                    self.text.pop();
                    self.text_error = None;
                }
                KeyCode::Char(c) if !ctrl => {
                    self.text.push(c);
                    self.text_error = None;
                }
                KeyCode::Esc => self.back_from_text(),
                _ => {}
            },
            Step::BedrockKeys => match key.code {
                KeyCode::Up | KeyCode::Char('k') => {
                    self.access_focus = self.access_focus.saturating_sub(1);
                }
                KeyCode::Down | KeyCode::Char('j') => {
                    self.access_focus = (self.access_focus + 1).min(3);
                }
                KeyCode::Enter => {
                    if self.access_focus < 3 {
                        self.access_focus += 1;
                        self.access_error = None;
                    } else if self.b_access_key_id.trim().is_empty() {
                        self.access_error = Some("Access key ID is required".into());
                    } else if self.b_secret.trim().is_empty() {
                        self.access_error = Some("Secret access key is required".into());
                    } else {
                        self.access_error = None;
                        self.enter_text(TextKind::BedrockRegion);
                    }
                }
                KeyCode::Backspace => match self.access_focus {
                    0 => {
                        self.b_access_key_id.pop();
                    }
                    1 => {
                        self.b_secret.pop();
                    }
                    2 => {
                        self.b_session_token.pop();
                    }
                    _ => {}
                },
                KeyCode::Char(c) if !ctrl => match self.access_focus {
                    0 => self.b_access_key_id.push(c),
                    1 => self.b_secret.push(c),
                    2 => self.b_session_token.push(c),
                    _ => {}
                },
                KeyCode::Esc => self.back_to_auth(),
                _ => {}
            },
            Step::BedrockProfilePick => match key.code {
                KeyCode::Up | KeyCode::Char('k') => self.profiles.prev(),
                KeyCode::Down | KeyCode::Char('j') => self.profiles.next(),
                KeyCode::Enter => self.pick_profile(self.profiles.focus),
                KeyCode::Esc => self.back_to_auth(),
                code => {
                    if let Some(index) = self.profiles.digit(code) {
                        self.pick_profile(index);
                    }
                }
            },
            Step::VertexProjectPick => {
                let last = self.projects.len();
                match (key.code, ctrl) {
                    (KeyCode::Up, _) | (KeyCode::Char('k'), false) | (KeyCode::Char('p'), true) => {
                        self.project_cursor = self.project_cursor.saturating_sub(1);
                    }
                    (KeyCode::Down, _) | (KeyCode::Char('j'), false) | (KeyCode::Char('n'), true) => {
                        self.project_cursor = (self.project_cursor + 1).min(last);
                    }
                    (KeyCode::PageUp, _) => self.page_projects(false),
                    (KeyCode::PageDown, _) => self.page_projects(true),
                    (KeyCode::Home, _) => self.project_cursor = 0,
                    (KeyCode::End, _) => self.project_cursor = last,
                    (KeyCode::Enter, _) => self.pick_project(),
                    (KeyCode::Esc, _) => self.back_from_project(),
                    _ => {}
                }
            }
            Step::BedrockVerify | Step::VertexVerify => self.verify_key(key.code),
            Step::BedrockPin | Step::VertexPin => self.summary_key(key.code),
            Step::BedrockPinTier | Step::VertexPinTier => self.picker_key(key.code),
            Step::BedrockConfirm | Step::VertexConfirm => match key.code {
                KeyCode::Up | KeyCode::Down | KeyCode::Char('k') | KeyCode::Char('j') => {
                    self.confirm_choice = 1 - self.confirm_choice;
                }
                KeyCode::Enter | KeyCode::Char('1') | KeyCode::Char('2') => {
                    let choice = match key.code {
                        KeyCode::Char('1') => 0,
                        KeyCode::Char('2') => 1,
                        _ => self.confirm_choice,
                    };
                    if choice == 0 {
                        self.save_provider(self.wizard_provider());
                    } else {
                        self.save_error = None;
                        self.enter_pin();
                    }
                }
                KeyCode::Esc => {
                    self.save_error = None;
                    self.enter_pin();
                }
                _ => {}
            },
            Step::Saved => {
                if matches!(key.code, KeyCode::Enter) {
                    self.step = Step::Trust;
                }
            }
            Step::OAuth => match key.code {
                KeyCode::Enter => self.submit_oauth().await?,
                KeyCode::Backspace => {
                    self.oauth_input.pop();
                }
                KeyCode::Char(c) => {
                    self.oauth_input.push(c);
                    self.oauth_typed_changed();
                }
                KeyCode::Esc => {
                    self.oauth = None;
                    self.oauth_input.clear();
                    self.step = Step::Login;
                }
                _ => {}
            },
            Step::Trust => match key.code {
                KeyCode::Up | KeyCode::Down | KeyCode::Char('k') | KeyCode::Char('j') => {
                    self.trust_choice = 1 - self.trust_choice;
                }
                KeyCode::Enter => {
                    if self.trust_choice == 1 {
                        // The home folder is trusted for this session only.
                        if self.trust_facts.get().is_some_and(|facts| facts.is_home) {
                            config::trust_session();
                        } else {
                            config::trust_project(cwd);
                            if self.backstop {
                                // `T.save` then the grants count: the settings are read again.
                                config::lift_folder_gate(cwd);
                                config::reload_settings();
                            }
                        }
                        let _ = config::machine_id();
                        self.after_trust();
                    } else if self.backstop {
                        // `gated_grants_backstop_declined`: the session goes on
                        // with the grants held off.
                        self.after_trust();
                    } else {
                        self.declined = true;
                    }
                }
                KeyCode::Esc if self.backstop => self.after_trust(),
                KeyCode::Esc => self.quit = true,
                _ => {}
            },
            Step::AddedFolderTrust => {
                if !self.added.armed() {
                    return Ok(());
                }
                let answer = match key.code {
                    KeyCode::Up => {
                        self.added.choice = 0;
                        None
                    }
                    KeyCode::Down => {
                        self.added.choice = 1;
                        None
                    }
                    KeyCode::Enter => Some(self.added.answer(self.added.choice == 1, true)),
                    KeyCode::Esc => Some(self.added.answer(false, false)),
                    _ => None,
                };
                match answer {
                    Some(added_folders::Answer::Next) => self.after_trust(),
                    Some(added_folders::Answer::Exit) => self.declined = true,
                    None => {}
                }
            }
        }
        Ok(())
    }

    fn after_security(&mut self) {
        match crate::terminal_setup::onboarding_offer() {
            Some(offer) => {
                self.terminal_offer = Some(offer);
                self.terminal_choice = 0;
                self.step = Step::TerminalSetup;
            }
            None => self.finish_onboarding(),
        }
    }

    fn finish_onboarding(&mut self) {
        config::mark_onboarding_complete();
        let cwd = std::env::current_dir().unwrap_or_default();
        if crate::demo_mode::claubbit() || (config::project_trusted(crate::worktree_launch::launch_dir().unwrap_or(&cwd)) && !self.backstop) {
            self.after_trust();
        } else {
            self.step = Step::Trust;
        }
    }

    fn after_trust(&mut self) {
        if self.agents_only {
            self.erase_on_done = true;
            self.done = true;
            return;
        }
        if self.added.next(self.onboarding_shown) {
            self.step = Step::AddedFolderTrust;
            self.exit = ExitPresses::default();
            return;
        }
        if self.added.start_without() {
            self.erase_on_done = true;
            self.relaunch = true;
            self.done = true;
            return;
        }
        if self.onboarding_shown && powerup_arm() == "step" {
            self.powerup_choice = 0;
            self.step = Step::PowerupStep;
        } else if !self.onboarding_shown && matches!(self.step, Step::Trust | Step::AddedFolderTrust) && Wizard::env_key_pending() {
            self.step = Step::ApiKey;
        } else if self.step != Step::ModelUpgrade && crate::model::upgrade::has_pending() {
            self.model_upgrade = crate::model::upgrade::take_dialog();
            self.step = Step::ModelUpgrade;
        } else {
            self.erase_on_done = matches!(self.step, Step::Security | Step::Trust | Step::AddedFolderTrust | Step::ApiKey);
            self.done = true;
        }
    }

    fn upgrade_finished(&mut self, finish: crate::model::upgrade::Finish) {
        self.model_upgrade = None;
        self.relaunch = finish == crate::model::upgrade::Finish::Relaunch;
        self.erase_on_done = true;
        self.done = true;
    }

    fn powerup_key(&mut self, key: KeyEvent) {
        if self.step == Step::PowerupTour {
            if let Some(dialog) = self.powerup_tour.as_mut() {
                if dialog.key(key).is_some() {
                    self.done = true;
                }
            }
            return;
        }
        match key.code {
            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('k') | KeyCode::Char('j') => {
                self.powerup_choice = 1 - self.powerup_choice;
            }
            KeyCode::Char('1') => self.start_powerup_tour(),
            KeyCode::Char('2') | KeyCode::Esc => self.done = true,
            KeyCode::Enter => {
                if self.powerup_choice == 0 {
                    self.start_powerup_tour();
                } else {
                    self.done = true;
                }
            }
            _ => {}
        }
    }

    fn start_powerup_tour(&mut self) {
        self.powerup_tour = Some(crate::tui::powerup_panel::Dialog::new());
        self.step = Step::PowerupTour;
    }

    fn terminal_setup_key(&mut self, key: KeyEvent) {
        if self.terminal_result.is_some() {
            if matches!(key.code, KeyCode::Enter) {
                self.finish_onboarding();
            }
            return;
        }
        match key.code {
            KeyCode::Up | KeyCode::Down | KeyCode::Tab | KeyCode::BackTab | KeyCode::Char('k') | KeyCode::Char('j') => {
                self.terminal_choice = 1 - self.terminal_choice;
            }
            KeyCode::Char('1') => self.install_terminal_setup(),
            KeyCode::Char('2') | KeyCode::Esc => self.finish_onboarding(),
            KeyCode::Enter => {
                if self.terminal_choice == 0 {
                    self.install_terminal_setup();
                } else {
                    self.finish_onboarding();
                }
            }
            _ => {}
        }
    }

    fn install_terminal_setup(&mut self) {
        let theme = crate::tui::markdown::Theme::for_name(&self.theme_name);
        let level = |color: Color| match color {
            Color::Rgb(r, g, b) if !self.truecolor => Color::Indexed(crate::ansi::ansi256(r, g, b)),
            color => color,
        };
        let palette = crate::terminal_setup::Palette::new(level(theme.success), level(theme.warning));
        let shown = match crate::terminal_setup::run(palette) {
            Ok(text) => text.trim().to_string(),
            Err(message) => format!(
                "{}\nTo try again, run /terminal-setup",
                crate::terminal_setup::paint_error(level(theme.error), &message)
            ),
        };
        if shown.is_empty() {
            self.finish_onboarding();
        } else {
            self.terminal_result = Some(shown);
        }
    }

    fn enter_text(&mut self, kind: TextKind) {
        self.text_kind = kind;
        self.text = match kind {
            TextKind::BedrockProfile => self.b_profile.clone(),
            TextKind::BedrockApiKey => self.b_api_key.clone(),
            TextKind::BedrockRegion => self.b_region.clone(),
            TextKind::VertexProject => self.v_project.clone(),
            TextKind::VertexKeyPath => self.v_key_path.clone(),
            TextKind::VertexRegion => self.v_region.clone(),
        };
        self.text_error = None;
        self.step = match kind {
            TextKind::BedrockProfile | TextKind::BedrockApiKey | TextKind::BedrockRegion => {
                Step::BedrockText
            }
            _ => Step::VertexText,
        };
    }

    fn commit_text(&mut self) {
        let value = self.text.trim().to_string();
        if value.is_empty() {
            self.text_error = Some(self.text_kind.required().into());
            return;
        }
        self.text_error = None;
        match self.text_kind {
            TextKind::BedrockProfile => {
                self.b_profile = value;
                self.enter_text(TextKind::BedrockRegion);
            }
            TextKind::BedrockApiKey => {
                self.b_api_key = value;
                self.enter_text(TextKind::BedrockRegion);
            }
            TextKind::BedrockRegion => {
                self.b_region = value;
                self.start_verify(Step::BedrockVerify);
            }
            TextKind::VertexProject => {
                self.v_project = value;
                self.enter_text(TextKind::VertexRegion);
            }
            TextKind::VertexKeyPath => {
                self.v_key_path = if value == "~" || value.starts_with("~/") {
                    format!("{}{}", dirs::home_dir().unwrap_or_default().display(), &value[1..])
                } else {
                    value
                };
                self.enter_project();
            }
            TextKind::VertexRegion => {
                self.v_region = value;
                self.start_verify(Step::VertexVerify);
            }
        }
    }

    fn back_from_text(&mut self) {
        match self.text_kind {
            TextKind::BedrockProfile | TextKind::BedrockApiKey => self.back_to_auth(),
            TextKind::BedrockRegion => match self.bedrock_method {
                BedrockMethod::Profile => self.enter_profile(),
                BedrockMethod::ApiKey => self.enter_text(TextKind::BedrockApiKey),
                BedrockMethod::Keys => {
                    self.access_error = None;
                    self.access_focus = 0;
                    self.step = Step::BedrockKeys;
                }
                BedrockMethod::Environment => self.back_to_auth(),
            },
            TextKind::VertexKeyPath => self.back_to_auth(),
            TextKind::VertexProject => self.back_from_project(),
            TextKind::VertexRegion => self.enter_project(),
        }
    }

    fn provider_env(&self, provider: Provider) -> Vec<(&'static str, Option<String>)> {
        let mut env: Vec<(&'static str, Option<String>)> = Vec::new();
        let set = |value: &str| Some(value.to_string());
        match provider {
            Provider::Bedrock => {
                env.push(("CLAUDE_CODE_USE_BEDROCK", set("1")));
                for name in ["CLAUDE_CODE_USE_VERTEX", "CLAUDE_CODE_USE_FOUNDRY", "CLAUDE_CODE_USE_ANTHROPIC_AWS", "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD"] {
                    env.push((name, None));
                }
                env.push(("AWS_REGION", set(&self.b_region)));
                let (mut profile, mut bearer, mut key_id, mut secret, mut token) = (None, None, None, None, None);
                match self.bedrock_method {
                    BedrockMethod::Profile => profile = set(&self.b_profile),
                    BedrockMethod::ApiKey => bearer = set(&self.b_api_key),
                    BedrockMethod::Keys => {
                        key_id = set(self.b_access_key_id.trim());
                        secret = set(self.b_secret.trim());
                        token = Some(self.b_session_token.trim().to_string()).filter(|token| !token.is_empty());
                    }
                    BedrockMethod::Environment => {}
                }
                env.push(("AWS_PROFILE", profile));
                env.push(("AWS_BEARER_TOKEN_BEDROCK", bearer));
                env.push(("AWS_ACCESS_KEY_ID", key_id));
                env.push(("AWS_SECRET_ACCESS_KEY", secret));
                env.push(("AWS_SESSION_TOKEN", token));
            }
            Provider::Vertex => {
                env.push(("CLAUDE_CODE_USE_VERTEX", set("1")));
                for name in [
                    "CLAUDE_CODE_USE_BEDROCK",
                    "CLAUDE_CODE_USE_FOUNDRY",
                    "CLAUDE_CODE_USE_ANTHROPIC_AWS",
                    "CLAUDE_CODE_USE_ANTHROPIC_GOOGLE_CLOUD",
                    "CLAUDE_CODE_USE_MANTLE",
                ] {
                    env.push((name, None));
                }
                env.push(("ANTHROPIC_VERTEX_PROJECT_ID", set(&self.v_project)));
                env.push(("CLOUD_ML_REGION", set(&self.v_region)));
                env.push((
                    "GOOGLE_APPLICATION_CREDENTIALS",
                    (self.vertex_method == VertexMethod::ServiceAccount).then(|| self.v_key_path.clone()),
                ));
            }
        }
        for (index, name) in
            ["ANTHROPIC_DEFAULT_SONNET_MODEL", "ANTHROPIC_DEFAULT_OPUS_MODEL", "ANTHROPIC_DEFAULT_HAIKU_MODEL", "ANTHROPIC_DEFAULT_FABLE_MODEL"]
                .into_iter()
                .enumerate()
        {
            env.push((name, self.pins[index].clone()));
        }
        env.push(("ANTHROPIC_SMALL_FAST_MODEL", None));
        env
    }

    fn save_provider(&mut self, provider: Provider) {
        self.save_error = None;
        if let Err(error) = config::set_user_env(self.provider_env(provider)) {
            let reason = if error.to_string().starts_with("refusing to replace symlinked settings file") {
                "Symlink blocked".to_string()
            } else if let Some(code) = error.downcast_ref::<std::io::Error>().and_then(|error| error.raw_os_error()) {
                std::io::Error::from_raw_os_error(code).to_string()
            } else {
                "settings write failed".to_string()
            };
            let reason: String = reason.chars().map(|ch| if ch.is_control() { ' ' } else { ch }).collect();
            self.save_error = Some(format!("{reason}: settings.json not saved"));
            return;
        }
        let path = config::config_dir().join("settings.json");
        config::mark_onboarding_complete();
        let shown = path.display().to_string();
        let message = match provider {
            Provider::Bedrock if self.bedrock_method == BedrockMethod::Profile => format!(
                "Bedrock configuration saved to {shown}. When your SSO session expires (typically 8 hours), run `aws sso login --profile {}` — Claude Code picks up refreshed credentials automatically.",
                self.b_profile
            ),
            Provider::Bedrock => format!("Bedrock configuration saved to {shown}."),
            Provider::Vertex if self.vertex_method == VertexMethod::Adc => format!(
                "Vertex AI configuration saved to {shown}. When your ADC token expires, run `gcloud auth application-default login` — Claude Code picks up refreshed credentials automatically."
            ),
            Provider::Vertex => format!("Vertex AI configuration saved to {shown}."),
        };
        self.saved_message = Some(message);
        self.step = Step::Saved;
    }

    fn wizard_provider(&self) -> Provider {
        match self.step {
            Step::VertexAuth | Step::VertexProjectPick | Step::VertexText | Step::VertexVerify | Step::VertexPin | Step::VertexPinTier | Step::VertexConfirm => {
                Provider::Vertex
            }
            _ => Provider::Bedrock,
        }
    }

    fn bedrock(&self) -> provider::Bedrock {
        let auth = match self.bedrock_method {
            BedrockMethod::Profile => provider::BedrockAuth::Profile(self.b_profile.clone()),
            BedrockMethod::ApiKey => provider::BedrockAuth::Bearer(self.b_api_key.clone()),
            BedrockMethod::Keys => provider::BedrockAuth::Keys {
                id: self.b_access_key_id.trim().to_string(),
                secret: self.b_secret.trim().to_string(),
                token: Some(self.b_session_token.trim().to_string()).filter(|token| !token.is_empty()),
            },
            BedrockMethod::Environment => provider::BedrockAuth::Environment,
        };
        provider::Bedrock { auth, region: self.b_region.clone(), session_id: self.session_id.clone() }
    }

    fn vertex(&self) -> provider::Vertex {
        let auth = match self.vertex_method {
            VertexMethod::Adc => provider::VertexAuth::Adc,
            VertexMethod::ServiceAccount => provider::VertexAuth::ServiceAccount(self.v_key_path.clone()),
            VertexMethod::Environment => provider::VertexAuth::Environment,
        };
        provider::Vertex { auth, project: self.v_project.clone(), region: self.v_region.clone(), session_id: self.session_id.clone() }
    }

    fn enter_profile(&mut self) {
        self.reading = Some(("AWS profile", "Reading ~/.aws/config…"));
        let names = provider::aws_profiles();
        let too_many = names.len() > LIST_LIMIT;
        let stale = !self.b_profile.is_empty() && !names.contains(&self.b_profile);
        if names.is_empty() || too_many || stale {
            self.list_hint = None;
            if too_many {
                let bedrock = names.iter().find(|name| name.to_lowercase().contains("bedrock")).cloned();
                if self.b_profile.is_empty() {
                    if let Some(name) = &bedrock {
                        self.b_profile = name.clone();
                    }
                }
                self.list_hint = Some((names.len(), bedrock));
            }
            self.enter_text(TextKind::BedrockProfile);
            return;
        }
        let mut values = names;
        values.push(String::new());
        self.profiles = ListSelect::new(values);
        self.step = Step::BedrockProfilePick;
    }

    fn pick_profile(&mut self, index: usize) {
        match self.profiles.values.get(index) {
            Some(name) if !name.is_empty() => {
                self.b_profile = name.clone();
                self.enter_text(TextKind::BedrockRegion);
            }
            Some(_) => {
                self.list_hint = None;
                self.enter_text(TextKind::BedrockProfile);
            }
            None => {}
        }
    }

    fn start_provider(&mut self, step: Step) {
        self.b_profile.clear();
        self.b_api_key.clear();
        self.b_region = "us-east-1".into();
        self.b_access_key_id.clear();
        self.b_secret.clear();
        self.b_session_token.clear();
        self.v_project.clear();
        self.v_key_path.clear();
        self.v_region = "global".into();
        self.bedrock_method = BedrockMethod::Environment;
        self.vertex_method = VertexMethod::Adc;
        self.vertex_picked = false;
        self.list_hint = None;
        self.verified_identity = None;
        self.discovered.clear();
        self.pins = [None, None, None, None];
        self.bedrock_choice = 0;
        self.vertex_choice = 0;
        self.step = step;
    }

    fn back_to_auth(&mut self) {
        if self.wizard_provider() == Provider::Bedrock {
            self.bedrock_choice = 0;
            self.step = Step::BedrockAuth;
        } else {
            self.vertex_choice = 0;
            self.step = Step::VertexAuth;
        }
    }

    fn enter_project(&mut self) {
        self.reading = Some(("GCP project", "Reading ~/.config/gcloud…"));
        let names = gcloud_projects();
        let too_many = names.len() > LIST_LIMIT;
        let stale = !self.v_project.is_empty() && !names.contains(&self.v_project);
        self.list_hint = too_many.then_some((names.len(), None));
        if names.is_empty() || too_many || stale {
            self.enter_text(TextKind::VertexProject);
            return;
        }
        self.project_cursor = names.iter().position(|name| *name == self.v_project).unwrap_or(0);
        self.projects = names;
        self.step = Step::VertexProjectPick;
    }

    fn pick_project(&mut self) {
        match self.projects.get(self.project_cursor) {
            Some(name) => {
                self.v_project = name.clone();
                self.enter_text(TextKind::VertexRegion);
            }
            None => {
                self.list_hint = None;
                self.enter_text(TextKind::VertexProject);
            }
        }
    }

    fn back_from_project(&mut self) {
        if self.vertex_method == VertexMethod::ServiceAccount {
            self.enter_text(TextKind::VertexKeyPath);
        } else {
            self.back_to_auth();
        }
    }

    fn page_projects(&mut self, down: bool) {
        let (width, height) = crossterm::terminal::size().unwrap_or((80, 24));
        let rows = self.project_rows(&Rect::new(0, 0, width, height));
        let count = self.projects.len() + 1;
        let markers = usize::from(rows >= 3 && count > rows);
        let (start, end, _) = list_window(count, self.project_cursor, rows, markers);
        if end - start >= count {
            return;
        }
        let step = if rows.saturating_sub(2 * markers) <= 1 { 1 } else { end - start };
        self.project_cursor = if down {
            (self.project_cursor + step).min(count - 1)
        } else {
            self.project_cursor.saturating_sub(step)
        };
    }

    fn start_verify(&mut self, step: Step) {
        self.step = step;
        self.epoch += 1;
        self.verified = None;
        self.failed_choice = 0;
        self.spinner_start = Instant::now();
        let (epoch, tx) = (self.epoch, self.messages.clone());
        if step == Step::BedrockVerify {
            let bedrock = self.bedrock();
            tokio::spawn(async move {
                let _ = tx.send(Message::Verified(epoch, bedrock.verify().await));
            });
        } else {
            let vertex = self.vertex();
            tokio::spawn(async move {
                let _ = tx.send(Message::Verified(epoch, vertex.verify().await));
            });
        }
    }

    fn spawn_probe(&self, model: String, report: impl FnOnce(Probe) -> Message + Send + 'static) {
        let tx = self.messages.clone();
        match self.wizard_provider() {
            Provider::Bedrock => {
                let bedrock = self.bedrock();
                tokio::spawn(async move {
                    let _ = tx.send(report(bedrock.probe(&model).await));
                });
            }
            Provider::Vertex => {
                let vertex = self.vertex();
                tokio::spawn(async move {
                    let _ = tx.send(report(vertex.probe(&model).await));
                });
            }
        }
    }

    fn enter_pin(&mut self) {
        let provider = self.wizard_provider();
        self.step = if provider == Provider::Bedrock { Step::BedrockPin } else { Step::VertexPin };
        self.epoch += 1;
        self.spinner_start = Instant::now();
        let tiers = match provider {
            Provider::Bedrock => provider::bedrock_tiers(&self.discovered, &self.b_region),
            Provider::Vertex => provider::vertex_tiers(),
        };
        let mut pin = PinStep {
            epoch: self.epoch,
            tiers,
            existing: provider::existing_pins(),
            states: [None; 4],
            summary: ListSelect::default(),
            picker: None,
        };
        pin.summary = ListSelect::new(pin.options());
        for tier in 0..4 {
            let (epoch, model) = (self.epoch, pin.tiers[tier].0.clone());
            let tag = model.clone();
            self.spawn_probe(model, move |result| Message::Summary(epoch, tier, tag, result));
        }
        self.pin = Some(pin);
    }

    fn receive(&mut self, message: Message) {
        match message {
            Message::Verified(epoch, result) if epoch == self.epoch => {
                match &result {
                    Verified::Ok { identity, profiles, .. } => {
                        self.verified_identity = Some(identity.clone());
                        self.discovered = profiles.clone();
                    }
                    Verified::Failed { .. } => {
                        self.verified_identity = None;
                        self.discovered = Vec::new();
                    }
                }
                self.verified = Some(result);
            }
            Message::Summary(epoch, tier, model, result) => {
                if let Some(pin) = self.pin.as_mut().filter(|pin| pin.epoch == epoch) {
                    if pin.tiers[tier].0 == model {
                        pin.states[tier] = Some(result);
                        let options = pin.options();
                        pin.summary.sync(options);
                    }
                }
            }
            Message::Candidate(epoch, model, result) if epoch == self.epoch => {
                let preferred = self.wizard_provider() == Provider::Vertex;
                let Some(pin) = self.pin.as_mut() else { return };
                let current = pin.picker.as_ref().map(|picker| pin.tiers[picker.tier].clone());
                let Some(picker) = pin.picker.as_mut() else { return };
                if let Some(index) = picker.ids.iter().position(|id| *id == model) {
                    picker.states[index] = Some(result);
                }
                if !picker.settled && picker.states.iter().all(Option::is_some) {
                    picker.settled = true;
                    let mut order: Vec<(String, Option<Probe>)> = picker.ids.iter().cloned().zip(picker.states.iter().copied()).collect();
                    order.sort_by_key(|(_, state)| !matches!(state, Some(Ok(()))));
                    picker.ids = order.iter().map(|(id, _)| id.clone()).collect();
                    picker.states = order.iter().map(|(_, state)| *state).collect();
                    picker.select = ListSelect::new(picker.ids.clone());
                    let (current, fallback) = current.unwrap_or_default();
                    let works = |id: &str| matches!(picker.state(id), Some(Ok(())));
                    picker.default = if preferred && works(&current) {
                        Some(current)
                    } else if preferred && works(&fallback) {
                        Some(fallback)
                    } else {
                        picker.ids.iter().find(|id| works(id)).cloned()
                    };
                }
            }
            _ => {}
        }
    }

    fn verify_key(&mut self, code: KeyCode) {
        let back = |wizard: &mut Wizard| {
            if wizard.step == Step::BedrockVerify {
                wizard.enter_text(TextKind::BedrockRegion);
            } else {
                wizard.enter_text(TextKind::VertexRegion);
            }
        };
        match &self.verified {
            None => {}
            Some(Verified::Ok { .. }) => match code {
                KeyCode::Enter | KeyCode::Char('1') => self.enter_pin(),
                KeyCode::Esc => back(self),
                _ => {}
            },
            Some(Verified::Failed { .. }) => match code {
                KeyCode::Up | KeyCode::Down | KeyCode::Left | KeyCode::Right | KeyCode::Tab | KeyCode::Char('k') | KeyCode::Char('j') => {
                    self.failed_choice = 1 - self.failed_choice;
                }
                KeyCode::Enter if self.failed_choice == 1 => self.enter_pin(),
                KeyCode::Enter | KeyCode::Esc => back(self),
                _ => {}
            },
        }
    }

    fn summary_key(&mut self, code: KeyCode) {
        let Some(pin) = self.pin.as_mut() else { return };
        let choice = match code {
            KeyCode::Up | KeyCode::Char('k') => {
                pin.summary.prev();
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                pin.summary.next();
                return;
            }
            KeyCode::Esc => {
                let step = if self.wizard_provider() == Provider::Bedrock { Step::BedrockVerify } else { Step::VertexVerify };
                self.pin = None;
                self.start_verify(step);
                return;
            }
            KeyCode::Enter => pin.summary.focused().map(str::to_string),
            other => pin.summary.digit(other).map(|index| pin.summary.values[index].clone()),
        };
        match choice.as_deref() {
            Some("manual") => self.open_picker(0),
            Some(choice @ ("pin" | "pin1m")) => {
                let long = choice == "pin1m";
                self.pins = std::array::from_fn(|tier| {
                    pin.ok(tier).then(|| {
                        let model = &pin.tiers[tier].0;
                        if long && provider::supports_1m(model) {
                            provider::with_1m(model)
                        } else {
                            model.clone()
                        }
                    })
                });
                self.enter_confirm();
            }
            Some("skip") => {
                self.pins = [None, None, None, None];
                self.enter_confirm();
            }
            _ => {}
        }
    }

    fn enter_confirm(&mut self) {
        self.save_error = None;
        self.confirm_choice = 0;
        self.pin = None;
        self.step = if self.wizard_provider() == Provider::Bedrock { Step::BedrockConfirm } else { Step::VertexConfirm };
    }

    fn open_picker(&mut self, tier: usize) {
        let provider = self.wizard_provider();
        let Some(pin) = self.pin.as_mut() else { return };
        let mut ids = match provider {
            Provider::Bedrock => provider::bedrock_candidates(&self.discovered, tier),
            Provider::Vertex => provider::vertex_candidates(tier),
        };
        let (current, fallback) = pin.tiers[tier].clone();
        for extra in [Some(fallback), Some(current.clone()), pin.existing[tier].clone()].into_iter().flatten() {
            if !ids.contains(&extra) {
                ids.push(extra);
            }
        }
        pin.picker = Some(Picker {
            tier,
            states: vec![None; ids.len()],
            select: ListSelect::new(ids.clone()),
            ids: ids.clone(),
            settled: false,
            default: Some(current),
        });
        self.step = if provider == Provider::Bedrock { Step::BedrockPinTier } else { Step::VertexPinTier };
        self.epoch += 1;
        for model in ids {
            let (epoch, tag) = (self.epoch, model.clone());
            self.spawn_probe(model, move |result| Message::Candidate(epoch, tag, result));
        }
    }

    fn picker_key(&mut self, code: KeyCode) {
        let Some(picker) = self.pin.as_mut().and_then(|pin| pin.picker.as_mut()) else { return };
        let picked = match code {
            KeyCode::Up | KeyCode::Char('k') => {
                picker.select.prev();
                return;
            }
            KeyCode::Down | KeyCode::Char('j') => {
                picker.select.next();
                return;
            }
            KeyCode::Esc => None,
            KeyCode::Enter => Some(picker.select.focused().map(str::to_string)),
            other => match picker.select.digit(other) {
                Some(index) => Some(picker.select.values.get(index).cloned()),
                None => return,
            },
        };
        let tier = picker.tier;
        match picked {
            Some(Some(model)) => {
                if let Some(pin) = self.pin.as_mut() {
                    if pin.tiers[tier].0 != model {
                        pin.tiers[tier].0 = model.clone();
                        pin.states[tier] = None;
                        let (epoch, tag) = (pin.epoch, model.clone());
                        self.spawn_probe(model, move |result| Message::Summary(epoch, tier, tag, result));
                    }
                }
                if tier + 1 < 4 {
                    self.open_picker(tier + 1);
                } else {
                    self.close_picker();
                }
            }
            Some(None) => {}
            None => self.close_picker(),
        }
    }

    fn close_picker(&mut self) {
        let provider = self.wizard_provider();
        if let Some(pin) = self.pin.as_mut() {
            pin.picker = None;
            pin.summary = ListSelect::new(pin.options());
        }
        self.step = if provider == Provider::Bedrock { Step::BedrockPin } else { Step::VertexPin };
    }

    fn start_oauth(&mut self, claude_ai: bool) -> Result<()> {
        self.oauth = Some(OauthFlow::begin(claude_ai)?);
        self.oauth_input.clear();
        self.oauth_error = None;
        self.oauth_copied = None;
        self.step = Step::OAuth;
        Ok(())
    }

    fn oauth_typed_changed(&mut self) {
        if self.oauth_input.is_empty() || !self.oauth_input.chars().all(|ch| ch == 'c') {
            return;
        }
        self.oauth_input.clear();
        if let Some(flow) = &self.oauth {
            let via = crate::tui::login_dialog::copy_url(&crate::oauth::sign_in_link(&flow.url));
            self.oauth_copied = Some((via, Instant::now()));
        }
    }

    async fn submit_oauth(&mut self) -> Result<()> {
        let Some(flow) = self.oauth.take() else {
            return Ok(());
        };
        match flow.complete(&self.oauth_input).await {
            Ok(()) => {
                self.signed_in = true;
                self.oauth_input.clear();
                self.oauth_error = None;
                self.step = Step::Security;
            }
            Err(failure) => {
                self.oauth_error = Some(match failure {
                    OauthFailure::InvalidCode => "Invalid code. Please make sure the full code was copied.".into(),
                    OauthFailure::Failed(error) => format!("Login failed: {error}"),
                });
                self.oauth = Some(flow);
            }
        }
        Ok(())
    }

    fn advance_from_theme(&mut self) {
        if let Some(key) = self.api_key.clone() {
            match config::key_response(&key) {
                Some(true) => {
                    self.signed_in = true;
                    self.step = Step::Security;
                    return;
                }
                Some(false) => {
                    self.step = Step::Login;
                    return;
                }
                None => {
                    self.step = Step::ApiKey;
                    return;
                }
            }
        }
        if self.signed_in {
            self.step = Step::Security;
        } else {
            self.step = Step::Login;
        }
    }

    async fn connectivity_step(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<OnboardingWriter>>,
    ) -> Result<()> {
        let start = Instant::now();
        let check = Wizard::connectivity_check();
        tokio::pin!(check);
        let mut spinner = false;
        loop {
            if !spinner && start.elapsed() >= std::time::Duration::from_secs(1) {
                self.connectivity = Some(Connectivity::Checking);
                self.paint(terminal)?;
                spinner = true;
            }
            tokio::select! {
                result = &mut check => {
                    match result {
                        None => {
                            self.connectivity = None;
                            self.step = Step::Theme;
                            return Ok(());
                        }
                        Some(failure) => {
                            self.connectivity = Some(Connectivity::Failed(failure));
                            self.paint(terminal)?;
                            use ratatui::backend::Backend;
                            let _ = terminal.backend_mut().flush();
                            std::thread::sleep(std::time::Duration::from_millis(100));
                            std::process::exit(1);
                        }
                    }
                }
                _ = tokio::time::sleep(std::time::Duration::from_millis(20)) => {}
            }
        }
    }

    fn screen(&self, area: Rect) -> Vec<Line<'static>> {
        let mut lines = self.lines(area);
        while lines.last().is_some_and(|line| row_cells(line).is_empty()) {
            lines.pop();
        }
        if let Some(key) = self.exit.notice.filter(|_| !matches!(self.step, Step::Trust | Step::AddedFolderTrust)) {
            let asset = self.assets.0.get(self.preview()).or_else(|| {
                self.assets.0.get(crate::system_theme::resolve(self.preview()))
            });
            let style = Style::default()
                .fg(fg(asset.and_then(|asset| asset.sub_fg)))
                .add_modifier(if asset.is_some_and(|asset| asset.sub_dim) { Modifier::DIM } else { Modifier::empty() });
            let mut notice = vec![Span::raw(" ")];
            for (index, word) in ["Press", key, "again", "to", "exit"].into_iter().enumerate() {
                if index > 0 {
                    notice.push(Span::raw(" "));
                }
                notice.push(Span::styled(word.to_string(), style));
            }
            lines.push(plain(""));
            lines.push(Line::from(notice));
            lines.push(plain(""));
        }
        lines
    }

    fn intro(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        let asset = self.asset();
        if self.embedded || !matches!(self.step, Step::Connectivity | Step::Theme | Step::ApiKey | Step::Security | Step::TerminalSetup | Step::PowerupStep | Step::Login
            | Step::ConsoleLogin | Step::ThirdParty | Step::OAuth
            | Step::BedrockAuth | Step::BedrockProfilePick | Step::BedrockText | Step::BedrockKeys
            | Step::BedrockVerify | Step::BedrockPin | Step::BedrockPinTier
            | Step::BedrockConfirm | Step::VertexAuth | Step::VertexProjectPick | Step::VertexText
            | Step::VertexVerify | Step::VertexPin | Step::VertexPinTier
            | Step::VertexConfirm | Step::Saved)
        {
            return;
        }
        let tall = area.height >= ART_MIN_HEIGHT;
        let apple = crate::tips::terminal().as_deref() == Some("Apple_Terminal");
        lines.extend(welcome::rows(crate::system_theme::resolve(self.preview()), &asset, tall, apple));
        lines.push(plain(""));
    }

    fn lines(&self, area: Rect) -> Vec<Line<'static>> {
        let mut lines: Vec<Line<'static>> = Vec::new();
        if let Some((subtitle, message)) = self.reading {
            self.wizard_section(&mut lines, &area, self.provider_title(), subtitle);
            lines.push(plain(""));
            lines.push(Line::from(vec![
                Span::raw("   "),
                Span::styled(self.spinner_glyph(), Style::default().fg(Color::Indexed(231))),
                Span::raw(format!("  {message}")),
            ]));
            lines.push(plain(""));
            lines.push(plain(""));
            self.wizard_footer(&mut lines, &wizard_guide("go back"), 1);
            self.style_light_provider(&mut lines, &area);
            return lines;
        }
        if let Some(message) = &self.saved_message {
            if matches!(self.step, Step::Saved | Step::Trust) {
                self.intro(&mut lines, &area);
                let width = (area.width as usize).saturating_sub(1).max(1);
                for row in wrap(message, width) {
                    lines.push(Line::from(vec![Span::raw(" "), Span::styled(row, self.provider_success())]));
                }
                lines.push(plain(""));
                let dim = self.provider_dim();
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("Press ", dim),
                    Span::styled("Enter", dim.add_modifier(Modifier::BOLD)),
                    Span::styled(" to restart Claude Code.", dim),
                ]));
                if self.step == Step::Saved {
                    self.style_light_provider(&mut lines, &area);
                    return lines;
                }
            }
        }
        let asset = self.asset();
        match self.step {
            Step::Connectivity => {
                self.intro(&mut lines, &area);
                self.screen_connectivity(&mut lines, area);
            }
            Step::Theme => {
                self.intro(&mut lines, &area);
                lines.push(plain(" Let's get started."));
                lines.push(plain(""));
                lines.push(Line::from(theme_spans(&asset.title)));
                lines.push(Line::from(theme_spans(&asset.sub)));
                lines.push(plain(""));
                self.option_list(&mut lines, area);
                lines.push(plain(""));
                self.preview_block(&mut lines, area.width);
                lines.push(plain(""));
            }
            Step::ModelUpgrade => {
                if let Some(dialog) = &self.model_upgrade {
                    lines.extend(dialog.lines(area.width));
                }
            }
            Step::ApiKey => {
                if self.onboarding_shown {
                    self.intro(&mut lines, &area);
                }
                lines.push(plain(""));
                lines.push(Line::from(Span::styled(
                    "─".repeat(area.width as usize),
                    Style::default().fg(Color::Indexed(220)),
                )));
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        "Detected a custom API key in your environment",
                        Style::default().fg(Color::Indexed(220)).add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(plain(""));
                let masked = self
                    .api_key
                    .as_deref()
                    .map(|key| format!("fingerprint {:.19}", config::key_fingerprint(key)))
                    .unwrap_or_default();
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        "ANTHROPIC_API_KEY",
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                    Span::raw(format!(": {masked}")),
                ]));
                lines.push(plain(""));
                lines.push(plain("  Do you want to use this API key?"));
                lines.push(plain(""));
                let accent = Style::default().fg(Color::Indexed(153));
                for (index, label) in ["Yes", "No (recommended)"].iter().enumerate() {
                    let selected = index == self.key_choice;
                    let mut row = Vec::new();
                    if selected {
                        row.push(Span::raw("  "));
                        row.push(Span::styled("❯", accent));
                        row.push(Span::raw(" "));
                    } else {
                        row.push(Span::raw("    "));
                    }
                    // The chosen row's label takes the accent and the other
                    // stays plain; only the chosen `recommended` is bold
                    // (`first-onboarding-deep-probe`: apikey-approve's `up`).
                    let label_style = if selected { accent } else { Style::default() };
                    if *label == "No (recommended)" {
                        row.push(Span::styled("No (", label_style));
                        row.push(Span::styled(
                            "recommended",
                            if selected { accent.add_modifier(Modifier::BOLD) } else { Style::default() },
                        ));
                        row.push(Span::styled(")", label_style));
                    } else {
                        row.push(Span::styled(*label, label_style));
                    }
                    lines.push(Line::from(row));
                }
                lines.push(plain(""));
                lines.push(Line::from(vec![
                    Span::raw("  "),
                    Span::styled(
                        crate::keybindings::confirm_guide(),
                        Style::default()
                            .fg(Color::Indexed(246))
                            .add_modifier(Modifier::ITALIC),
                    ),
                ]));
            }
            Step::Security => {
                self.intro(&mut lines, &area);
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("Security notes:", Style::default().add_modifier(Modifier::BOLD)),
                ]));
                lines.push(plain(""));
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("1.", Style::default().fg(Color::Indexed(246))),
                    Span::raw(" Claude can make mistakes."),
                ]));
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        "You're responsible for Claude's actions and should always",
                        Style::default().fg(Color::Indexed(246)),
                    ),
                ]));
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        "review them, especially when running code.",
                        Style::default().fg(Color::Indexed(246)),
                    ),
                ]));
                lines.push(plain(""));
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("2.", Style::default().fg(Color::Indexed(246))),
                    Span::raw(" Due to prompt injection risks, only use it with code you trust"),
                ]));
                lines.push(Line::from(vec![
                    Span::raw("    "),
                    Span::styled(
                        "Learn more: ",
                        Style::default().fg(Color::Indexed(246)),
                    ),
                    Span::styled(
                        "https://code.claude.com/docs/en/security",
                        crate::ansi::link_style(1).fg(Color::Indexed(246)),
                    ),
                ]));
                lines.push(plain(""));
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("Press ", Style::default().fg(Color::Indexed(153))),
                    Span::styled(
                        "Enter",
                        Style::default()
                            .fg(Color::Indexed(153))
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" to continue", Style::default().fg(Color::Indexed(153))),
                ]));
            }
            Step::TerminalSetup => {
                self.intro(&mut lines, &area);
                if let Some(offer) = &self.terminal_offer {
                    let (_, selected, hint, _) = trust_palette(&self.theme_name);
                    lines.extend(
                        terminal_step::View {
                            offer,
                            choice: self.terminal_choice,
                            result: self.terminal_result.as_deref(),
                            notice: self.exit.notice,
                            width: area.width,
                            selected,
                            hint,
                        }
                        .lines(),
                    );
                    lines.push(plain(""));
                }
            }
            Step::PowerupStep => {
                self.intro(&mut lines, &area);
                let (_, selected, hint, _) = trust_palette(&self.theme_name);
                let dim = Style::default().fg(hint);
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled("Learn the moves", Style::default().add_modifier(Modifier::BOLD)),
                    Span::styled(format!(" 0/{} ", crate::tui::powerup_panel::LESSONS.len()), dim),
                    Span::styled(" ".repeat(16), Style::default().bg(hint)),
                ]));
                lines.push(plain(""));
                for row in wrap(POWERUP_BODY, 70) {
                    lines.push(plain(format!(" {row}")));
                }
                lines.push(plain(""));
                for (index, label) in ["Take the tour", "Skip for now"].iter().enumerate() {
                    let number = Span::styled(format!("{}.", index + 1), dim);
                    if index == self.powerup_choice {
                        lines.push(Line::from(vec![
                            Span::raw(" "),
                            Span::styled("\u{276F}", Style::default().fg(selected)),
                            Span::raw(" "),
                            number,
                            Span::raw(" "),
                            Span::styled((*label).to_string(), Style::default().fg(selected)),
                        ]));
                    } else {
                        lines.push(Line::from(vec![Span::raw("   "), number, Span::raw(format!(" {label}"))]));
                    }
                }
                lines.push(plain(""));
            }
            Step::PowerupTour => {
                if let Some(dialog) = &self.powerup_tour {
                    let theme = crate::tui::markdown::Theme::for_name(&self.theme_name);
                    // The dialog draws no gap above its divider: the command echo's
                    // blank row is the only one; here the step supplies it.
                    lines.push(plain(""));
                    lines.extend(dialog.lines(area.width as usize, theme.accent, &theme));
                    lines.push(plain(""));
                }
            }
            Step::Login => {
                self.intro(&mut lines, &area);
                let width = (area.width as usize).saturating_sub(1).max(1);
                for row in wrap(
                    "Claude Code can be used with your Claude subscription or billed based on API usage through your Console account.",
                    width,
                ) {
                    lines.push(Line::from(vec![
                        Span::raw(" "),
                        Span::styled(row, Style::default().add_modifier(Modifier::BOLD)),
                    ]));
                }
                lines.push(plain(""));
                lines.push(plain(" Select login method:"));
                lines.push(plain(""));
                let rows: [(&str, &[(&str, bool)]); 3] = [
                    (
                        "1. ",
                        &[
                            ("Claude account with subscription · ", false),
                            ("Individual, Team, or Enterprise", true),
                        ],
                    ),
                    (
                        "2. ",
                        &[
                            ("Anthropic Console account · ", false),
                            ("API usage billing", true),
                        ],
                    ),
                    (
                        "3. ",
                        &[
                            ("3rd-party platform · ", false),
                            ("Amazon Bedrock, Microsoft Foundry, Google Vertex AI", true),
                        ],
                    ),
                ];
                let choice_start = lines.len();
                self.choice_rows(&mut lines, &rows, self.login_choice);
                wrap_styled_rows(&mut lines, choice_start, area.width as usize, 6);
            }
            Step::ConsoleLogin => {
                self.intro(&mut lines, &area);
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(
                        "Anthropic Console account",
                        Style::default().add_modifier(Modifier::BOLD),
                    ),
                ]));
                lines.push(plain(""));
                lines.push(plain(" How do you want to sign in?"));
                lines.push(plain(""));
                let rows: [(&str, &[(&str, bool)]); 3] = [
                    (
                        "1. ",
                        &[
                            ("Sign in with your Console account ", false),
                            ("(recommended)", true),
                        ],
                    ),
                    (
                        "2. ",
                        &[
                            ("Create an API key ", false),
                            ("(legacy)", true),
                            (" · ", false),
                            ("adds a key to your Console workspace", true),
                        ],
                    ),
                    ("3. ", &[("Go back", false)]),
                ];
                let start = lines.len();
                self.choice_rows(&mut lines, &rows, self.console_choice);
                wrap_styled_rows(&mut lines, start, area.width as usize, 6);
            }
            Step::ThirdParty => {
                self.intro(&mut lines, &area);
                lines.push(Line::from(vec![Span::raw(" "), Span::styled("Using 3rd-party platforms", Style::default().add_modifier(Modifier::BOLD))]));
                lines.push(plain(""));
                let rows: [(&str, &[(&str, bool)]); 4] = [
                    ("1. ", &[("Amazon Bedrock", false), (" · interactive setup", true)]),
                    ("2. ", &[("Microsoft Foundry", false), (" · opens docs", true)]),
                    ("3. ", &[("Google Vertex AI", false), (" · interactive setup", true)]),
                    ("4. ", &[("Go back", false)]),
                ];
                self.choice_rows(&mut lines, &rows, self.third_choice);
                lines.push(plain(""));
                lines.push(Line::from(vec![
                    Span::raw(" "),
                    Span::styled(
                        "Foundry: https://code.claude.com/docs/en/microsoft-foundry",
                        Style::default().fg(Color::Indexed(246)),
                    ),
                ]));
            }
            Step::BedrockAuth => {
                self.wizard_section(&mut lines, &area, "Set up Amazon Bedrock", "How do you authenticate to AWS?");
                lines.push(plain(""));
                for row in wrap("Claude Code uses the standard AWS credential chain. Pick the method you already use with the AWS CLI.", (area.width as usize).saturating_sub(5).max(1)) {
                    let style = self.provider_dim();
                    lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, style)]));
                }
                lines.push(plain(""));
                let rows: [(&str, &str); 4] = [
                    ("1. ", "AWS profile (SSO or named profile)"),
                    ("2. ", "Bedrock API key (bearer token)"),
                    ("3. ", "Access key + secret"),
                    ("4. ", "Use credentials already in my environment"),
                ];
                self.wizard_choices(&mut lines, &rows, self.bedrock_choice, None);
                lines.push(plain(""));
                lines.push(plain(""));
                self.wizard_footer(&mut lines, &wizard_guide("cancel"), 1);
            }
            Step::VertexAuth => {
                self.wizard_section(
                    &mut lines,
                    &area,
                    "Set up Google Vertex AI",
                    "How do you authenticate to Google Cloud?",
                );
                lines.push(plain(""));
                for row in wrap("Claude Code uses the standard GCP credential chain. Pick the method you already use with gcloud or in your deployment.", (area.width as usize).saturating_sub(5).max(1)) {
                    lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, self.provider_dim())]));
                }
                lines.push(plain(""));
                let rows: [(&str, &str); 3] = [
                    ("1. ", "Application Default Credentials (gcloud auth)"),
                    ("2. ", "Service account key file"),
                    ("3. ", "Use credentials already in my environment"),
                ];
                let ticked = self.vertex_picked.then_some(match self.vertex_method {
                    VertexMethod::Adc => 0,
                    VertexMethod::ServiceAccount => 1,
                    VertexMethod::Environment => 2,
                });
                self.wizard_choices(&mut lines, &rows, self.vertex_choice, ticked);
                lines.push(plain(""));
                lines.push(plain(""));
                self.wizard_footer(&mut lines, &wizard_guide("cancel"), 1);
            }
            Step::BedrockText | Step::VertexText => {
                let kind = self.text_kind;
                let text_pad = match kind {
                    TextKind::BedrockRegion | TextKind::VertexRegion => 3,
                    _ => 1,
                };
                self.wizard_section(&mut lines, &area, kind.provider(), kind.title());
                lines.push(plain(""));
                let width = (area.width as usize).saturating_sub(5).max(1);
                // The first help line is plain and the second `dimColor`;
                // the profile and project fields put the "too many" note
                // between them.
                for (index, part) in kind.help().iter().enumerate() {
                    if index == 1 && matches!(kind, TextKind::BedrockProfile | TextKind::VertexProject) {
                        if let Some((count, prefilled)) = &self.list_hint {
                            let noun = if kind == TextKind::VertexProject { "projects" } else { "profiles" };
                            let mut hint = format!("Found {count} {noun} — too many to list.");
                            if let Some(name) = prefilled {
                                hint.push_str(&format!(" Prepopulated with \"{name}\"."));
                            }
                            for row in wrap(&hint, width) {
                                lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, dim())]));
                            }
                        }
                    }
                    let style = if index == 1 { dim() } else { Style::default() };
                    for row in wrap(part, width) {
                        lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, style)]));
                    }
                }
                lines.push(plain(""));
                lines.push(plain(&format!("   {}", kind.label())));
                let mut input = vec![Span::raw("   "), Span::styled("> ", dim())];
                if self.text.is_empty() {
                    let mut placeholder = kind.placeholder().chars();
                    let first = placeholder.next().map_or_else(|| " ".to_string(), String::from);
                    input.push(Span::styled(first, Style::default().add_modifier(Modifier::REVERSED)));
                    input.push(Span::styled(placeholder.as_str().to_string(), Style::default().add_modifier(Modifier::DIM)));
                } else {
                    let shown = if kind == TextKind::BedrockApiKey { self.masked_value(&self.text, true) } else { self.text.clone() };
                    input.push(Span::raw(shown));
                    input.push(Span::styled(" ", Style::default().add_modifier(Modifier::REVERSED)));
                }
                lines.push(Line::from(input));
                if let Some(error) = &self.text_error {
                    lines.push(plain(""));
                    for row in wrap(error, width) {
                        lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, error_style())]));
                    }
                }
                lines.push(plain(""));
                lines.push(plain(""));
                self.wizard_footer(&mut lines, &crate::keybindings::byline(&[crate::keybindings::key_hint("enter", "continue"), crate::keybindings::hint("confirm:no", "Settings", "Esc", "go back")]), text_pad);
            }
            Step::BedrockKeys => {
                self.wizard_section(&mut lines, &area, "Set up Amazon Bedrock", "AWS access keys");
                lines.push(plain(""));
                let fields: [(&str, String, bool); 3] = [
                    (
                        if self.b_access_key_id.is_empty() { "Access key ID*" } else { "Access key ID" },
                        if self.b_access_key_id.is_empty() {
                            "AKIA…".to_string()
                        } else {
                            self.b_access_key_id.clone()
                        },
                        true,
                    ),
                    (
                        if self.b_secret.is_empty() { "Secret access key*" } else { "Secret access key" },
                        self.masked_value(&self.b_secret, self.access_focus == 1),
                        false,
                    ),
                    (
                        "Session token",
                        self.masked_value(&self.b_session_token, self.access_focus == 2),
                        false,
                    ),
                ];
                for (index, (label, value, placeholder)) in fields.iter().enumerate() {
                    let focused = self.access_focus == index;
                    let prefix = if focused { "   ❯ " } else { "     " };
                    let style = if *placeholder && value.ends_with('…') {
                        Style::default().fg(Color::Indexed(246))
                    } else {
                        Style::default()
                    };
                    if self.light_provider() {
                        let label_style = if focused { Style::default() } else { self.provider_dim() };
                        let base = label.trim_end_matches('*');
                        let mut row = vec![
                            Span::raw("   "),
                            Span::styled(if focused { "❯ " } else { "  " }, if focused { Style::default().fg(Color::Indexed(105)) } else { Style::default() }),
                            Span::styled(base.to_string(), label_style),
                        ];
                        if label.ends_with('*') {
                            row.push(Span::styled("*", Style::default().fg(Color::Indexed(131))));
                        }
                        row.push(Span::styled(" ".repeat(19usize.saturating_sub(label.len())), label_style));
                        if focused && *placeholder && value == "AKIA…" {
                            row.push(Span::styled("A", Style::default().add_modifier(Modifier::REVERSED)));
                            row.push(Span::styled("KIA…", Style::default().add_modifier(Modifier::DIM)));
                        } else {
                            row.push(Span::styled(value.clone(), style));
                        }
                        lines.push(Line::from(row));
                    } else {
                        lines.push(Line::from(vec![
                            Span::raw(prefix),
                            Span::raw(format!("{label:<19}")),
                            Span::styled(value.clone(), style),
                        ]));
                    }
                }
                lines.push(plain(""));
                let prefix = if self.access_focus == 3 { "   ❯ " } else { "     " };
                let mut row = if self.light_provider() {
                    vec![
                        Span::raw("   "),
                        Span::styled(if self.access_focus == 3 { "❯ " } else { "  " }, if self.access_focus == 3 { Style::default().fg(Color::Indexed(105)) } else { Style::default() }),
                        Span::styled("Continue", if self.access_focus == 3 { Style::default() } else { self.provider_dim() }),
                    ]
                } else {
                    vec![Span::raw(prefix), Span::raw("Continue")]
                };
                if let Some(error) = &self.access_error {
                    row.push(Span::styled(
                        format!(" · {error}"),
                        Style::default().fg(Color::Indexed(196)),
                    ));
                }
                lines.push(Line::from(row));
                lines.push(plain(""));
                if self.access_focus == 2 {
                    lines.push(plain(
                        "   Only needed for temporary credentials from STS. Leave empty for long-lived keys.",
                    ));
                } else {
                    lines.push(plain(""));
                }
                lines.push(plain(""));
                self.wizard_footer(&mut lines, "↑/↓ to move · enter to continue · esc to cancel", 2);
            }
            Step::BedrockProfilePick => self.render_profiles(&mut lines, &area),
            Step::VertexProjectPick => self.render_projects(&mut lines, &area),
            Step::BedrockVerify | Step::VertexVerify => self.render_verify(&mut lines, &area),
            Step::BedrockPin | Step::VertexPin => self.render_summary(&mut lines, &area),
            Step::BedrockPinTier | Step::VertexPinTier => self.render_picker(&mut lines, &area),
            Step::BedrockConfirm | Step::VertexConfirm => self.render_confirm(&mut lines, &area),
            Step::OAuth => {
                self.intro(&mut lines, &area);
                if let Some(flow) = &self.oauth {
                    use crate::tui::login_dialog::{Copied, COPIED_FOR};
                    let theme = crate::tui::markdown::Theme::for_name(&self.theme_name);
                    let copied = self.oauth_copied.filter(|(via, at)| *via != Copied::Native || at.elapsed() < COPIED_FOR);
                    let hint = crate::tui::login_dialog::fullscreen_renderer() && self.oauth_error.is_none();
                    crate::tui::login_dialog::sign_in_link(
                        &mut lines,
                        " ",
                        crate::tui::login_dialog::SIGN_IN_LEAD,
                        &crate::oauth::sign_in_link(&flow.url),
                        copied,
                        area.width.max(1) as usize,
                        &theme,
                        hint,
                    );
                }
                lines.push(plain(""));
                if let Some(error) = &self.oauth_error {
                    lines.push(Line::from(Span::styled(
                        format!(" {error}"),
                        Style::default().fg(Color::Indexed(196)),
                    )));
                } else {
                    lines.push(plain(""));
                }
                let prompt = if self.oauth_input.is_empty() {
                    " Paste code here if prompted >".to_string()
                } else {
                    format!(" Paste code here if prompted > {}", self.oauth_input)
                };
                lines.push(plain(prompt));
            }
            Step::Trust => {
                let (accent, selected, hint, hint_mod) = trust_palette(&self.theme_name);
                let cwd = std::env::current_dir().unwrap_or_default();
                let facts = self.trust_facts.get_or_init(|| trust::Facts::gather(&cwd));
                let notice = self.exit.notice;
                lines.extend(
                    trust::Screen {
                        facts,
                        cwd: &cwd.to_string_lossy(),
                        choice: self.trust_choice,
                        notice,
                        width: area.width,
                        height: area.height,
                        accent,
                        selected,
                        hint,
                        hint_mod,
                        backstop: self.backstop,
                    }
                    .lines(),
                );
            }
            Step::AddedFolderTrust => {
                let (accent, selected, hint, hint_mod) = trust_palette(&self.theme_name);
                if let Some(folder) = self.added.current() {
                    lines.extend(
                        added_folders::Screen {
                            folder,
                            leave_out: self.added.leave_out,
                            choice: self.added.choice,
                            notice: self.exit.notice,
                            width: area.width,
                            height: area.height,
                            accent,
                            selected,
                            hint,
                            hint_mod,
                        }
                        .lines(),
                    );
                }
            }
            Step::Saved => {}
        }
        self.style_light_provider(&mut lines, &area);
        lines
    }

    fn light_provider(&self) -> bool {
        crate::system_theme::resolve(&self.theme_name) == "light"
    }

    fn provider_dim(&self) -> Style {
        if self.light_provider() { Style::default().fg(Color::Indexed(241)) } else { dim() }
    }

    fn provider_success(&self) -> Style {
        if self.light_provider() { Style::default().fg(Color::Indexed(65)) } else { success() }
    }

    fn style_light_provider(&self, lines: &mut [Line<'static>], area: &Rect) {
        if !self.light_provider() || !matches!(self.step,
            Step::Login | Step::ConsoleLogin | Step::ThirdParty | Step::BedrockAuth
            | Step::BedrockProfilePick | Step::BedrockText | Step::BedrockKeys
            | Step::BedrockVerify | Step::BedrockPin | Step::BedrockPinTier
            | Step::BedrockConfirm | Step::VertexAuth | Step::VertexProjectPick | Step::VertexText
            | Step::VertexVerify | Step::VertexPin | Step::VertexPinTier
            | Step::VertexConfirm | Step::Saved)
        {
            return;
        }
        let intro_len = if area.height >= ART_MIN_HEIGHT { self.asset().art.len() + 4 } else { 2 };
        for line in lines.iter_mut().skip(intro_len) {
            for span in &mut line.spans {
                span.style.fg = match span.style.fg {
                    Some(Color::Indexed(153)) => Some(Color::Indexed(105)),
                    Some(Color::Indexed(246)) => Some(Color::Indexed(241)),
                    Some(Color::Indexed(114)) => Some(Color::Indexed(65)),
                    // `error`: rgb(255,107,128) dark, rgb(171,43,63) light.
                    Some(Color::Indexed(211)) => Some(Color::Indexed(131)),
                    other => other,
                };
                if span.style.add_modifier.contains(Modifier::ITALIC) {
                    span.style = span.style.remove_modifier(Modifier::ITALIC);
                }
            }
        }
    }

    fn wizard_section(
        &self,
        lines: &mut Vec<Line<'static>>,
        area: &Rect,
        title: &str,
        subtitle: &str,
    ) {
        self.intro(lines, area);
        lines.push(plain(""));
        let failed = matches!(self.step, Step::BedrockVerify | Step::VertexVerify)
            && matches!(self.verified, Some(Verified::Failed { .. }));
        let accent = Style::default().fg(Color::Indexed(if failed { 211 } else { 153 }));
        let width = area.width as usize;
        lines.push(Line::from(vec![Span::raw(" "), Span::styled("─".repeat(width.saturating_sub(1)), accent)]));
        lines.push(Line::from(vec![Span::raw(" "), Span::styled("─", accent)]));
        lines.push(Line::from(vec![Span::raw("   "), Span::styled(title.to_string(), accent.add_modifier(Modifier::BOLD))]));
        lines.push(Line::from(vec![Span::raw("   "), Span::styled(subtitle.to_string(), dim())]));
    }

    fn provider_title(&self) -> &'static str {
        match self.wizard_provider() {
            Provider::Bedrock => "Set up Amazon Bedrock",
            Provider::Vertex => "Set up Google Vertex AI",
        }
    }

    fn spinner_glyph(&self) -> &'static str {
        let ms = self.spinner_start.elapsed().as_millis() as f64;
        let progress = (1.0 - (std::f64::consts::TAU * ms / 2000.0).cos()) / 2.0;
        SPINNER[(progress * 5.0).round() as usize]
    }

    fn select_row(marker: &'static str, number: String, label: Vec<Span<'static>>) -> Line<'static> {
        let mut row = vec![Span::raw("   ")];
        match marker {
            "❯" => row.push(Span::styled("❯", Style::default().fg(Color::Indexed(153)))),
            " " => row.push(Span::raw(" ")),
            arrow => row.push(Span::styled(arrow, dim())),
        }
        row.push(Span::raw(" "));
        row.push(Span::styled(number, dim()));
        row.extend(label);
        Line::from(row)
    }

    fn marker(select: &ListSelect, index: usize) -> &'static str {
        if index == select.focus {
            "❯"
        } else if index == select.from && select.from > 0 {
            "↑"
        } else if index + 1 == select.to() && select.to() < select.values.len() {
            "↓"
        } else {
            " "
        }
    }

    fn render_profiles(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        self.wizard_section(lines, area, "Set up Amazon Bedrock", "AWS profile");
        lines.push(plain(""));
        let count = self.profiles.values.len() - 1;
        let text = format!("Found {count} {} in ~/.aws/config and ~/.aws/credentials.", if count == 1 { "profile" } else { "profiles" });
        for row in wrap(&text, (area.width as usize).saturating_sub(5).max(1)) {
            lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, dim())]));
        }
        lines.push(plain(""));
        let select = &self.profiles;
        for index in select.from..select.to() {
            let value = &select.values[index];
            let focused = index == select.focus;
            let label = if value.is_empty() { "Type a different name…".to_string() } else { value.clone() };
            let current = !value.is_empty() && *value == self.b_profile;
            let color = if current { Some(114) } else if focused { Some(153) } else { None };
            let mut spans = vec![Span::styled(label, color.map_or(Style::default(), |c| Style::default().fg(Color::Indexed(c))))];
            if current {
                spans.push(Span::raw(" "));
                spans.push(Span::styled("✔", Style::default().fg(Color::Indexed(114))));
            }
            lines.push(Self::select_row(Self::marker(select, index), format!("{}. ", index + 1), spans));
        }
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn project_header(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        self.wizard_section(lines, area, "Set up Google Vertex AI", "GCP project");
        lines.push(plain(""));
        let count = self.projects.len();
        let noun = if count == 1 { "project" } else { "projects" };
        let text = format!("Found {count} {noun} in your gcloud configurations.");
        for row in wrap(&text, (area.width as usize).saturating_sub(5).max(1)) {
            lines.push(Line::from(vec![Span::raw("   "), Span::styled(row, dim())]));
        }
        lines.push(plain(""));
    }

    fn project_rows(&self, area: &Rect) -> usize {
        const FOOTER_LINES: usize = 4;
        let mut header = Vec::new();
        self.project_header(&mut header, area);
        let rows = area.height as usize;
        (rows / 2).max(7).min(rows.saturating_sub(1 + header.len() + FOOTER_LINES)).max(1)
    }

    fn render_projects(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        self.project_header(lines, area);
        let count = self.projects.len() + 1;
        let rows = self.project_rows(area);
        let markers = usize::from(rows >= 3 && count > rows);
        let glyphs = rows == 2 && count > rows;
        let (start, end, spare) = list_window(count, self.project_cursor, rows, markers);
        let label_width = (area.width as usize).saturating_sub(7).max(1);
        let accent = Style::default().fg(Color::Indexed(153));
        if markers == 1 && start > 0 {
            lines.push(Line::from(vec![Span::raw("     "), Span::styled(format!("↑ {start} more"), dim())]));
        }
        for index in start..end {
            let focused = index == self.project_cursor;
            let gutter = if focused {
                Span::styled("❯", accent)
            } else if glyphs && index + 1 == end && end < count {
                Span::styled("↓", dim())
            } else if glyphs && index == start && start > 0 {
                Span::styled("↑", dim())
            } else {
                Span::raw(" ")
            };
            let label = self.projects.get(index).map_or("Type a different project…", String::as_str);
            lines.push(Line::from(vec![
                Span::raw("   "),
                gutter,
                Span::raw(" "),
                Span::styled(truncate_end(label, label_width), if focused { accent } else { Style::default() }),
            ]));
        }
        for _ in 0..spare {
            lines.push(plain(""));
        }
        if markers == 1 && end < count {
            lines.push(Line::from(vec![Span::raw("     "), Span::styled(format!("↓ {} more", count - end), dim())]));
        }
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn render_verify(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        let title = self.provider_title();
        let content = (area.width as usize).saturating_sub(5).max(1);
        match &self.verified {
            None => {
                self.wizard_section(lines, area, title, "Verifying credentials");
                lines.push(plain(""));
                let message = match (self.wizard_provider(), self.bedrock_method) {
                    (Provider::Vertex, _) => "Calling Google Cloud…",
                    (Provider::Bedrock, BedrockMethod::ApiKey) => "Sending a test request to Bedrock…",
                    (Provider::Bedrock, _) => "Calling AWS STS and Bedrock…",
                };
                lines.push(Line::from(vec![
                    Span::raw("   "),
                    Span::styled(self.spinner_glyph(), Style::default().fg(Color::Indexed(231))),
                    Span::raw(format!("  {message}")),
                ]));
                lines.push(Line::from(Span::styled("   This may take a few seconds.", dim())));
            }
            Some(Verified::Ok { identity, profiles, note }) => {
                self.wizard_section(lines, area, title, "Verification");
                lines.push(plain(""));
                let start = lines.len();
                lines.push(Line::from(vec![
                    Span::raw("   "),
                    Span::styled("✔ ", success()),
                    Span::raw("Authenticated as "),
                    Span::styled(identity.clone(), Style::default().add_modifier(Modifier::BOLD)),
                ]));
                wrap_styled_rows(lines, start, (area.width as usize).saturating_sub(2), 3);
                lines.push(plain(""));
                let note = note.clone().unwrap_or_else(|| match profiles.len() {
                    0 => "No Anthropic inference profiles found in this region. You may still proceed — model defaults will use the built-in IDs.".into(),
                    1 => "Found 1 Anthropic inference profile in this region.".into(),
                    count => format!("Found {count} Anthropic inference profiles in this region."),
                });
                for row in wrap(&note, content) {
                    lines.push(Line::from(Span::styled(format!("   {row}"), dim())));
                }
                lines.push(plain(""));
                lines.push(Self::select_row("❯", "1. ".into(), vec![Span::styled("Continue", Style::default().fg(Color::Indexed(153)))]));
            }
            Some(Verified::Failed { error, command }) => {
                self.wizard_section(lines, area, title, "Verification failed");
                lines.push(plain(""));
                for (index, row) in wrap(&format!("✘ {error}"), content).into_iter().enumerate() {
                    if index == 0 {
                        lines.push(Line::from(vec![
                            Span::raw("   "),
                            Span::styled("✘ ", error_style()),
                            Span::raw(row.trim_start_matches("✘ ").to_string()),
                        ]));
                    } else {
                        lines.push(plain(format!("   {row}")));
                    }
                }
                if let Some(command) = command {
                    lines.push(Line::from(vec![
                        Span::raw("   "),
                        Span::styled(format!("    {command}"), Style::default().fg(Color::Indexed(153)).add_modifier(Modifier::BOLD)),
                    ]));
                }
                lines.push(plain(""));
                for (index, label) in ["Go back and fix", "Save anyway (skip verification)"].iter().enumerate() {
                    if index == self.failed_choice {
                        lines.push(Line::from(vec![
                            Span::raw("   "),
                            Span::styled("❯", Style::default().fg(Color::Indexed(153))),
                            Span::raw(" "),
                            Span::styled(*label, Style::default().fg(Color::Indexed(153))),
                        ]));
                    } else {
                        lines.push(plain(format!("     {label}")));
                    }
                }
            }
        }
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn reason_label(&self, reason: Reason) -> &'static str {
        match (self.wizard_provider(), reason) {
            (_, Reason::Auth) => "auth failed",
            (Provider::Bedrock, Reason::Permission) => "no InvokeModel permission",
            (Provider::Vertex, Reason::Permission) => "no aiplatform.endpoints.predict permission",
            (Provider::Bedrock, Reason::Model) => "not enabled in this account",
            (Provider::Vertex, Reason::Model) => "not enabled in this project",
            (_, Reason::Network) => "unreachable",
            (_, Reason::Other) => "request failed",
        }
    }

    fn render_summary(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        let Some(pin) = &self.pin else { return };
        let provider = self.wizard_provider();
        self.wizard_section(lines, area, self.provider_title(), "Pin model versions");
        lines.push(plain(""));
        let paragraph = match provider {
            Provider::Bedrock => "Without pinning, Claude Code uses its built-in defaults. When a new model ships, your install will try to call it even if your account has not yet enabled it — Claude Code will fail to connect to Bedrock until you enable the model or pin to one you have.",
            Provider::Vertex => "Without pinning, Claude Code uses its built-in defaults. When a new model ships, your install will try to call it even if it is not yet available in your project — Claude Code will fail to connect to Vertex AI until you enable the model or pin to one you have.",
        };
        self.wizard_para(lines, area.width, paragraph);
        lines.push(plain(""));
        lines.push(Line::from(Span::styled("   Each candidate is tested with a one-token request:", dim())));
        for tier in 0..4 {
            let label = format!("{:<7}→ ", TIER_LABELS[tier]);
            let id = pin.tiers[tier].0.clone();
            let row = match pin.states[tier] {
                None => vec![
                    Span::raw("     "),
                    Span::styled(self.spinner_glyph(), Style::default().fg(Color::Indexed(231))),
                    Span::raw(format!("  {label}{id}")),
                ],
                Some(Ok(())) => vec![Span::raw("     "), Span::styled("✔ ", success()), Span::raw(label), Span::styled(id, success())],
                Some(Err(reason)) => vec![
                    Span::raw("     "),
                    Span::styled("✘ ", error_style()),
                    Span::raw(label),
                    Span::styled(id, dim()),
                    Span::raw(" "),
                    Span::styled(format!("({})", self.reason_label(reason)), error_style()),
                ],
            };
            let start = lines.len();
            lines.push(Line::from(row));
            wrap_styled_rows(lines, start, (area.width as usize).saturating_sub(2), 3);
        }
        lines.push(plain(""));
        let select = &pin.summary;
        for (index, value) in select.values.iter().enumerate() {
            let label = match value.as_str() {
                "pin" => "Pin the working models",
                "pin1m" => "Pin the working models with 1M context",
                "manual" => "Choose different models…",
                _ => "Skip — use Claude Code defaults (auto-updates)",
            };
            let style = if index == select.focus { Style::default().fg(Color::Indexed(153)) } else { Style::default() };
            lines.push(Self::select_row(Self::marker(select, index), format!("{}. ", index + 1), vec![Span::styled(label, style)]));
        }
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn render_picker(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        let Some(pin) = &self.pin else { return };
        let Some(picker) = &pin.picker else { return };
        let tier = picker.tier;
        let label = TIER_LABELS[tier];
        self.wizard_section(lines, area, self.provider_title(), &format!("Pin {label} model"));
        lines.push(plain(""));
        let subtitle = match self.wizard_provider() {
            Provider::Bedrock => match provider::bedrock_discovered_count(&self.discovered, tier) {
                0 => format!("No {label} profiles found in your account."),
                count => format!(
                    "{count} {label} {} in your account · each tested with a one-token request.",
                    if count == 1 { "profile" } else { "profiles" }
                ),
            },
            Provider::Vertex => format!("Available {label} versions on Vertex AI · each tested with a one-token request."),
        };
        for row in wrap(&subtitle, (area.width as usize).saturating_sub(5).max(1)) {
            lines.push(Line::from(Span::styled(format!("   {row}"), dim())));
        }
        lines.push(plain(""));
        let (current, fallback) = &pin.tiers[tier];
        let select = &picker.select;
        for index in select.from..select.to() {
            let id = select.values[index].clone();
            let suffix = if pin.existing[tier].as_deref() == Some(id.as_str()) {
                Some("(currently pinned)")
            } else if id == *fallback {
                Some("(built-in default)")
            } else if id == *current {
                Some("(selected)")
            } else {
                None
            };
            let chosen = picker.default.as_deref() == Some(id.as_str());
            let text_style = if chosen {
                success()
            } else if index == select.focus {
                Style::default().fg(Color::Indexed(153))
            } else {
                Style::default()
            };
            let mut spans = match picker.state(&id) {
                None => {
                    let mut spans = vec![Span::styled("◯ ", dim()), Span::styled(id, text_style)];
                    if let Some(suffix) = suffix {
                        spans.push(Span::styled(format!(" {suffix}"), dim()));
                    }
                    spans
                }
                Some(Ok(())) => {
                    let mut spans = vec![Span::styled("✔ ", success()), Span::styled(id, text_style)];
                    if let Some(suffix) = suffix {
                        spans.push(Span::styled(format!(" {suffix}"), dim()));
                    }
                    spans
                }
                Some(Err(reason)) => {
                    let tail = suffix.map(|suffix| format!(" {suffix}")).unwrap_or_default();
                    vec![
                        Span::styled("✘ ", error_style()),
                        Span::styled(format!("{id}{tail} "), dim()),
                        Span::styled(format!("({})", self.reason_label(reason)), error_style()),
                    ]
                }
            };
            if chosen {
                spans.push(Span::raw(" "));
                spans.push(Span::styled("✔", success()));
            }
            let start = lines.len();
            lines.push(Self::select_row(Self::marker(select, index), format!("{}. ", index + 1), spans));
            wrap_styled_rows(lines, start, area.width as usize, 8);
        }
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn render_confirm(&self, lines: &mut Vec<Line<'static>>, area: &Rect) {
        let provider = self.wizard_provider();
        self.wizard_section(lines, area, self.provider_title(), "Confirm and save");
        lines.push(plain(""));
        let path = config::config_dir().join("settings.json");
        self.wizard_para(lines, area.width, &format!("These will be written to {} under env:", path.display()));
        lines.push(plain(""));
        for (key, value) in self.provider_env(provider) {
            let Some(value) = value else { continue };
            let hidden = provider == Provider::Bedrock
                && matches!(key, "AWS_BEARER_TOKEN_BEDROCK" | "AWS_SECRET_ACCESS_KEY" | "AWS_SESSION_TOKEN");
            let mut row = vec![Span::raw("     "), Span::styled(key, Style::default().fg(Color::Indexed(153))), Span::raw(" = ")];
            row.push(if hidden { Span::styled("(hidden)", dim()) } else { Span::raw(value) });
            let start = lines.len();
            lines.push(Line::from(row));
            wrap_styled_rows(lines, start, (area.width as usize).saturating_sub(2), 3);
        }
        lines.push(plain(""));
        if let Some(identity) = &self.verified_identity {
            lines.push(Line::from(vec![
                Span::raw("   "),
                Span::styled("✔ ", success()),
                Span::styled(format!("Verified as {identity}"), dim()),
            ]));
            lines.push(plain(""));
        }
        if let Some(error) = &self.save_error {
            let overlay_rows = if self.exit.notice.is_some() { 3 } else { 0 };
            let max_rows = (area.height as usize).saturating_sub(6 + overlay_rows).min(3);
            let indent = 3.min((area.width as usize).saturating_sub(1));
            let width = (area.width as usize).saturating_sub(indent).max(1);
            let mut rows = wrap(error, width);
            let truncated = rows.len() > max_rows;
            rows.truncate(max_rows);
            if truncated {
                if let Some(last) = rows.last_mut() {
                    while last.width() >= width {
                        last.pop();
                    }
                    last.push('…');
                }
            }
            for row in rows {
                lines.push(Line::from(Span::styled(format!("{}{row}", " ".repeat(indent)), error_style())));
            }
        }
        let rows: [(&str, &str); 2] = [("1. ", "Save"), ("2. ", "Cancel")];
        self.wizard_choices(lines, &rows, self.confirm_choice, None);
        lines.push(plain(""));
        lines.push(plain(""));
        self.wizard_footer(lines, &wizard_guide("go back"), 1);
    }

    fn wizard_para(&self, lines: &mut Vec<Line<'static>>, width: u16, text: &str) {
        let content = (width as usize).saturating_sub(5).max(1);
        for row in wrap(text, content) {
            lines.push(plain(format!("   {row}")));
        }
    }

    fn wizard_choices(
        &self,
        lines: &mut Vec<Line<'static>>,
        rows: &[(&'static str, &'static str)],
        selected: usize,
        ticked: Option<usize>,
    ) {
        for (index, (number, text)) in rows.iter().enumerate() {
            let selected = index == selected;
            let ticked = ticked == Some(index);
            let mut row = Vec::new();
            if selected {
                row.push(Span::raw("   "));
                row.push(Span::styled("❯", Style::default().fg(Color::Indexed(153))));
                row.push(Span::raw(" "));
            } else {
                row.push(Span::raw("     "));
            }
            row.push(Span::styled(*number, Style::default().fg(Color::Indexed(246))));
            row.push(Span::styled(
                *text,
                if ticked {
                    success()
                } else if selected {
                    Style::default().fg(Color::Indexed(153))
                } else {
                    Style::default()
                },
            ));
            if ticked {
                row.push(Span::raw(" "));
                row.push(Span::styled("✔", success()));
            }
            lines.push(Line::from(row));
        }
    }

    fn wizard_footer(&self, lines: &mut Vec<Line<'static>>, text: &str, pad: usize) {
        lines.push(Line::from(vec![
            Span::raw("   "),
            Span::styled(text.to_string(), dim()),
        ]));
        for _ in 0..pad {
            lines.push(plain(""));
        }
    }

    fn masked_value(&self, value: &str, focused: bool) -> String {
        if value.is_empty() {
            return String::new();
        }
        let chars: Vec<char> = value.chars().collect();
        let reveal = if focused { 6.min(chars.len()) } else { 0 };
        let mut out = "*".repeat(chars.len() - reveal);
        out.extend(&chars[chars.len() - reveal..]);
        out
    }

    fn choice_rows(
        &self,
        lines: &mut Vec<Line<'static>>,
        rows: &[(&'static str, &'static [(&'static str, bool)])],
        selected_index: usize,
    ) {
        for (index, (number, segments)) in rows.iter().enumerate() {
            let selected = index == selected_index;
            let mut row = Vec::new();
            if selected {
                row.push(Span::raw(" "));
                row.push(Span::styled("❯", Style::default().fg(Color::Indexed(153))));
                row.push(Span::raw(" "));
            } else {
                row.push(Span::raw("   "));
            }
            row.push(Span::styled(*number, Style::default().fg(Color::Indexed(246))));
            for (text, dim) in segments.iter() {
                let style = if *dim {
                    Style::default().fg(Color::Indexed(246))
                } else {
                    Style::default().fg(if selected {
                        Color::Indexed(153)
                    } else {
                        Color::Reset
                    })
                };
                // The platform labels are `title · ` in the row's colour,
                // then the dim hint.
                if *dim && text.starts_with(" · ") {
                    row.push(Span::styled(" · ", Style::default().fg(if selected { Color::Indexed(153) } else { Color::Reset })));
                    row.push(Span::styled(&text[" · ".len()..], style));
                } else {
                    row.push(Span::styled(*text, style));
                }
            }
            lines.push(Line::from(row));
        }
    }

    fn option_list(&self, lines: &mut Vec<Line<'static>>, area: Rect) {
        let asset = self.asset();
        let accent = asset.accent.map(Color::Indexed).unwrap_or(Color::Reset);
        let check = asset.check.map(Color::Indexed).unwrap_or(Color::Reset);
        let budget = if area.height < 30 {
            (area.height as usize).saturating_sub(14).clamp(6, 7)
        } else {
            7
        };
        let total = THEMES.len();
        let mut start = 0usize;
        let mut end = total;
        if budget < total {
            let items = budget - 1;
            start = self.cursor.saturating_sub(items - 1);
            end = (start + items).min(total);
            if end == total {
                start = total - items;
            }
        }
        if start > 0 {
            lines.push(Line::from(vec![
                Span::raw("   "),
                Span::styled(
                    format!("↑ {start} more"),
                    Style::default()
                        .fg(asset.sub_fg.map(Color::Indexed).unwrap_or(Color::Reset))
                        .add_modifier(if asset.sub_dim {
                            Modifier::DIM
                        } else {
                            Modifier::empty()
                        }),
                ),
            ]));
        }
        for index in start..end {
            let (_, label) = THEMES[index];
            let selected = index == self.cursor;
            let active = index == self.active;
            let mut row: Vec<Span> = Vec::new();
            row.push(Span::raw(" "));
            if selected {
                row.push(Span::styled("❯", Style::default().fg(accent)));
                row.push(Span::raw(" "));
            } else {
                row.push(Span::raw("  "));
            }
            if active {
                row.push(Span::styled("✔", Style::default().fg(check)));
            } else {
                row.push(Span::raw(" "));
            }
            row.push(Span::raw(" "));
            let style = if selected {
                Style::default().fg(accent)
            } else {
                Style::default()
            };
            row.push(Span::styled(label, style));
            lines.push(Line::from(row));
        }
        if end < total {
            lines.push(Line::from(vec![
                Span::raw("   "),
                Span::styled(
                    format!("↓ {} more", total - end),
                    Style::default()
                        .fg(asset.sub_fg.map(Color::Indexed).unwrap_or(Color::Reset))
                        .add_modifier(if asset.sub_dim {
                            Modifier::DIM
                        } else {
                            Modifier::empty()
                        }),
                ),
            ]));
        }
    }

    fn preview_block(&self, lines: &mut Vec<Line<'static>>, width: u16) {
        let asset = self.asset();
        let rule_style = Style::default().fg(fg(asset.rule_fg));
        let rule = || {
            Line::from(vec![
                Span::raw(" "),
                Span::styled("╌".repeat(width.saturating_sub(2) as usize), rule_style),
            ])
        };
        lines.push(rule());
        if self.syntax_disabled {
            // Ctrl-T drops every syntax colour, so the sample draws in the
            // plain palette (the same block the `/config` picker shows, one
            // column less inset).
            lines.extend(plain_preview(&asset, width, 1));
        } else {
            let truecolor_rows = if self.truecolor {
                truecolor::code_rows(crate::system_theme::resolve(self.preview()))
            } else {
                None
            };
            let rows: Vec<(Vec<Span<'static>>, Option<Color>, bool)> = truecolor_rows
                .map(|rows| {
                    rows.into_iter()
                        .map(|(row, fill)| (row, fill, fill.is_some()))
                        .collect()
                })
                .unwrap_or_else(|| {
                    asset
                        .code
                        .iter()
                        .map(|line| {
                            let mut row = spans(&line.runs);
                            if line.fill.is_none() && !changed_code_line(line) {
                                let text = line.runs.iter().find(|run| run.dim).and_then(|run| run.fg);
                                for span in &mut row {
                                    if text.is_some() && span.style.fg == text.map(Color::Indexed) {
                                        span.style.fg = None;
                                    }
                                }
                            }
                            (row, line.fill.map(Color::Indexed), changed_code_line(line))
                        })
                        .collect()
                });
            for (row, fill, changed) in rows {
                let mut spans = fill_theme_spans(row);
                if fill.is_some() || changed {
                    let used: usize = spans.iter().map(|span| span.content.chars().count()).sum();
                    // The pane leaves three columns unpainted on the right
                    // (`/config`'s leaves five).
                    pad_code_row(&mut spans, width + 2, used, fill);
                }
                lines.push(Line::from(spans));
            }
        }
        lines.push(rule());
        if self.syntax_disabled {
            // The caption keeps the syntax line's styling; only the wording
            // and the ctrl+t hint flip.
            let style = asset
                .syntax
                .get(1)
                .map(|run| {
                    let mut style = Style::default().fg(fg(run.fg));
                    if run.dim {
                        style = style.add_modifier(Modifier::DIM);
                    }
                    style
                })
                .unwrap_or_default();
            lines.push(Line::from(vec![
                Span::raw(" "),
                Span::styled(" Syntax highlighting disabled (ctrl+t to enable)", style),
            ]));
        } else {
            lines.push(Line::from(theme_spans(&asset.syntax)));
        }
    }
}

pub struct BypassGate {
    choice: usize,
    theme: String,
    accent: Color,
    selected: Color,
    hint: Color,
    hint_mod: Modifier,
}

const BYPASS_PARAGRAPHS: [&str; 3] = [
    "In Bypass Permissions mode, Claude Code will not ask for your approval before running potentially dangerous commands.",
    "This mode should only be used in a sandboxed container/VM that has restricted internet access and can easily be restored if damaged.",
    "By proceeding, you accept all responsibility for actions taken while running in Bypass Permissions mode.",
];

fn gate_palette(name: &str) -> (Color, Color, Color, Modifier) {
    match crate::system_theme::resolve(name) {
        "dark-daltonized" => (
            Color::Indexed(210),
            Color::Indexed(153),
            Color::Indexed(246),
            Modifier::ITALIC,
        ),
        "light" => (
            Color::Indexed(131),
            Color::Indexed(105),
            Color::Indexed(241),
            Modifier::ITALIC,
        ),
        "light-daltonized" => (
            Color::Indexed(160),
            Color::Indexed(69),
            Color::Indexed(241),
            Modifier::ITALIC,
        ),
        "dark-ansi" => (
            Color::LightRed,
            Color::LightBlue,
            Color::Gray,
            Modifier::DIM | Modifier::ITALIC,
        ),
        "light-ansi" => (
            Color::Red,
            Color::Blue,
            Color::DarkGray,
            Modifier::ITALIC,
        ),
        _ => (
            Color::Indexed(211),
            Color::Indexed(153),
            Color::Indexed(246),
            Modifier::ITALIC,
        ),
    }
}

fn trust_palette(name: &str) -> (Color, Color, Color, Modifier) {
    match crate::system_theme::resolve(name) {
        "light" => (
            Color::Indexed(137),
            Color::Indexed(105),
            Color::Indexed(241),
            Modifier::empty(),
        ),
        "light-daltonized" => (
            Color::Indexed(214),
            Color::Indexed(69),
            Color::Indexed(241),
            Modifier::empty(),
        ),
        "dark-ansi" => (
            Color::LightYellow,
            Color::LightBlue,
            Color::Gray,
            Modifier::DIM,
        ),
        "light-ansi" => (
            Color::Yellow,
            Color::Blue,
            Color::DarkGray,
            Modifier::empty(),
        ),
        _ => (
            Color::Indexed(220),
            Color::Indexed(153),
            Color::Indexed(246),
            Modifier::empty(),
        ),
    }
}

pub(crate) fn gate_theme() -> String {
    std::env::current_dir()
        .ok()
        .and_then(|cwd| config::load_settings(&cwd, None, None, false).merged.theme.clone())
        .or_else(config::global_theme)
        .unwrap_or_else(|| "dark".into())
}

pub(crate) fn screen_gate_palette(theme: &str, bypass: bool, color_level: u8) -> (Color, Color, Color, Modifier) {
    let measured = matches!(theme, "auto" | "dark" | "light");
    if color_level < 3 || !measured {
        let mut palette = if bypass { gate_palette(theme) } else { trust_palette(theme) };
        if measured && !bypass && color_level >= 2 {
            palette.3 = Modifier::ITALIC;
        }
        if measured && bypass && color_level == 2 {
            palette.3.remove(Modifier::ITALIC);
        }
        return palette;
    }
    let light = crate::system_theme::resolve(theme) == "light";
    let accent = match (bypass, light) {
        (true, false) => Color::Rgb(255, 107, 128),
        (true, true) => Color::Rgb(171, 43, 63),
        (false, false) => Color::Rgb(255, 193, 7),
        (false, true) => Color::Rgb(150, 108, 30),
    };
    let selected = if light { Color::Rgb(87, 105, 247) } else { Color::Rgb(177, 185, 249) };
    let hint = if light { Color::Rgb(102, 102, 102) } else { Color::Rgb(153, 153, 153) };
    (accent, selected, hint, Modifier::ITALIC)
}

impl BypassGate {
    pub fn new() -> BypassGate {
        let theme = gate_theme();
        let (accent, selected, hint, hint_mod) = gate_palette(&theme);
        BypassGate {
            choice: 0,
            theme,
            accent,
            selected,
            hint,
            hint_mod,
        }
    }

    pub async fn run(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<crate::ansi::AnsiStdout>>,
    ) -> Result<bool> {
        let auto_theme = self.theme == "auto";
        let color_level = if matches!(self.theme.as_str(), "auto" | "dark" | "light") {
            crate::daemon_client::claude_color_level(std::io::stdout().is_terminal())
        } else {
            0
        };
        let mut theme_watch = crate::system_theme::Watch::default();
        theme_watch.follow(auto_theme);
        if !auto_theme {
            (self.accent, self.selected, self.hint, self.hint_mod) =
                screen_gate_palette(&self.theme, true, color_level);
        }
        loop {
            if auto_theme {
                (self.accent, self.selected, self.hint, self.hint_mod) =
                    screen_gate_palette(&self.theme, true, color_level);
            }
            terminal.draw(|frame| self.draw(frame))?;
            if event::poll(Duration::from_millis(40))? {
                let event = event::read()?;
                theme_watch.handle(&event);
                match event {
                    Event::Key(key)
                        if key.kind == KeyEventKind::Press
                            || key.kind == KeyEventKind::Repeat =>
                    {
                        let ctrl = key.modifiers.contains(KeyModifiers::CONTROL);
                        match key.code {
                            KeyCode::Up | KeyCode::Char('k') => self.choice = 0,
                            KeyCode::Down | KeyCode::Char('j') => self.choice = 1,
                            KeyCode::Enter => return Ok(self.choice == 1),
                            KeyCode::Esc => return Ok(false),
                            KeyCode::Char('c') | KeyCode::Char('C') if ctrl => return Ok(false),
                            _ => {}
                        }
                    }
                    _ => {}
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn draw(&self, frame: &mut Frame) {
        let area = frame.area();
        let width = area.width as usize;
        let title_style = Style::default().fg(self.accent).add_modifier(Modifier::BOLD);
        let title_rows = wrap("WARNING: Claude Code running in Bypass Permissions mode", width.saturating_sub(4));
        let mut footer = vec![Span::raw("  ")];
        footer.push(Span::styled(
            crate::keybindings::confirm_guide(),
            Style::default()
                .fg(self.hint)
                .add_modifier(self.hint_mod),
        ));
        let mut lines: Vec<Line<'static>> = vec![
            Line::from(""),
            Line::from(Span::styled(
                "─".repeat(width),
                Style::default().fg(self.accent),
            )),
        ];
        for row in title_rows {
            lines.push(Line::from(vec![Span::raw("  "), Span::styled(row, title_style)]));
        }
        lines.push(Line::from(""));
        let wrap_width = width.saturating_sub(4);
        for row in wrap(BYPASS_PARAGRAPHS[0], wrap_width) {
            lines.push(Line::from(format!("  {row}")));
        }
        for row in wrap(BYPASS_PARAGRAPHS[1], wrap_width) {
            lines.push(Line::from(format!("  {row}")));
        }
        lines.push(Line::from(""));
        for row in wrap(BYPASS_PARAGRAPHS[2], wrap_width) {
            lines.push(Line::from(format!("  {row}")));
        }
        lines.push(Line::from(""));
        lines.push(Line::from(vec![
            Span::raw("  "),
            Span::styled(
                "https://code.claude.com/docs/en/security",
                crate::ansi::link_style(1),
            ),
        ]));
        lines.push(Line::from(""));
        for (index, label) in ["No, exit", "Yes, I accept"].iter().enumerate() {
            let selected = index == self.choice;
            if selected {
                let mut row = vec![
                    Span::raw("  "),
                    Span::styled("❯", Style::default().fg(self.selected)),
                    Span::raw(" "),
                ];
                row.push(Span::styled(label.to_string(), Style::default().fg(self.selected)));
                lines.push(Line::from(row));
            } else {
                lines.push(Line::from(format!("    {label}")));
            }
        }
        lines.push(Line::from(""));
        lines.push(Line::from(footer));
        frame.render_widget(Paragraph::new(lines), area);
    }
}

fn list_window(count: usize, cursor: usize, visible: usize, markers: usize) -> (usize, usize, usize) {
    if count == 0 {
        return (0, 0, 0);
    }
    let room = visible.max(1);
    let edges = |start: usize, end: usize| markers * (usize::from(start > 0) + usize::from(end < count));
    let can_start = |line: usize| line == 0 || line > markers;
    let end_of = |start: usize| {
        (start + 1..=(start + room).min(count))
            .rev()
            .find(|&end| end - start + edges(start, end) <= room)
            .unwrap_or((start + 1).min(count))
    };
    let next_start = |line: usize| {
        let mut at = line + 1;
        while at < count && !can_start(at) {
            at += 1;
        }
        at.min(count)
    };
    let last_start = (0..count).rev().find(|&line| can_start(line) && end_of(line) < count).map_or(0, next_start);
    let cursor = cursor.min(count - 1);
    let reach = cursor + 1;
    let mut ceiling = cursor.min(last_start);
    while !can_start(ceiling) {
        ceiling -= 1;
    }
    let mut start = ceiling.min(reach.saturating_sub(room));
    while start < ceiling && (!can_start(start) || end_of(start) < reach) {
        start += 1;
    }
    while !can_start(start) {
        start -= 1;
    }
    let end = end_of(start);
    let spare = if end - start >= count { 0 } else { room.saturating_sub(edges(start, end) + end - start) };
    (start, end, spare)
}

fn truncate_end(text: &str, width: usize) -> String {
    if text.width() <= width {
        return text.to_string();
    }
    let mut out = String::new();
    let mut used = 0;
    for grapheme in bun_width::graphemes::graphemes(text) {
        let cells = bun_width::width(grapheme);
        if used + cells + 1 > width {
            break;
        }
        used += cells;
        out.push_str(grapheme);
    }
    out.push('…');
    out
}

fn gcloud_projects() -> Vec<String> {
    let env = |name: &str| std::env::var_os(name).filter(|value| !value.is_empty()).map(std::path::PathBuf::from);
    let dir = env("CLOUDSDK_CONFIG")
        .or_else(|| if cfg!(windows) { env("APPDATA").map(|dir| dir.join("gcloud")) } else { None })
        .unwrap_or_else(|| dirs::home_dir().unwrap_or_default().join(".config").join("gcloud"));
    let mut projects = std::collections::BTreeSet::new();
    if let Ok(entries) = std::fs::read_dir(dir.join("configurations")) {
        for entry in entries.flatten() {
            if !entry.file_name().to_string_lossy().starts_with("config_") {
                continue;
            }
            if let Ok(bytes) = std::fs::read(entry.path()) {
                projects.extend(config_projects(&String::from_utf8_lossy(&bytes)));
            }
        }
    }
    if let Ok(text) = std::fs::read_to_string(dir.join("application_default_credentials.json")) {
        if let Ok(adc) = serde_json::from_str::<serde_json::Value>(&text) {
            if let Some(project) = adc.get("quota_project_id").and_then(serde_json::Value::as_str).filter(|project| !project.is_empty()) {
                projects.insert(project.to_string());
            }
        }
    }
    projects.into_iter().collect()
}

fn config_projects(text: &str) -> Vec<String> {
    let space = |c: char| (c.is_whitespace() && c != '\u{85}') || c == '\u{feff}';
    let starts = std::iter::once(0).chain(
        text.char_indices()
            .filter(|(_, c)| matches!(c, '\n' | '\r' | '\u{2028}' | '\u{2029}'))
            .map(|(at, c)| at + c.len_utf8()),
    );
    let mut found = Vec::new();
    let mut resume = 0;
    for start in starts {
        if start < resume {
            continue;
        }
        let Some(rest) = text[start..].strip_prefix("project") else { continue };
        let Some(rest) = rest.trim_start_matches(space).strip_prefix('=') else { continue };
        let value = rest.trim_start_matches(space);
        let tail = value.trim_start_matches(|c: char| !space(c));
        if tail.len() == value.len() {
            continue;
        }
        found.push(value[..value.len() - tail.len()].to_string());
        resume = text.len() - tail.len();
    }
    found
}

fn proxy_source(scheme: &str) -> Option<String> {
    let https = matches!(scheme, "https" | "wss");
    let names: &[&str] = if https {
        &["https_proxy", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"]
    } else {
        &["http_proxy", "HTTP_PROXY", "all_proxy", "ALL_PROXY"]
    };
    names.iter().find(|name| std::env::var(name).is_ok_and(|value| !value.trim().is_empty()))
        .map(|name| name.to_string())
}

fn connectivity_code(error: &reqwest::Error) -> String {
    if let Some(code) = crate::api::connection_code(error) {
        code.into()
    } else if error.is_connect() {
        "ECONNREFUSED".into()
    } else {
        error.to_string()
    }
}

fn styled_proxy_tail(text: String) -> Line<'static> {
    match text.rfind("See").filter(|at| *at == 0 || text.as_bytes()[at - 1] == b' ') {
        Some(at) => {
            let (before, after) = text.split_at(at);
            let mut spans = Vec::new();
            if !before.is_empty() {
                spans.push(Span::raw(before.to_string()));
            }
            spans.push(Span::styled(after.to_string(), Style::default().fg(Color::Indexed(153))));
            Line::from(spans)
        }
        None => styled_urls(text),
    }
}

fn styled_urls(text: String) -> Line<'static> {
    let mut spans: Vec<Span<'static>> = Vec::new();
    let mut rest = text.as_str();
    while let Some(at) = rest.find("https://") {
        let (before, after) = rest.split_at(at);
        if !before.is_empty() {
            spans.push(Span::raw(before.to_string()));
        }
        let end = after.find(|c: char| c == ' ' || c == ')').unwrap_or(after.len());
        let (url, tail) = after.split_at(end);
        spans.push(Span::styled(url.to_string(), Style::default().fg(Color::Indexed(153))));
        rest = tail;
    }
    if !rest.is_empty() {
        spans.push(Span::raw(rest.to_string()));
    }
    Line::from(spans)
}

pub(crate) fn wrap(text: &str, width: usize) -> Vec<String> {
    if text.is_empty() {
        return Vec::new();
    }
    if width == 0 {
        return vec![text.to_string()];
    }
    let mut rows = vec![String::new()];
    let mut used = 0;
    for (index, word) in text.split(' ').enumerate() {
        if index > 0 {
            if used >= width {
                rows.push(String::new());
                used = 0;
            } else {
                rows.last_mut().unwrap().push(' ');
                used += 1;
            }
        }
        let word_width = word.width();
        if word_width > width {
            let this_line = 1 + (word_width - (width - used).min(word_width) + width - 1) / width;
            let next_line = (word_width - 1) / width;
            if next_line < this_line {
                rows.push(String::new());
                used = 0;
            }
            let graphemes: Vec<&str> = bun_width::graphemes::graphemes(word).collect();
            for (at, &grapheme) in graphemes.iter().enumerate() {
                let cells = bun_width::width(grapheme);
                if used + cells <= width {
                    rows.last_mut().unwrap().push_str(grapheme);
                } else {
                    rows.push(grapheme.to_string());
                    used = 0;
                }
                used += cells;
                if used == width && at + 1 < graphemes.len() {
                    rows.push(String::new());
                    used = 0;
                }
            }
            if used == 0 && rows.len() > 1 && !rows.last().unwrap().is_empty() {
                let last = rows.pop().unwrap();
                rows.last_mut().unwrap().push_str(&last);
            }
            continue;
        }
        if used + word_width > width && used > 0 && word_width > 0 {
            rows.push(String::new());
            used = 0;
        }
        rows.last_mut().unwrap().push_str(word);
        used += word_width;
    }
    rows
}

pub(crate) fn wrap_styled_rows(lines: &mut Vec<Line<'static>>, start: usize, width: usize, indent: usize) {
    let width = width.max(1);
    let indent = indent.min(width.saturating_sub(1));
    let rows: Vec<_> = lines.drain(start..).collect();
    for row in rows {
        if row.width() <= width {
            lines.push(row);
            continue;
        }
        let chars: Vec<_> = row.spans.iter().flat_map(|span| {
            span.content.chars().map(move |ch| (ch, span.style))
        }).collect();
        let mut offset = 0;
        let mut continuation = false;
        while offset < chars.len() {
            let padding = if continuation { indent } else { 0 };
            let mut used = padding;
            let mut end = offset;
            let mut break_at = None;
            let mut has_text = false;
            while end < chars.len() {
                let (ch, _) = chars[end];
                let cells = ch.width().unwrap_or(0);
                if used + cells > width && end > offset {
                    break;
                }
                if ch == ' ' {
                    if has_text {
                        break_at = Some(end);
                    }
                } else {
                    has_text = true;
                }
                used += cells;
                end += 1;
            }
            let next = if end < chars.len() {
                if chars[end].0 == ' ' {
                    let mut next = end;
                    while next < chars.len() && chars[next].0 == ' ' {
                        next += 1;
                    }
                    next
                } else if let Some(at) = break_at {
                    end = at;
                    let mut next = at;
                    while next < chars.len() && chars[next].0 == ' ' {
                        next += 1;
                    }
                    next
                } else {
                    end
                }
            } else {
                end
            };
            let mut spans = Vec::new();
            if padding > 0 {
                spans.push(Span::raw(" ".repeat(padding)));
            }
            for &(ch, style) in &chars[offset..end] {
                if let Some(last) = spans.last_mut().filter(|span| span.style == style) {
                    last.content.to_mut().push(ch);
                } else {
                    spans.push(Span::styled(ch.to_string(), style));
                }
            }
            lines.push(Line::from(spans));
            offset = next;
            continuation = true;
        }
    }
}

fn preapproved_tools() -> Vec<String> {
    let cwd = std::env::current_dir().unwrap_or_default();
    let settings = config::load_settings(&cwd, None, None, false);
    let mut out = Vec::new();
    for rule in &settings.merged.permissions.allow {
        if rule.starts_with("mcp__") && !rule.contains('(') && !rule[5..].contains("__") {
            if !out.contains(rule) {
                out.push(rule.clone());
            }
        }
    }
    out
}

fn join_and(items: &[String]) -> String {
    match items {
        [] => String::new(),
        [one] => one.clone(),
        [head @ .., last] => format!("{} and {last}", head.join(", ")),
    }
}

fn open_browser(url: &str) {
    crate::platform::opener::spawn_url(url);
}

pub(crate) fn copy_to_clipboard(text: &str) -> bool {
    use std::io::Write;
    let command = if cfg!(target_os = "macos") {
        "pbcopy"
    } else {
        "wl-copy"
    };
    let Ok(mut child) = crate::platform::command(command)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
    else {
        return false;
    };
    let written = child.stdin.take().is_some_and(|mut stdin| stdin.write_all(text.as_bytes()).is_ok());
    child.wait().is_ok_and(|status| status.success()) && written
}

pub struct McpjsonGate {
    names: Vec<String>,
    cursor: usize,
    checked: Vec<bool>,
    theme: String,
    accent: Color,
    selected: Color,
    hint: Color,
    hint_mod: Modifier,
}

pub struct McpjsonAnswer {
    pub approved: Vec<String>,
    pub enable_all: bool,
}

const MCPJSON_NOTE: &str =
    "MCP servers may execute code or access system resources. All tool calls require approval. Learn more in the MCP documentation.";

impl McpjsonGate {
    pub fn new(names: Vec<String>) -> McpjsonGate {
        let theme = gate_theme();
        let (accent, selected, hint, hint_mod) = trust_palette(&theme);
        let single = names.len() == 1;
        McpjsonGate {
            checked: vec![true; names.len()],
            cursor: if single { 2 } else { 0 },
            names,
            theme,
            accent,
            selected,
            hint,
            hint_mod,
        }
    }

    fn rows(&self) -> usize {
        if self.names.len() == 1 {
            3
        } else {
            self.names.len() + 1
        }
    }

    fn confirm(&mut self) -> Option<McpjsonAnswer> {
        if self.names.len() == 1 {
            let approved = if self.cursor < 2 { self.names.clone() } else { Vec::new() };
            return Some(McpjsonAnswer { approved, enable_all: self.cursor == 1 });
        }
        if self.cursor < self.names.len() {
            self.checked[self.cursor] = !self.checked[self.cursor];
            return None;
        }
        let approved = self
            .names
            .iter()
            .zip(&self.checked)
            .filter(|(_, on)| **on)
            .map(|(name, _)| name.clone())
            .collect();
        Some(McpjsonAnswer { approved, enable_all: false })
    }

    fn key(&mut self, code: KeyCode, ctrl: bool) -> Option<McpjsonAnswer> {
        match code {
            KeyCode::Up | KeyCode::Char('k') => self.cursor = self.cursor.saturating_sub(1),
            KeyCode::Down | KeyCode::Char('j') => self.cursor = (self.cursor + 1).min(self.rows() - 1),
            KeyCode::Char(' ' | '\u{3000}') if self.names.len() > 1 && self.cursor < self.names.len() => {
                self.checked[self.cursor] = !self.checked[self.cursor];
            }
            KeyCode::Enter => return self.confirm(),
            KeyCode::Esc => return Some(McpjsonAnswer { approved: Vec::new(), enable_all: false }),
            KeyCode::Char('c') | KeyCode::Char('C') if ctrl => {
                return Some(McpjsonAnswer { approved: Vec::new(), enable_all: false })
            }
            _ => {}
        }
        None
    }

    pub async fn run(
        &mut self,
        terminal: &mut Terminal<CrosstermBackend<crate::ansi::AnsiStdout>>,
    ) -> Result<McpjsonAnswer> {
        let auto_theme = self.theme == "auto";
        let color_level = if matches!(self.theme.as_str(), "auto" | "dark" | "light") {
            crate::daemon_client::claude_color_level(std::io::stdout().is_terminal())
        } else {
            0
        };
        let mut theme_watch = crate::system_theme::Watch::default();
        theme_watch.follow(auto_theme);
        if !auto_theme {
            (self.accent, self.selected, self.hint, self.hint_mod) =
                screen_gate_palette(&self.theme, false, color_level);
        }
        loop {
            if auto_theme {
                (self.accent, self.selected, self.hint, self.hint_mod) =
                    screen_gate_palette(&self.theme, false, color_level);
            }
            terminal.draw(|frame| self.draw(frame))?;
            if event::poll(Duration::from_millis(40))? {
                let event = event::read()?;
                theme_watch.handle(&event);
                if let Event::Key(key) = event {
                    if key.kind == KeyEventKind::Press || key.kind == KeyEventKind::Repeat {
                        if let Some(answer) = self.key(key.code, key.modifiers.contains(KeyModifiers::CONTROL)) {
                            return Ok(answer);
                        }
                    }
                }
            }
            tokio::task::yield_now().await;
        }
    }

    fn pointer_row(&self, index: usize, label: String) -> Line<'static> {
        if index == self.cursor {
            Line::from(vec![
                Span::raw("  "),
                Span::styled("❯", Style::default().fg(self.selected)),
                Span::raw(" "),
                Span::styled(label, Style::default().fg(self.selected)),
            ])
        } else {
            Line::from(format!("    {label}"))
        }
    }

    fn draw(&self, frame: &mut Frame) {
        let area = frame.area();
        let width = area.width as usize;
        let single = self.names.len() == 1;
        let title = if single {
            format!("New MCP server found in this project: {}", self.names[0])
        } else {
            format!("{} new MCP servers found in this project", self.names.len())
        };
        let mut lines: Vec<Line<'static>> = vec![
            Line::from(""),
            Line::from(Span::styled("─".repeat(width), Style::default().fg(self.accent))),
            Line::from(vec![
                Span::raw("  "),
                Span::styled(title, Style::default().fg(self.accent).add_modifier(Modifier::BOLD)),
            ]),
        ];
        if !single {
            lines.push(Line::from("  Select any you wish to enable."));
        }
        lines.push(Line::from(""));
        for row in wrap(MCPJSON_NOTE, width.saturating_sub(4)) {
            lines.push(Line::from(format!("  {row}")));
        }
        lines.push(Line::from(""));
        if single {
            for (index, label) in [
                "Use this MCP server",
                "Use this and all future MCP servers in this project",
                "Continue without using this MCP server",
            ]
            .iter()
            .enumerate()
            {
                lines.push(self.pointer_row(index, label.to_string()));
            }
        } else {
            for (index, name) in self.names.iter().enumerate() {
                let mark = if self.checked[index] { "✔" } else { " " };
                lines.push(self.pointer_row(index, format!("[{mark}] {name}")));
            }
            lines.push(self.pointer_row(self.names.len(), "   Enable selected".to_string()));
        }
        lines.push(Line::from(""));
        let (indent, footer) = if single {
            ("  ", "enter to confirm · esc to cancel".to_string())
        } else {
            let reject = crate::keybindings::hint("confirm:no", "Confirmation", "Esc", "reject all");
            (" ", crate::keybindings::byline(&["space to select".to_string(), reject]))
        };
        lines.push(Line::from(vec![
            Span::raw(indent),
            Span::styled(footer, Style::default().fg(self.hint).add_modifier(self.hint_mod)),
        ]));
        frame.render_widget(Paragraph::new(lines), area);
    }
}

fn wizard_guide(back: &str) -> String {
    crate::keybindings::byline(&[
        "\u{2191}/\u{2193} to navigate".to_string(),
        crate::keybindings::key_hint("enter", "select"),
        crate::keybindings::hint("confirm:no", "Confirmation", "Esc", back),
    ])
}

#[cfg(test)]
mod mcpjson_gate_tests {
    use super::*;

    fn gate(names: &[&str]) -> McpjsonGate {
        McpjsonGate {
            names: names.iter().map(|name| name.to_string()).collect(),
            cursor: if names.len() == 1 { 2 } else { 0 },
            checked: vec![true; names.len()],
            theme: "dark".into(),
            accent: Color::Reset,
            selected: Color::Reset,
            hint: Color::Reset,
            hint_mod: Modifier::empty(),
        }
    }

    #[test]
    fn single_server_defaults_to_continue_without() {
        let answer = gate(&["s"]).key(KeyCode::Enter, false).unwrap();
        assert!(answer.approved.is_empty() && !answer.enable_all);
        let mut up = gate(&["s"]);
        up.key(KeyCode::Up, false);
        let answer = up.key(KeyCode::Enter, false).unwrap();
        assert_eq!(answer.approved, ["s"]);
        assert!(answer.enable_all);
    }

    #[test]
    fn checklist_toggles_and_esc_rejects_all() {
        let mut many = gate(&["a", "b"]);
        assert!(many.key(KeyCode::Char(' '), false).is_none());
        many.key(KeyCode::Down, false);
        many.key(KeyCode::Down, false);
        let answer = many.key(KeyCode::Enter, false).unwrap();
        assert_eq!(answer.approved, ["b"]);
        assert!(gate(&["a", "b"]).key(KeyCode::Esc, false).unwrap().approved.is_empty());
    }
}

#[cfg(test)]
mod wrapping_tests {
    use super::*;

    #[test]
    fn long_paths_and_wide_characters_keep_every_cell() {
        let rows = wrap("saved to /abcdefghijklmnop/界.json", 10);
        assert_eq!(rows, ["saved to ", "/abcdefghi", "jklmnop/界", ".json"]);
        assert!(rows.iter().all(|row| row.as_str().width() <= 10));
        assert_eq!(wrap("abcd efgh", 4), ["abcd", "efgh"], "a full row drops the space");
        assert_eq!(wrap("abcd efg", 4), ["abcd", "efg"]);
        assert_eq!(wrap("ab cd ef", 5), ["ab cd", "ef"], "a space the row has room for stays on it");
    }

    #[test]
    fn a_full_row_drops_the_separator_like_the_captured_region_help() {
        let help = "Use 'global', 'us', or 'eu' for a multi-region endpoint (recommended), or a specific location like us-east5 if you have regional quota.";
        assert_eq!(
            wrap(help, 75),
            [
                "Use 'global', 'us', or 'eu' for a multi-region endpoint (recommended), or a",
                "specific location like us-east5 if you have regional quota.",
            ]
        );
        assert_eq!(
            wrap(help, 115),
            [
                "Use 'global', 'us', or 'eu' for a multi-region endpoint (recommended), or a specific location like us-east5 if you ",
                "have regional quota.",
            ]
        );
        let auth = "Claude Code uses the standard AWS credential chain. Pick the method you already use with the AWS CLI.";
        assert_eq!(
            wrap(auth, 75),
            [
                "Claude Code uses the standard AWS credential chain. Pick the method you ",
                "already use with the AWS CLI.",
            ]
        );
    }

    #[test]
    fn styled_options_wrap_with_hanging_indent_and_style() {
        let accent = Style::default().fg(Color::Indexed(153));
        let muted = Style::default().fg(Color::Indexed(246));
        let mut lines = vec![Line::from(vec![
            Span::styled(" ❯ 1. ", accent),
            Span::styled("a long option", muted),
        ])];
        wrap_styled_rows(&mut lines, 0, 12, 6);
        let text: Vec<String> = lines.iter().map(|line| line.spans.iter()
            .map(|span| span.content.as_ref()).collect()).collect();
        assert_eq!(text, [" ❯ 1. a long", "      option"]);
        assert_eq!(lines[1].spans.last().unwrap().style, muted);
    }
}

#[cfg(test)]
mod sample_preview_tests {
    use super::*;

    #[test]
    fn the_changed_rows_are_the_ones_with_a_minus_or_plus_gutter() {
        for theme in ["dark", "light", "dark-ansi", "light-ansi"] {
            let asset = Assets::load().get(theme);
            let changed: Vec<bool> = asset.code.iter().map(changed_code_line).collect();
            assert_eq!(changed, [false, true, true, false], "{theme}");
        }
    }

    #[test]
    fn ansi_changed_rows_pad_with_the_colour_their_last_run_left() {
        let asset = Assets::load().get("dark-ansi");
        let mut removed = fill_theme_spans(spans(&asset.code[1].runs));
        let used: usize = removed.iter().map(|span| span.content.chars().count()).sum();
        assert_eq!(used, 36);
        pad_code_row(&mut removed, 120, used, None);
        let pad = removed.last().unwrap();
        assert_eq!(pad.content.chars().count(), 120 - 5 - 36);
        assert_eq!(pad.style.fg, Some(Color::Indexed(7)));
        assert_eq!(pad.style.bg, None);
        assert!(pad.style.add_modifier.contains(Modifier::DIM), "the removed row's text is dim");

        let mut added = fill_theme_spans(spans(&asset.code[2].runs));
        let used: usize = added.iter().map(|span| span.content.chars().count()).sum();
        pad_code_row(&mut added, 120, used, None);
        assert_eq!(added.last().unwrap().style.fg, Some(Color::Indexed(7)));
        assert!(!added.last().unwrap().style.add_modifier.contains(Modifier::DIM));
    }

    #[test]
    fn a_theme_with_a_line_background_pads_with_it() {
        let asset = Assets::load().get("dark");
        let mut row = fill_theme_spans(spans(&asset.code[1].runs));
        let used: usize = row.iter().map(|span| span.content.chars().count()).sum();
        pad_code_row(&mut row, 120, used, asset.code[1].fill.map(|fill| Color::Indexed(fill)));
        let pad = row.last().unwrap();
        assert_eq!(pad.style.bg, Some(Color::Indexed(asset.code[1].fill.unwrap())));
        assert_eq!(pad.content.chars().count(), 120 - 5 - used);
    }
}

#[cfg(test)]
mod onboarding_screen_tests {
    use super::*;

    fn wizard(step: Step) -> Wizard {
        let mut wizard = Wizard::base("dark".into(), None);
        wizard.step = step;
        wizard
    }

    #[test]
    fn first_run_setup_preselects_auto() {
        assert_eq!(unset_theme_for(&serde_json::json!({})), "auto");
        assert_eq!(unset_theme_for(&serde_json::json!({ "hasCompletedOnboarding": true })), "dark");
        assert_eq!(unset_theme_for(&serde_json::json!({ "lastOnboardingVersion": "2.1.300" })), "dark");
        let first = Wizard::base("auto".into(), None);
        assert_eq!((first.cursor, first.active), (0, 0));
        let custom = Wizard::base("custom:ocean".into(), None);
        assert_eq!(custom.cursor, 0);
        assert_eq!(custom.active, usize::MAX);
        let dark = Wizard::base("dark".into(), None);
        assert_eq!((dark.cursor, dark.active), (1, 1));
    }

    #[test]
    fn demo_and_background_starts_ask_until_the_folder_is_trusted() {
        const CHILD: &str = "CLAUDE_TEST_TRUST_START";
        if std::env::var_os(CHILD).is_none() {
            for (key, value) in [("IS_DEMO", "1"), ("CLAUDE_CODE_SESSION_KIND", "bg")] {
                let root = std::env::temp_dir().join(format!("trust-start-{}", uuid::Uuid::new_v4()));
                let project = root.join("project");
                std::fs::create_dir_all(&project).unwrap();
                let output = std::process::Command::new(std::env::current_exe().unwrap())
                    .args(["--exact", "onboarding::onboarding_screen_tests::demo_and_background_starts_ask_until_the_folder_is_trusted"])
                    .current_dir(&project)
                    .env("HOME", &root)
                    .env("CLAUDE_CONFIG_DIR", root.join("config"))
                    .env("XDG_CONFIG_HOME", root.join(".config"))
                    .env_remove("CLAUBBIT")
                    .env_remove("IS_DEMO")
                    .env_remove("CLAUDE_CODE_SESSION_KIND")
                    .env_remove("CLAUDE_CODE_IGNORE_PERSISTED_TRUST")
                    .env_remove("CLAUDE_CODE_POWERUP_ONBOARDING")
                    .env(CHILD, "1")
                    .env(key, value)
                    .output().unwrap();
                std::fs::remove_dir_all(root).unwrap();
                assert!(output.status.success(), "{key}: {}{}", String::from_utf8_lossy(&output.stdout), String::from_utf8_lossy(&output.stderr));
            }
            return;
        }
        let cwd = std::env::current_dir().unwrap();
        config::mark_onboarding_complete();
        assert!(matches!(Wizard::new().map(|wizard| wizard.step), Some(Step::Trust)));
        config::trust_project(&cwd);
        assert!(!matches!(Wizard::new().map(|wizard| wizard.step), Some(Step::Trust)));
    }

    #[tokio::test]
    async fn the_agents_trust_dialog_trusts_the_folder_or_declines() {
        let dir = std::env::temp_dir().join(format!("claude-agents-trust-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&dir).unwrap();
        let enter = KeyEvent::new(KeyCode::Enter, KeyModifiers::NONE);

        let mut no = Wizard::agents_trust(&dir);
        assert!(matches!(no.step, Step::Trust));
        no.handle_key(enter, &dir).await.unwrap();
        assert!(no.declined && !no.done);

        let mut yes = Wizard::agents_trust(&dir);
        yes.handle_key(KeyEvent::new(KeyCode::Down, KeyModifiers::NONE), &dir).await.unwrap();
        yes.handle_key(enter, &dir).await.unwrap();
        assert!(yes.done && yes.erase_on_done && !yes.declined);
        assert!(matches!(yes.step, Step::Trust), "nothing follows the dialog");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_third_party_note_leaves_its_indent_unstyled() {
        let lines = wizard(Step::ThirdParty).lines(Rect::new(0, 0, 80, 24));
        let note = lines
            .iter()
            .find(|line| line.spans.iter().any(|span| span.content.starts_with("Foundry: ")))
            .expect("the Foundry note");
        assert_eq!(note.spans[0].content, " ");
        assert_eq!(note.spans[0].style, Style::default(), "the indent is layout");
        assert_eq!(note.spans[1].style.fg, Some(Color::Indexed(246)));
        assert_eq!(note.spans[1].content, "Foundry: https://code.claude.com/docs/en/microsoft-foundry");
    }

    #[test]
    fn the_exit_notice_styles_its_words_and_leaves_the_spaces_default() {
        let mut wizard = wizard(Step::ThirdParty);
        wizard.exit.notice = Some("Ctrl-C");
        let lines = wizard.screen(Rect::new(0, 0, 80, 24));
        let notice = lines
            .iter()
            .find(|line| line.spans.iter().any(|span| span.content == "again"))
            .expect("the exit notice");
        let parts: Vec<(&str, Option<Color>)> =
            notice.spans.iter().map(|span| (span.content.as_ref(), span.style.fg)).collect();
        assert_eq!(
            parts,
            [
                (" ", None),
                ("Press", Some(Color::Indexed(246))),
                (" ", None),
                ("Ctrl-C", Some(Color::Indexed(246))),
                (" ", None),
                ("again", Some(Color::Indexed(246))),
                (" ", None),
                ("to", Some(Color::Indexed(246))),
                (" ", None),
                ("exit", Some(Color::Indexed(246))),
            ]
        );
    }

    #[test]
    fn the_sign_in_step_draws_the_shared_link_block() {
        use crate::tui::login_dialog::Copied;
        use ratatui::widgets::Widget;
        let mut wizard = wizard(Step::OAuth);
        wizard.embedded = true;
        let url = format!("https://example.test/oauth/authorize?state={}", "s".repeat(50));
        wizard.oauth = Some(OauthFlow {
            endpoints: crate::oauth::endpoints().unwrap(),
            url: url.clone(),
            verifier: String::new(),
            state: String::new(),
            claude_ai: true,
            org_uuid: None,
            console_profile: None,
        });
        let area = Rect::new(0, 0, 70, 24);
        let rows = |wizard: &Wizard| -> Vec<String> {
            let mut buffer = Buffer::empty(area);
            Paragraph::new(wizard.lines(area)).render(area, &mut buffer);
            (0..area.height).map(|y| (0..area.width).map(|x| buffer[(x, y)].symbol()).collect::<String>().trim_end().to_string()).collect()
        };
        let lead = " Browser didn't open? Use the URL below to sign in";
        let drawn = rows(&wizard);
        let at = drawn.iter().position(|row| row.starts_with(lead)).unwrap();
        assert_eq!(drawn[at..at + 4], [format!("{lead} (c to copy)"), String::new(), url[..70].to_string(), url[70..].to_string()]);
        wizard.oauth_copied = Some((Copied::Native, Instant::now()));
        assert_eq!(rows(&wizard)[at], format!("{lead} (Copied!)"));
        wizard.oauth_copied = Some((Copied::Native, Instant::now() - Duration::from_secs(3)));
        assert_eq!(rows(&wizard)[at], format!("{lead} (c to copy)"));
        wizard.oauth_copied = Some((Copied::Osc52, Instant::now()));
        assert_eq!(rows(&wizard)[at..at + 3], [lead.to_string(), " (Sent via OSC 52 \u{b7} select the URL manually if paste fails)".to_string(), String::new()]);
        wizard.oauth_copied = None;
        wizard.oauth_error = Some("Invalid code. Please make sure the full code was copied.".into());
        assert_eq!(
            rows(&wizard)[at + 4..at + 7],
            [String::new(), " Invalid code. Please make sure the full code was copied.".to_string(), " Paste code here if prompted >".to_string()]
        );
    }
}

#[cfg(test)]
mod project_list_tests {
    use super::*;

    #[test]
    fn gcloud_config_lines_yield_projects_like_the_reference_regex() {
        assert_eq!(config_projects("[core]\nproject = alpha\naccount = me@example.com\n"), ["alpha"]);
        assert_eq!(config_projects("project=beta\r\nproject = gamma extra"), ["beta", "gamma"]);
        assert_eq!(config_projects("project =\n  delta\n"), ["delta"]);
        assert!(config_projects("  project = indented\nproject_id = other\nproject =\n").is_empty());
    }

    #[test]
    fn overflowing_window_never_starts_on_the_second_row() {
        assert_eq!(list_window(3, 2, 9, 0), (0, 3, 0));
        assert_eq!(list_window(13, 0, 9, 1), (0, 8, 0));
        assert_eq!(list_window(13, 7, 9, 1), (0, 8, 0));
        assert_eq!(list_window(13, 8, 9, 1), (2, 9, 0));
        assert_eq!(list_window(13, 12, 9, 1), (5, 13, 0));
    }
}

#[cfg(test)]
mod frame_state_tests {
    use super::*;

    #[test]
    fn second_press_exits_through_the_whole_window_and_either_timer_clears_the_shared_notice() {
        let start = Instant::now();
        let mut presses = ExitPresses::default();
        assert!(!presses.press(0, start));
        assert!(presses.press(0, start + EXIT_CONFIRM_WINDOW));

        let mut presses = ExitPresses::default();
        assert!(!presses.press(0, start));
        assert!(!presses.press(1, start + Duration::from_millis(500)));
        assert_eq!(presses.notice, Some("Ctrl-D"));
        presses.expire(start + Duration::from_millis(801));
        assert_eq!(presses.notice, None);
        assert!(presses.press(1, start + Duration::from_millis(900)));
    }

    #[test]
    fn frame_repaints_from_scratch_when_it_shrinks_after_filling_the_terminal() {
        let rows = |count: usize| (0..count).map(|row| plain(format!("row {row}"))).collect::<Vec<_>>();
        let area = Rect::new(0, 0, 80, 24);
        let mut frame = LastFrame::default();
        assert!(!frame.repaint(&rows(10), area));
        assert!(!frame.repaint(&rows(8), area));
        assert!(!frame.repaint(&rows(30), area));
        assert_eq!(frame.top, 7, "the cursor row below the frame scrolls one more");
        assert!(!frame.repaint(&rows(28), area));
        assert_eq!(frame.top, 7, "a shrink without a clear cannot scroll back");
        assert!(frame.repaint(&rows(20), area));
        assert_eq!(frame.top, 0);
        assert!(frame.repaint(&rows(20), Rect::new(0, 0, 100, 24)));
    }
}

#[cfg(test)]
mod console_profile_refusal_tests {
    use super::*;

    fn tokens() -> crate::oauth::TokenSet {
        crate::oauth::TokenSet {
            access_token: "at".into(),
            refresh_token: "rt".into(),
            expires_in: 3600,
            expires_known: true,
            refresh_token_expires_in: None,
            scopes: vec!["user:profile".into(), "user:inference".into()],
            account: None,
            organization: None,
            workspace: None,
        }
    }

    fn profile(kind: &str) -> crate::oauth::Profile {
        crate::oauth::Profile { subscription_type: None, rate_limit_tier: None, raw: serde_json::json!({"organization": {"organization_type": kind}}) }
    }

    #[test]
    fn a_claude_ai_organization_is_refused_before_the_grant_is_checked() {
        let mut grant = tokens();
        grant.refresh_token.clear();
        let refusal = console_profile_refusal(&grant, Some(&profile("claude_max")), false).unwrap();
        assert_eq!(
            refusal,
            "This sign-in isn't for an Anthropic Console account, so Claude Code can't use it. Nothing on this computer changed. To use a Claude subscription, sign in again and select \"Claude account with subscription\". To pay for API usage, set up a Console account at https://platform.claude.com and sign in again."
        );
        let pinned = console_profile_refusal(&tokens(), Some(&profile("claude_enterprise")), true).unwrap();
        assert!(pinned.ends_with("This computer's settings require a Console sign-in (forceLoginMethod). Sign in again with a Console account. To get one, go to https://platform.claude.com or ask your administrator."));
        assert_eq!(console_profile_refusal(&tokens(), Some(&profile("api_team")), true), None);
        assert_eq!(
            console_profile_refusal(&grant, Some(&profile("api_individual")), false).as_deref(),
            Some("The sign-in came back without a refresh token, so it would stop working within hours. Try again.")
        );
    }
}
