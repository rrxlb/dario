pub mod browser;
pub mod clipboard;
#[cfg(test)]
pub mod deep_link_platform;
pub mod images;
#[cfg(test)]
pub mod nonblocking;
pub mod program_resume;
pub mod program_status;
pub mod progress;
pub mod screen_reader;
pub mod serve_watch;
#[cfg(test)]
pub mod spellcheck;
#[cfg(test)]
pub mod stall;

use std::io::{Read, Write};
use std::process::Stdio;
use std::time::{Duration, Instant};

pub const ESC: &str = "\x1b";
pub const BEL: &str = "\x07";
pub const ST: &str = "\x1b\\";
pub const OSC: &str = "\x1b]";

pub mod osc_code {
    pub const SET_TITLE_AND_ICON: u32 = 0;
    pub const HYPERLINK: u32 = 8;
    pub const ITERM2: u32 = 9;
    pub const CLIPBOARD: u32 = 52;
    pub const KITTY: u32 = 99;
    pub const GHOSTTY: u32 = 777;
}

pub(crate) fn env(name: &str) -> Option<String> {
    std::env::var(name).ok().filter(|value| !value.is_empty())
}

fn env_set(name: &str) -> bool {
    env(name).is_some()
}

pub fn platform() -> &'static str {
    crate::platform::platform().as_str()
}

pub fn mux() -> Option<&'static str> {
    if env_set("TMUX") {
        Some("tmux")
    } else if env_set("STY") {
        Some("screen")
    } else if env_set("ZELLIJ") {
        Some("zellij")
    } else {
        None
    }
}

pub fn is_ssh() -> bool {
    env_set("SSH_CONNECTION")
}

pub fn tmux_server_args() -> Option<Vec<String>> {
    env_set("TMUX").then(Vec::new)
}

pub fn terminal() -> Option<String> {
    crate::daemon_client::terminal_name()
}

fn sanitize_osc(text: &str) -> String {
    text.chars()
        .map(|ch| if (ch as u32) < 0x20 || (0x7f..=0x9f).contains(&(ch as u32)) { ' ' } else { ch })
        .collect()
}

pub fn osc(parts: &[&str]) -> String {
    let kitty = terminal().as_deref() == Some("kitty")
        || (parts.first() == Some(&"99") && mux() != Some("screen"));
    let end = if kitty { ST } else { BEL };
    format!("{OSC}{}{end}", sanitize_osc(&parts.join(";")))
}

pub fn passthrough(sequence: &str) -> String {
    match mux() {
        Some("tmux") => format!("\x1bPtmux;{}{ST}", sequence.replace('\x1b', "\x1b\x1b")),
        Some("screen") => format!("\x1bP{}{ST}", sequence.replace('\x1b', "\x1b\x1b")),
        _ => sequence.to_string(),
    }
}

pub fn coerce_version(text: &str) -> Option<(u64, u64, u64)> {
    let start = text.find(|ch: char| ch.is_ascii_digit())?;
    let rest = &text[start..];
    let digits = |text: &str| -> (u64, usize) {
        let end = text.find(|ch: char| !ch.is_ascii_digit()).unwrap_or(text.len());
        (text[..end].parse().unwrap_or(u64::MAX), end)
    };
    let (major, used) = digits(rest);
    let mut version = (major, 0, 0);
    let after = &rest[used..];
    if let Some(minor) = after.strip_prefix('.').filter(|text| text.starts_with(|ch: char| ch.is_ascii_digit())) {
        let (value, used) = digits(minor);
        version.1 = value;
        if let Some(patch) = minor[used..].strip_prefix('.').filter(|text| text.starts_with(|ch: char| ch.is_ascii_digit())) {
            version.2 = digits(patch).0;
        }
    }
    Some(version)
}

pub fn is_vte_based(terminal: Option<&str>) -> bool {
    env_set("VTE_VERSION")
        && matches!(terminal, Some("vte-based" | "gnome-terminal"))
        && env("TERM").unwrap_or_default().trim().starts_with("xterm")
        && !env_set("TMUX")
        && !env_set("STY")
        && std::env::var_os("ZELLIJ").is_none()
        && !["XTERM_VERSION", "ALACRITTY_WINDOW_ID", "ALACRITTY_LOG", "KITTY_WINDOW_ID", "WEZTERM_PANE", "INSIDE_EMACS", "VIM_TERMINAL", "NVIM"]
            .iter()
            .any(|name| env(name).is_some_and(|value| !value.trim().is_empty()))
}

pub fn prints_unknown_sequences() -> bool {
    crate::daemon_client::prints_unknown_sequences()
}

pub fn osc52_utf8_bug() -> bool {
    if std::env::var("TERM_PROGRAM").as_deref() != Ok("vscode") {
        return false;
    }
    let Some(version) = std::env::var("TERM_PROGRAM_VERSION").ok() else { return false };
    let Some(caps) = DOTTED.captures(&version) else { return false };
    let part = |index: usize| caps.get(index).and_then(|m| m.as_str().parse::<u64>().ok());
    let (Some(major), Some(minor), Some(patch)) = (part(1), part(2), part(3)) else { return false };
    let packed = major * 1_000_000 + minor * 1000 + patch;
    (1_123_000..1_125_000).contains(&packed)
}

static DOTTED: std::sync::LazyLock<regex::Regex> =
    std::sync::LazyLock::new(|| regex::Regex::new(r"^(\d+)\.(\d+)\.(\d+)").expect("valid pattern"));

pub(crate) fn which(program: &str) -> Option<String> {
    crate::platform::which(program).map(|path| path.display().to_string())
}

pub(crate) struct Ran {
    pub code: i32,
    pub stdout: String,
}

pub(crate) fn run(program: &str, args: &[&str], input: Option<&str>, timeout: Duration) -> Ran {
    let failed = Ran { code: 1, stdout: String::new() };
    let Ok(mut child) = crate::platform::command(program)
        .args(args)
        .stdin(if input.is_some() { Stdio::piped() } else { Stdio::null() })
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    else {
        return failed;
    };
    if let (Some(text), Some(mut stdin)) = (input, child.stdin.take()) {
        let text = text.to_string();
        std::thread::spawn(move || {
            let _ = stdin.write_all(text.as_bytes());
        });
    }
    let mut stdout = child.stdout.take();
    let reader = std::thread::spawn(move || {
        let mut out = Vec::new();
        if let Some(pipe) = stdout.as_mut() {
            let _ = pipe.read_to_end(&mut out);
        }
        out
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break Some(status),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                break None;
            }
        }
    };
    let out = reader.join().unwrap_or_default();
    match status {
        Some(status) => Ran { code: status.code().unwrap_or(1), stdout: String::from_utf8_lossy(&out).into_owned() },
        None => failed,
    }
}

pub(crate) fn feed(program: &str, args: &[&str], timeout: Duration, input: &str) -> Option<i32> {
    let mut child = crate::platform::command(program)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(input.as_bytes());
    }
    let deadline = Instant::now() + timeout;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => return status.code(),
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

pub(crate) fn js_len(text: &str) -> usize {
    text.encode_utf16().count()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn versions_coerce_like_semver() {
        assert_eq!(coerce_version("3.6.6"), Some((3, 6, 6)));
        assert_eq!(coerce_version("v1.2"), Some((1, 2, 0)));
        assert_eq!(coerce_version("build 20240203-110809"), Some((20240203, 0, 0)));
        assert_eq!(coerce_version("none"), None);
    }

    #[test]
    fn osc_bodies_lose_control_characters() {
        assert_eq!(sanitize_osc("a\nb\x07c\u{9b}d"), "a b c d");
    }
}
