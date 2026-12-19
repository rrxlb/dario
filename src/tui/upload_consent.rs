//! Never let a background task read from the interactive prompt.
use crossterm::event::{KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use ratatui::text::Line;
use std::io::IsTerminal;
use std::sync::{
    atomic::{AtomicBool, Ordering},
    Mutex,
};
use tokio::sync::oneshot;

static MOUNTED: AtomicBool = AtomicBool::new(false);
static PENDING: Mutex<Option<Prompt>> = Mutex::new(None);
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

struct Prompt {
    word: &'static str,
    message: String,
    typed: String,
    visible: bool,
    reply: oneshot::Sender<bool>,
}
fn pending() -> std::sync::MutexGuard<'static, Option<Prompt>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}
pub(super) struct Mount;
impl Mount {
    pub(super) fn new() -> Self {
        MOUNTED.store(true, Ordering::Release);
        Self
    }
}
impl Drop for Mount {
    fn drop(&mut self) {
        MOUNTED.store(false, Ordering::Release);
        pending().take();
    }
}
struct Clear;
impl Drop for Clear {
    fn drop(&mut self) {
        pending().take();
    }
}

pub(crate) async fn ask(message: String) -> bool {
    prompt(message, "send").await
}

pub(crate) async fn ask_connection(message: String) -> bool {
    prompt(message, "open").await
}

async fn prompt(message: String, word: &'static str) -> bool {
    let _turn = SERIAL.lock().await;
    if !MOUNTED.load(Ordering::Acquire) {
        if !std::io::stdin().is_terminal()
            || !std::io::stderr().is_terminal()
            || crossterm::terminal::is_raw_mode_enabled().unwrap_or(true)
        {
            return false;
        }
        return tokio::task::spawn_blocking(move || {
            eprintln!(
                "\n{message}\nType {word} and press Enter to approve. Any other response cancels."
            );
            let mut answer = String::new();
            std::io::stdin().read_line(&mut answer).is_ok() && answer.trim() == word
        })
        .await
        .unwrap_or(false);
    }
    let (reply, answer) = oneshot::channel();
    *pending() = Some(Prompt {
        word,
        message,
        reply,
        typed: String::new(),
        visible: false,
    });
    let _clear = Clear;
    if !MOUNTED.load(Ordering::Acquire) {
        return false;
    }
    tokio::time::timeout(std::time::Duration::from_secs(120), answer)
        .await
        .ok()
        .and_then(Result::ok)
        .unwrap_or(false)
}

pub(super) fn active() -> bool {
    pending().is_some()
}

pub(super) fn lines(width: u16, height: u16) -> Option<Vec<Line<'static>>> {
    let mut held = pending();
    let p = held.as_mut()?;
    let mut lines = Vec::new();
    // Prompt text is built only from static English labels, decimal counts
    // and canonical ASCII origins, excluding paths, user info and queries.
    for line in p.message.lines() {
        for part in line
            .as_bytes()
            .chunks(usize::from(width.saturating_sub(4).max(1)))
        {
            lines.push(Line::from(String::from_utf8_lossy(part).into_owned()));
        }
    }
    lines.push(Line::from(format!(
        "Type {} + Enter to approve or Esc to cancel  {}",
        p.word, p.typed
    )));
    p.visible = width >= 56 && lines.len() + 2 <= height as usize;
    if !p.visible {
        return Some(vec![Line::from(
            "Enlarge terminal to review request or Esc to cancel.",
        )]);
    }
    Some(lines)
}

pub(super) fn key(key: KeyEvent) -> bool {
    let mut held = pending();
    let Some(p) = held.as_mut() else { return false };
    if key.kind != KeyEventKind::Press {
        return true;
    }
    let result = match key.code {
        KeyCode::Esc => Some(false),
        KeyCode::Char('c') if key.modifiers.contains(KeyModifiers::CONTROL) => Some(false),
        KeyCode::Enter => Some(p.visible && p.typed == p.word),
        KeyCode::Backspace => {
            p.typed.pop();
            None
        }
        KeyCode::Char(c)
            if p.visible
                && key.modifiers.is_empty()
                && p.typed.len() < 5
                && c.is_ascii_alphabetic() =>
        {
            p.typed.push(c);
            None
        }
        _ => None,
    };
    if let Some(result) = result {
        if let Some(prompt) = held.take() {
            let _ = prompt.reply.send(result);
        }
    }
    true
}

#[cfg(test)]
pub(crate) async fn review_connection(
    url: reqwest::Url,
    service: crate::security_settings::Service,
    word: &str,
) -> bool {
    let _mount = Mount::new();
    let task = tokio::spawn(async move {
        crate::security_settings::confirm(&url, service)
            .await
            .is_ok()
    });
    tokio::task::yield_now().await;
    let message = pending().as_ref().expect("fresh approval").message.clone();
    assert!(message.contains("https://example.org"));
    assert!(!message.contains("sensitive"));
    lines(80, 24).unwrap();
    for c in word.chars() {
        assert!(key(KeyEvent::from(KeyCode::Char(c))));
    }
    assert!(key(KeyEvent::from(KeyCode::Enter)));
    task.await.unwrap()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn no_default_yes_or_invisible_approval() {
        let _mount = Mount::new();
        for (visible, typed, allowed) in [
            (false, "send", false),
            (true, "", false),
            (true, "send", true),
        ] {
            let task = tokio::spawn(ask("Approve upload?".into()));
            tokio::task::yield_now().await;
            assert!(active());
            if visible {
                assert!(lines(80, 24).is_some())
            }
            for c in typed.chars() {
                assert!(key(KeyEvent::from(KeyCode::Char(c))))
            }
            assert!(key(KeyEvent::from(KeyCode::Enter)));
            assert_eq!(task.await.unwrap(), allowed);
            assert!(!active());
        }
    }
}
