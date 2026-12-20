#[cfg(unix)]
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Mutex, MutexGuard};
#[cfg(unix)]
use std::sync::Once;
use std::thread::JoinHandle;

#[cfg(unix)]
struct Reader {
    thread: JoinHandle<()>,
    wake: OwnedFd,
}

#[cfg(windows)]
struct Reader {
    thread: JoinHandle<()>,
    stop: console::Event,
}

struct Capture {
    buffer: String,
    capturing: bool,
    reader: Option<Reader>,
}

static CAPTURE: Mutex<Capture> = Mutex::new(Capture {
    buffer: String::new(),
    capturing: false,
    reader: None,
});

#[cfg(unix)]
static ORIGINAL: Mutex<Option<libc::termios>> = Mutex::new(None);

fn capture() -> MutexGuard<'static, Capture> {
    CAPTURE.lock().unwrap_or_else(|error| error.into_inner())
}

pub(crate) fn wanted(args: &[String]) -> bool {
    let first = args.first().map(String::as_str).unwrap_or("");
    if ["update", "upgrade", "doctor", "forward-home-settings"].contains(&first)
        || args.len() == 1 && matches!(first, "--update" | "--upgrade")
    {
        return false;
    }
    let follows = |word: &str, next: &str| args.iter().position(|arg| arg == word).is_some_and(|at| args.get(at + 1).is_some_and(|arg| arg == next));
    let mcp_serve = follows("mcp", "serve");
    let plugin_eval = args.windows(2).any(|pair| matches!(pair[0].as_str(), "plugin" | "plugins") && pair[1] == "eval");
    let remote_control = args.iter().any(|arg| arg == "remote-control" || arg == "rc");
    let agents_json = args.iter().position(|arg| arg == "agents").is_some_and(|at| args[at + 1..].iter().any(|arg| arg == "--json"));
    let background = args.iter().any(|arg| matches!(arg.as_str(), "--bg" | "--background" | "--routine") || arg.starts_with("--routine="));
    !(mcp_serve || plugin_eval || remote_control || agents_json || background)
}

#[cfg(unix)]
pub(crate) fn start() {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || crate::argv::args().skip(1).any(|arg| arg == "-p" || arg == "--print") {
        return;
    }
    let mut state = capture();
    if state.capturing {
        return;
    }
    state.capturing = true;
    state.buffer.clear();
    let started = enter_raw_mode().and_then(|()| spawn_reader());
    match started {
        Some(reader) => state.reader = Some(reader),
        None => {
            state.capturing = false;
            drop(state);
            hand_back_terminal();
        }
    }
}

#[cfg(windows)]
pub(crate) fn start() {
    use std::io::IsTerminal;
    if !std::io::stdin().is_terminal() || crate::argv::args().skip(1).any(|arg| arg == "-p" || arg == "--print") {
        return;
    }
    let mut state = capture();
    if state.capturing {
        return;
    }
    state.capturing = true;
    state.buffer.clear();
    let started = console::enter_raw_mode().and_then(|()| console::spawn_reader());
    match started {
        Some(reader) => state.reader = Some(reader),
        None => {
            state.capturing = false;
            drop(state);
            console::hand_back_terminal();
        }
    }
}

#[cfg(windows)]
mod console {
    use super::{capture, detach, feed, hand_over, Flow, Reader};
    use std::sync::{Mutex, Once};
    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, ReadConsoleInputW, SetConsoleMode, CONSOLE_MODE, ENABLE_WINDOW_INPUT, INPUT_RECORD, KEY_EVENT, STD_INPUT_HANDLE};
    use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent, WaitForMultipleObjects, INFINITE};

    static ORIGINAL: Mutex<Option<CONSOLE_MODE>> = Mutex::new(None);

    pub(super) struct Event(HANDLE);

    // SAFETY: an event handle may be signalled and closed from any thread.
    unsafe impl Send for Event {}

    impl Event {
        pub(super) fn set(&self) {
            // SAFETY: the handle is a live event.
            unsafe { SetEvent(self.0) };
        }
    }

    impl Drop for Event {
        fn drop(&mut self) {
            // SAFETY: the handle is owned here.
            unsafe { CloseHandle(self.0) };
        }
    }

    fn stdin() -> HANDLE {
        // SAFETY: no preconditions.
        unsafe { GetStdHandle(STD_INPUT_HANDLE) }
    }

    pub(super) fn enter_raw_mode() -> Option<()> {
        let mut original: CONSOLE_MODE = 0;
        // SAFETY: stdin is a console (checked by the caller); `original` is writable.
        if unsafe { GetConsoleMode(stdin(), &mut original) } == 0 {
            return None;
        }
        // SAFETY: as above.
        if unsafe { SetConsoleMode(stdin(), ENABLE_WINDOW_INPUT) } == 0 {
            return None;
        }
        *ORIGINAL.lock().unwrap_or_else(|error| error.into_inner()) = Some(original);
        static HOOKS: Once = Once::new();
        HOOKS.call_once(|| {
            crossterm::terminal::set_raw_mode_hook(hand_over);
            // SAFETY: `restore_at_exit` is an `extern "C"` function that
            // never unwinds.
            unsafe { libc::atexit(restore_at_exit) };
        });
        Some(())
    }

    pub(super) fn spawn_reader() -> Option<Reader> {
        // SAFETY: an unnamed manual-reset event, initially unset.
        let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
        if event.is_null() {
            return None;
        }
        let stop = Event(event);
        let wake = event as usize;
        let thread = std::thread::Builder::new().name("early-input".into()).spawn(move || read_loop(wake as HANDLE)).ok()?;
        Some(Reader { thread, stop })
    }

    fn read_loop(stop: HANDLE) {
        let handles = [stdin(), stop];
        let mut units: Vec<u16> = Vec::new();
        loop {
            // SAFETY: both handles stay open while the capture runs.
            let waited = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if waited != WAIT_OBJECT_0 {
                return;
            }
            // SAFETY: `INPUT_RECORD` is plain data the call fills in.
            let mut records: [INPUT_RECORD; 64] = unsafe { std::mem::zeroed() };
            let mut read = 0u32;
            // SAFETY: the buffer holds 64 records; input is waiting, so this
            // does not block.
            if unsafe { ReadConsoleInputW(handles[0], records.as_mut_ptr(), records.len() as u32, &mut read) } == 0 {
                return;
            }
            for record in &records[..read as usize] {
                if u32::from(record.EventType) != KEY_EVENT {
                    continue;
                }
                // SAFETY: a `KEY_EVENT` record holds a key event.
                let key = unsafe { record.Event.KeyEvent };
                // SAFETY: the character union is read as UTF-16.
                let unit = unsafe { key.uChar.UnicodeChar };
                if key.bKeyDown == 0 || unit == 0 {
                    continue;
                }
                for _ in 0..key.wRepeatCount.max(1) {
                    units.push(unit);
                }
            }
            // A lone high surrogate waits for its pair in the next read.
            let keep = units.last().is_some_and(|unit| (0xd800..0xdc00).contains(unit));
            let tail = if keep { units.pop() } else { None };
            let text = String::from_utf16_lossy(&units);
            units.clear();
            units.extend(tail);
            if text.is_empty() {
                continue;
            }
            let flow = feed(&mut capture().buffer, &text);
            match flow {
                Flow::Continue => {}
                Flow::Detach => {
                    detach();
                    return;
                }
                Flow::Interrupt => {
                    detach();
                    std::process::exit(130);
                }
            }
        }
    }

    pub(super) fn hand_back_terminal() {
        let original = ORIGINAL.lock().unwrap_or_else(|error| error.into_inner()).take();
        if let Some(original) = original {
            // SAFETY: the console handle is open; `original` came from it.
            unsafe { SetConsoleMode(stdin(), original) };
        }
    }

    extern "C" fn restore_at_exit() {
        let Ok(mut original) = ORIGINAL.try_lock() else { return };
        if let Some(original) = original.take() {
            // SAFETY: as above.
            unsafe { SetConsoleMode(stdin(), original) };
        }
    }
}

#[cfg(unix)]
fn enter_raw_mode() -> Option<()> {
    // SAFETY: `termios` is plain data that `tcgetattr` fills in.
    let mut original: libc::termios = unsafe { std::mem::zeroed() };
    // SAFETY: fd 0 is open and `original` is a valid termios to write.
    if unsafe { libc::tcgetattr(0, &mut original) } != 0 {
        return None;
    }
    let mut raw = original;
    raw.c_iflag &= !(libc::BRKINT | libc::ICRNL | libc::INPCK | libc::ISTRIP | libc::IXON);
    raw.c_oflag |= libc::ONLCR;
    raw.c_cflag |= libc::CS8;
    raw.c_lflag &= !(libc::ECHO | libc::ICANON | libc::IEXTEN | libc::ISIG);
    raw.c_cc[libc::VMIN] = 1;
    raw.c_cc[libc::VTIME] = 0;
    // SAFETY: fd 0 is open and `raw` is a valid termios.
    if unsafe { libc::tcsetattr(0, libc::TCSADRAIN, &raw) } != 0 {
        return None;
    }
    *ORIGINAL.lock().unwrap_or_else(|error| error.into_inner()) = Some(original);
    static HOOKS: Once = Once::new();
    HOOKS.call_once(|| {
        crossterm::terminal::set_raw_mode_hook(hand_over);
        // SAFETY: `restore_at_exit` is an `extern "C"` function that never
        // unwinds.
        unsafe { libc::atexit(restore_at_exit) };
    });
    Some(())
}

#[cfg(unix)]
fn spawn_reader() -> Option<Reader> {
    let mut fds = [0; 2];
    // SAFETY: `fds` has room for the two descriptors `pipe` returns.
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: `pipe` just opened both descriptors; each is owned once.
    let (wake_read, wake) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
    let thread = std::thread::Builder::new()
        .name("early-input".into())
        .spawn(move || read_loop(wake_read))
        .ok()?;
    Some(Reader { thread, wake })
}

#[cfg(unix)]
fn read_loop(wake: OwnedFd) {
    let mut pending: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let mut fds = [
            libc::pollfd { fd: 0, events: libc::POLLIN, revents: 0 },
            libc::pollfd { fd: wake.as_raw_fd(), events: libc::POLLIN, revents: 0 },
        ];
        // SAFETY: `fds` holds two valid pollfd entries.
        let ready = unsafe { libc::poll(fds.as_mut_ptr(), 2, -1) };
        if ready < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return;
        }
        if fds[1].revents != 0 {
            return;
        }
        if fds[0].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR) == 0 {
            continue;
        }
        // SAFETY: `chunk` is writable for its whole length.
        let read = unsafe { libc::read(0, chunk.as_mut_ptr().cast(), chunk.len()) };
        if read < 0 {
            let kind = std::io::Error::last_os_error().kind();
            if matches!(kind, std::io::ErrorKind::Interrupted | std::io::ErrorKind::WouldBlock) {
                continue;
            }
            return;
        }
        if read == 0 {
            return;
        }
        pending.extend_from_slice(&chunk[..read as usize]);
        let text = decode(&mut pending);
        let flow = feed(&mut capture().buffer, &text);
        match flow {
            Flow::Continue => {}
            Flow::Detach => {
                detach();
                return;
            }
            Flow::Interrupt => {
                detach();
                std::process::exit(130);
            }
        }
    }
}

fn detach() {
    let mut state = capture();
    state.capturing = false;
    state.reader = None;
}

fn decode(pending: &mut Vec<u8>) -> String {
    let mut text = String::new();
    let mut rest: &[u8] = &pending[..];
    loop {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                text.push_str(valid);
                rest = &[];
                break;
            }
            Err(error) => {
                let (valid, after) = rest.split_at(error.valid_up_to());
                // SAFETY: `valid_up_to` bounds a valid UTF-8 prefix.
                text.push_str(unsafe { std::str::from_utf8_unchecked(valid) });
                match error.error_len() {
                    Some(len) => {
                        text.push('\u{fffd}');
                        rest = &after[len..];
                    }
                    None => {
                        rest = after;
                        break;
                    }
                }
            }
        }
    }
    let kept = rest.to_vec();
    *pending = kept;
    text
}

enum Flow {
    Continue,
    Detach,
    Interrupt,
}

fn feed(buffer: &mut String, text: &str) -> Flow {
    let chars: Vec<char> = text.chars().collect();
    let len = chars.len();
    let code = |index: usize| chars[index] as u32;
    let mut n = 0;
    while n < len {
        match code(n) {
            3 => return Flow::Interrupt,
            4 => return Flow::Detach,
            127 | 8 => {
                pop_grapheme(buffer);
                n += 1;
            }
            27 => {
                n += 1;
                match chars.get(n).map(|&next| next as u32) {
                    // CSI: parameters and intermediates, then the final byte.
                    Some(91) => {
                        n += 1;
                        while n < len && code(n) < 64 {
                            n += 1;
                        }
                        if n < len {
                            n += 1;
                        }
                    }
                    Some(93 | 80 | 88 | 94 | 95) => {
                        n += 1;
                        while n < len {
                            if code(n) == 7 {
                                n += 1;
                                break;
                            }
                            if code(n) == 27 && n + 1 < len && code(n + 1) == 92 {
                                n += 2;
                                break;
                            }
                            n += 1;
                        }
                    }
                    Some(79) => n += 2,
                    Some(next) if next != 27 => n += 1,
                    _ => {}
                }
            }
            13 => {
                buffer.push('\n');
                n += 1;
            }
            control if control < 32 && control != 9 && control != 10 => n += 1,
            _ => {
                buffer.push(chars[n]);
                n += 1;
            }
        }
    }
    Flow::Continue
}

fn pop_grapheme(buffer: &mut String) {
    buffer.truncate(buffer.len() - bun_width::graphemes::last(buffer).len());
}

pub(crate) fn stop() {
    let reader = {
        let mut state = capture();
        if !state.capturing {
            return;
        }
        state.capturing = false;
        state.reader.take()
    };
    let Some(reader) = reader else { return };
    #[cfg(unix)]
    // SAFETY: `wake` is the open write end of the reader's pipe.
    unsafe { libc::write(reader.wake.as_raw_fd(), [1u8].as_ptr().cast(), 1) };
    #[cfg(windows)]
    reader.stop.set();
    let _ = reader.thread.join();
}

pub(crate) fn consume() -> String {
    stop();
    let mut state = capture();
    let text = state.buffer.trim_matches(js_space).to_string();
    state.buffer.clear();
    text
}

fn js_space(c: char) -> bool {
    matches!(
        c,
        '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ' | '\u{a0}' | '\u{1680}' | '\u{2000}'..='\u{200a}'
            | '\u{2028}' | '\u{2029}' | '\u{202f}' | '\u{205f}' | '\u{3000}' | '\u{feff}'
    )
}

pub(crate) fn hand_over() {
    stop();
    #[cfg(unix)]
    hand_back_terminal();
    #[cfg(windows)]
    console::hand_back_terminal();
}

pub(crate) fn seed(text: &str) {
    capture().buffer = text.to_string();
}

#[cfg(unix)]
fn hand_back_terminal() {
    let original = ORIGINAL.lock().unwrap_or_else(|error| error.into_inner()).take();
    if let Some(original) = original {
        // SAFETY: fd 0 is open and `original` came from `tcgetattr`.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &original) };
    }
}

#[cfg(unix)]
extern "C" fn restore_at_exit() {
    let Ok(mut original) = ORIGINAL.try_lock() else { return };
    if let Some(original) = original.take() {
        // SAFETY: fd 0 is open and `original` came from `tcgetattr`.
        unsafe { libc::tcsetattr(0, libc::TCSANOW, &original) };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn typed(input: &str) -> String {
        let mut buffer = String::new();
        assert!(matches!(feed(&mut buffer, input), Flow::Continue));
        buffer
    }

    #[test]
    fn text_is_kept_and_return_is_a_newline() {
        assert_eq!(typed("fix the\rbug\ttoo"), "fix the\nbug\ttoo");
    }

    #[test]
    fn backspace_takes_the_last_grapheme() {
        assert_eq!(typed("abc\x7f\x7f"), "a");
        assert_eq!(typed("e\u{301}\x08"), "");
        assert_eq!(typed("a\r\x7f"), "a");
        assert_eq!(typed("\x7f"), "");
        assert_eq!(typed("x\u{1F469}\u{200D}\u{1F4BB}\x7f"), "x");
        assert_eq!(typed("\u{1F1EF}\u{1F1F5}\u{1F1FA}\u{1F1F8}\x7f"), "\u{1F1EF}\u{1F1F5}");
    }

    #[test]
    fn escape_sequences_and_controls_are_dropped() {
        assert_eq!(typed("a\x1b[1;5Ab"), "ab");
        assert_eq!(typed("a\x1b]11;rgb:0/0/0\x07b"), "ab");
        assert_eq!(typed("a\x1bP>|kitty\x1b\\b"), "ab");
        assert_eq!(typed("a\x1bOPb"), "ab");
        assert_eq!(typed("a\x1bxb"), "ab");
        assert_eq!(typed("a\x01\x1ab"), "ab");
    }

    #[test]
    fn ctrl_c_and_ctrl_d_end_the_capture() {
        let mut buffer = String::new();
        assert!(matches!(feed(&mut buffer, "hi\x03there"), Flow::Interrupt));
        assert_eq!(buffer, "hi");
        let mut buffer = String::new();
        assert!(matches!(feed(&mut buffer, "hi\x04there"), Flow::Detach));
        assert_eq!(buffer, "hi");
    }

    #[test]
    fn decoding_waits_for_a_split_character() {
        let mut pending = vec![b'a', 0xc3];
        assert_eq!(decode(&mut pending), "a");
        pending.push(0xa9);
        assert_eq!(decode(&mut pending), "\u{e9}");
        let mut pending = vec![0xff, b'b'];
        assert_eq!(decode(&mut pending), "\u{fffd}b");
    }
}
