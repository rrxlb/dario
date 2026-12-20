//! User-only policy. Snapshot before any project environment, helper or session starts.
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::Path;
use std::sync::OnceLock;

const NAME: &str = "security.json";
const MAX_BYTES: u64 = 8192;
static SETTINGS: OnceLock<Settings> = OnceLock::new();

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Network {
    Approved,
    Ask,
    Offline,
}

impl Network {
    fn label(self) -> &'static str {
        match self {
            Self::Approved => "Approved destinations (recommended)",
            Self::Ask => "Ask before first use of each permitted destination",
            Self::Offline => "Offline (only security commands, help and version)",
        }
    }
}

// Mandatory protections deliberately have no serialized switches.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub(crate) struct Settings {
    require_sandbox: bool,
    network: Network,
    pub(crate) allow_plugins: bool,
    pub(crate) feedback_uploads: bool,
    pub(crate) cloud_uploads: bool,
    pub(crate) automatic_updates: bool,
}

// Preserve existing launch grants and interactive upload consent on upgrade.
const DEFAULTS: Settings = Settings {
    require_sandbox: false,
    network: Network::Approved,
    allow_plugins: true,
    feedback_uploads: true,
    cloud_uploads: true,
    automatic_updates: false,
};

impl Settings {
    pub(crate) fn offline(&self) -> bool {
        self.network == Network::Offline
    }

    pub(crate) fn enforce_hardening(&self) -> bool {
        self.require_sandbox || self.network != Network::Approved
    }

    fn json(self) -> String {
        serde_json::to_string_pretty(&self).expect("fixed fields and enum") + "\n"
    }
}

fn load(dir: &Path) -> io::Result<Settings> {
    let file = match crate::private_file::open(dir, NAME, false) {
        Ok(file) => file,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(DEFAULTS),
        Err(e) => return Err(e),
    };
    let mut data = Vec::new();
    file.take(MAX_BYTES + 1).read_to_end(&mut data)?;
    if data.len() as u64 > MAX_BYTES
        || data.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{')
    {
        return Err(io::ErrorKind::InvalidData.into());
    }
    serde_json::from_slice(&data).map_err(|_| io::ErrorKind::InvalidData.into())
}

pub(crate) fn initialize() -> io::Result<()> {
    SETTINGS
        .set(load(&crate::config::config_dir())?)
        .map_err(|_| io::ErrorKind::AlreadyExists.into())
}

pub(crate) fn current() -> &'static Settings {
    SETTINGS.get().unwrap_or(&DEFAULTS)
}

struct SettingsLock(std::fs::File);

impl SettingsLock {
    fn acquire(dir: &Path) -> anyhow::Result<Self> {
        // Keep the lock separate from the file replaced by rename.
        let file = crate::private_file::open(dir, "security.lock", true)?;
        file.try_lock()?;
        Ok(Self(file))
    }
}

impl Drop for SettingsLock {
    fn drop(&mut self) {
        // Closing our handle alone can leave the lock held by an inherited descriptor.
        let _ = self.0.unlock();
    }
}

fn save(dir: &Path, original: Settings, proposed: Settings) -> anyhow::Result<()> {
    let _lock = SettingsLock::acquire(dir)?;
    anyhow::ensure!(load(dir)? == original, "settings changed");
    crate::config::write_private_atomic(&dir.join(NAME), proposed.json().as_bytes())
}

pub(crate) fn offline_command(args: &[String]) -> i32 {
    if let Some(code) = crate::privacy::command(args) {
        return code;
    }
    if let [arg] = args {
        match arg.as_str() {
            "-h" | "--help" => {
                crate::console::print_help(crate::bundled_assets::HELP);
                return 0;
            }
            "-v" | "-V" | "--version" => return crate::argv_fast::entry_early(args).unwrap_or(1),
            _ => {}
        }
    }
    eprintln!("Offline mode blocks sessions and helpers. Run dario security configure to change network access.");
    1
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Service {
    Model,
    WebFetch,
    Mcp,
}

impl Service {
    fn label(self) -> &'static str {
        match self {
            Self::Model => "Model requests",
            Self::WebFetch => "WebFetch",
            Self::Mcp => "MCP",
        }
    }
}

// A WebFetch approval cannot authorize model traffic or MCP to the same server.
// Keep this gate after the caller's existing destination and grant checks.
pub(crate) async fn confirm(url: &reqwest::Url, service: Service) -> Result<(), &'static str> {
    const REFUSED: &str = "Connection requires explicit approval in an interactive terminal.";
    static APPROVALS: tokio::sync::Mutex<BTreeSet<(Service, String)>> =
        tokio::sync::Mutex::const_new(BTreeSet::new());
    match current().network {
        Network::Approved => return Ok(()),
        Network::Offline => return Err("Offline mode blocks connections."),
        Network::Ask => {}
    }
    if !matches!(url.scheme(), "https" | "http") || url.host().is_none() {
        return Err(REFUSED);
    }
    let origin = url.origin().ascii_serialization();
    let key = (service, origin);
    let mut approvals = APPROVALS.lock().await;
    if approvals.contains(&key) {
        return Ok(());
    }
    let prompt = format!(
        "{}\nAllow connections to {} for this process?",
        service.label(),
        key.1
    );
    if !crate::tui::upload_consent::ask_connection(prompt).await {
        if service == Service::Model {
            crate::privacy::observe(url, crate::privacy::Purpose::Model, 0, false, false);
        }
        return Err(REFUSED);
    }
    approvals.insert(key);
    Ok(())
}

fn display(out: &mut impl Write, s: Settings) -> io::Result<()> {
    let mark = |on| if on { "[x]" } else { "[ ]" };
    writeln!(
        out,
        "Credential origin verification, safe redirects and signed updates are required."
    )?;
    writeln!(
        out,
        "1  {} Require sandbox even with a compatibility launch",
        mark(s.require_sandbox)
    )?;
    writeln!(out, "2      Network   {}", s.network.label())?;
    writeln!(
        out,
        "3  {} Allow plugins subject to launch policy",
        mark(s.allow_plugins)
    )?;
    writeln!(
        out,
        "4  {} Allow feedback uploads with confirmation",
        mark(s.feedback_uploads)
    )?;
    writeln!(
        out,
        "5  {} Allow repository, cloud and remote uploads with confirmation",
        mark(s.cloud_uploads)
    )?;
    writeln!(
        out,
        "6  {} Enable verified automatic updates",
        mark(s.automatic_updates)
    )?;
    if crate::updater::configured_releases_base().is_none() {
        writeln!(out, "       Automatic updates unavailable in this build.")?;
    }
    writeln!(
        out,
        "Hardened by default. Compatibility relaxes sandbox and plugin grants."
    )?;
    writeln!(
        out,
        "Ask enforces hardening and prompts for model, WebFetch and HTTP MCP origins."
    )
}

pub(crate) fn status() {
    let mut out = io::stdout().lock();
    let _ = writeln!(out, "User preferences        dario security configure");
    let _ = display(&mut out, *current());
}

pub(crate) fn export() -> i32 {
    i32::from(io::stdout().write_all(current().json().as_bytes()).is_err())
}

fn edit(
    mut input: impl BufRead,
    mut out: impl Write,
    mut draft: Settings,
) -> io::Result<Option<Settings>> {
    loop {
        writeln!(
            out,
            "\nDario Security Settings   /   Proposed configuration\n"
        )?;
        display(&mut out, draft)?;
        write!(out, "\n1-6 change   preview   copy   save   q cancel\n> ")?;
        out.flush()?;
        let mut line = String::new();
        if input.read_line(&mut line)? == 0 {
            return Ok(None);
        }
        match line.trim() {
            "1" => draft.require_sandbox = !draft.require_sandbox,
            "2" => {
                draft.network = match draft.network {
                    Network::Approved => Network::Ask,
                    Network::Ask => Network::Offline,
                    Network::Offline => Network::Approved,
                }
            }
            "3" => draft.allow_plugins = !draft.allow_plugins,
            "4" => draft.feedback_uploads = !draft.feedback_uploads,
            "5" => draft.cloud_uploads = !draft.cloud_uploads,
            "6" if draft.automatic_updates
                || crate::updater::configured_releases_base().is_some() =>
            {
                draft.automatic_updates = !draft.automatic_updates
            }
            "6" => writeln!(out, "This build has no configured signed release channel.")?,
            "preview" => write!(out, "{}", draft.json())?,
            "copy" => match crate::terminal_io::clipboard::copy_and_report(&draft.json()) {
                Ok(path) => writeln!(out, "Configuration {}", path.phrase())?,
                Err(_) => writeln!(out, "Clipboard unavailable. Use preview to copy manually.")?,
            },
            "save" => return Ok(Some(draft)),
            "q" | "cancel" => return Ok(None),
            _ => writeln!(out, "Choose a number or a listed command.")?,
        }
    }
}

pub(crate) fn configure() -> i32 {
    if !io::stdin().is_terminal() || !io::stdout().is_terminal() {
        eprintln!("Security configuration requires an interactive terminal. Use dario security export to inspect settings.");
        return 2;
    }
    let original = *current();
    match edit(io::stdin().lock(), io::stdout().lock(), original) {
        Ok(Some(draft)) => {
            if save(&crate::config::config_dir(), original, draft).is_err() {
                eprintln!("Cannot save security.json. Check profile permissions or concurrent edits and try again.");
                return 1;
            }
            println!("Saved security.json. Restart existing sessions to apply changes.");
            0
        }
        Ok(None) => {
            println!("No changes saved.");
            0
        }
        Err(_) => {
            eprintln!("Terminal error. No changes saved.");
            1
        }
    }
}

#[cfg(test)]
mod tests;
