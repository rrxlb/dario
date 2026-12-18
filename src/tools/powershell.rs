use serde_json::{json, Value};

use super::ToolDef;

const HEAD: &str = r#"Executes a given PowerShell command with optional timeout. Working directory persists between commands; shell state (variables, functions) does not.

IMPORTANT: This tool is for terminal operations via PowerShell: git, npm, docker, and PS cmdlets. DO NOT use it for file operations (reading, writing, editing, searching, finding files) - use the specialized tools for this instead.

"#;
const BEFORE: &str = r#"Before executing the command, please follow these steps:

1. Directory Verification:
   - If the command will create new directories or files, first use `Get-ChildItem` (or `ls`) to verify the parent directory exists and is the correct location

2. Command Execution:
   - Always quote file paths that contain spaces with double quotes
   - Capture the output of the command.

PowerShell Syntax Notes:
   - Variables use $ prefix: $myVar = "value"
   - Escape character is backtick (`), not backslash
   - Use Verb-Noun cmdlet naming: Get-ChildItem, Set-Location, New-Item, Remove-Item
   - Common aliases: ls (Get-ChildItem), cd (Set-Location), cat (Get-Content), rm (Remove-Item)
   - Give helper functions a new Verb-Noun name such as Read-Doc, also in script files. A built-in alias (rd, rm, del, ri, sc, mv and others) runs instead of a function with the same name, with no warning.
   - Pipe operator | works similarly to bash but passes objects, not text
   - Use Select-Object, Where-Object, ForEach-Object for filtering and transformation
   - String interpolation: "Hello $name" or "Hello $($obj.Property)"
   - Registry access uses PSDrive prefixes: `HKLM:\SOFTWARE\...`, `HKCU:\...` — NOT raw `HKEY_LOCAL_MACHINE\...`
   - Environment variables: read with `$env:NAME`, set with `$env:NAME = "value"` (NOT `Set-Variable` or bash `export`)
   - Call native exe with spaces in path via call operator: `& "C:\Program Files\App\app.exe" arg1 arg2`

Unix commands that DO NOT exist in PowerShell — use the equivalent instead:
   - head / tail → `Get-Content file -TotalCount N` / `-Tail N`; piped: `| Select-Object -First N` / `-Last N`
   - which → `(Get-Command name).Source`
   - touch → `if (-not (Test-Path path)) { New-Item -ItemType File path }` (NEVER use `New-Item -Force` on a file — it truncates existing content)
   - wc -l → `(Get-Content file | Measure-Object -Line).Lines`
   - mkdir -p → `New-Item -ItemType Directory -Force path` (`-p` is not a PowerShell flag)
   - rm -rf → `Remove-Item -Recurse -Force path`
   - ln -s → `New-Item -ItemType SymbolicLink -Path link -Target target`
   - chmod / chown → not applicable on Windows; use `icacls` only if ACL changes are required
   - 2>/dev/null → `2>$null` (but stderr is captured for you — usually unnecessary)
   - VAR=x cmd → `$env:VAR = 'x'; cmd` (PowerShell has no inline env-var prefix)
   - Bash control flow (`if [ -f x ]`, `for x in *`, backtick ``cmd`` substitution) is a parser error — use `if (Test-Path x)`, `foreach ($x in ...)`, `$(cmd)`

Exit-code note: `-ErrorAction SilentlyContinue` suppresses error OUTPUT but the cmdlet failure still causes this tool to report exit 1. To make a cmdlet failure truly non-fatal, promote it to terminating and swallow it: `try { Cmdlet ... -ErrorAction Stop } catch {}` (without `-ErrorAction Stop`, non-terminating errors skip the `catch` and still exit 1).

Interactive and blocking commands (this tool runs with -NonInteractive and stdin attached to the null device — console prompts read EOF or error immediately; GUI prompts can still block until timeout):
   - NEVER use `Read-Host`, `Get-Credential`, `Out-GridView`, `$Host.UI.PromptForChoice`, or `pause`
   - Destructive cmdlets (`Remove-Item`, `Stop-Process`, `Clear-Content`, etc.) may prompt for confirmation. Add `-Confirm:$false` when you intend the action to proceed. Use `-Force` for read-only/hidden items.
   - Never use `git rebase -i`, `git add -i`, or other commands that open an interactive editor

Passing multiline strings (commit messages, file content) to native executables:
   - Use a single-quoted here-string so PowerShell does not expand `$` or backticks inside. The closing `'@` MUST be at column 0 (no leading whitespace) on its own line — indenting it is a parse error:
<example>
"#;
const AFTER_GIT_WORD: &str = r#" -m @'
Commit message here.
Second line with $literal dollar signs.
'@
</example>
   - Use `@'...'@` (single-quoted, literal) not `@"..."@` (double-quoted, interpolated) unless you need variable expansion
   - For arguments containing `-`, `@`, or other characters PowerShell parses as operators, use the stop-parsing token: `git log --% --format=%H`

Usage notes:
  - The command argument is required.
  - You can specify an optional timeout in milliseconds (up to "#;
const AVOID: &str = r#"  - Avoid using PowerShell to run commands that have dedicated tools, unless explicitly instructed:
    - File search: Use Glob (NOT Get-ChildItem -Recurse)
    - Content search: Use Grep (NOT Select-String)
    - Read files: Use Read (NOT Get-Content)
    - Edit files: Use Edit
    - Write files: Use Write (NOT Set-Content/Out-File)
    - Communication: Output text directly (NOT Write-Output/Write-Host)
  - When issuing multiple commands:
    - If the commands are independent and can run in parallel, make multiple PowerShell tool calls in a single message.
    - If the commands depend on each other and must run sequentially, chain them in a single PowerShell call (see edition-specific chaining syntax above).
    - Use `;` only when you need to run commands sequentially but don't care if earlier commands fail.
    - DO NOT use newlines to separate commands (newlines are ok in quoted strings and here-strings)
  - Do NOT prefix commands with `cd` or `Set-Location` -- the working directory is already set to the correct project directory automatically."#;
const GIT_COMMANDS: &str = r#"
  - For git commands:
    - Prefer to create a new commit rather than amending an existing commit.
    - Before running destructive operations (e.g., git reset --hard, git push --force, git checkout --), consider whether there is a safer alternative that achieves the same goal. Only use destructive operations when they are truly the best approach.
    - Never skip hooks (--no-verify) or bypass signing (--no-gpg-sign, -c commit.gpgsign=false) unless the user has explicitly asked for it. If a hook fails, investigate and fix the underlying issue.
    - Do not commit files that likely contain secrets (.env, credentials.json, .claude/settings.local.json, etc). Warn the user if they specifically request to commit those files."#;
const DESCRIPTION_LINE: &str = "  - It is very helpful if you write a clear, concise description of what this command does.\n";
const PS_ALIAS_NOTE: &str = "Give helper functions a new Verb-Noun name such as Read-Doc, also in script files. A built-in alias (rd, rm, del, ri, sc, mv and others) runs instead of a function with the same name, with no warning.";

const BUILD_TOOLS: [&str; 38] = [
    "git", "node", "npm", "npx", "yarn", "pnpm", "bun", "deno", "tsc", "python", "python3", "py", "pip",
    "uv", "poetry", "ruby", "gem", "bundle", "rake", "dotnet", "msbuild", "nuget", "cl", "nmake", "cmake",
    "ninja", "make", "gcc", "g++", "clang", "cargo", "rustc", "go", "java", "javac", "mvn", "gradle", "docker",
];

pub fn shell_path() -> Option<std::path::PathBuf> {
    crate::platform::shell::powershell().map(std::path::Path::to_path_buf)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Edition {
    Core,
    Desktop,
    Unknown,
}

pub fn edition() -> Edition {
    let Some(path) = shell_path() else { return Edition::Unknown };
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("").to_ascii_lowercase();
    if name.strip_suffix(".exe").unwrap_or(&name) == "pwsh" {
        Edition::Core
    } else {
        Edition::Desktop
    }
}

fn edition_text(edition: Edition) -> &'static str {
    match edition {
        Edition::Desktop => "PowerShell edition: Windows PowerShell 5.1 (powershell.exe)\n   - Pipeline chain operators `&&` and `||` are NOT available \u{2014} they cause a parser error. To run B only if A succeeds: `A; if ($?) { B }`. To chain unconditionally: `A; B`.\n   - Ternary (`?:`), null-coalescing (`??`), and null-conditional (`?.`) operators are NOT available. Use `if/else` and explicit `$null -eq` checks instead.\n   - Avoid `2>&1` on native executables. In 5.1, redirecting a native command's stderr inside PowerShell wraps each line in an ErrorRecord (NativeCommandError) and sets `$?` to `$false` even when the exe returned exit code 0. stderr is already captured for you \u{2014} don't redirect it.\n   - `>`, `>>`, and `Out-File` usually default to UTF-8 (with BOM) in this environment, but `Set-Content`/`Add-Content` still default to the system ANSI codepage \u{2014} when writing a file other tools will read, pass `-Encoding utf8` explicitly to `Out-File`/`Set-Content`.\n   - `ConvertFrom-Json` returns a PSCustomObject, not a hashtable. `-AsHashtable` is not available.",
        Edition::Core => "PowerShell edition: PowerShell 7+ (pwsh)\n   - Pipeline chain operators `&&` and `||` ARE available and work like bash. Prefer `cmd1 && cmd2` over `cmd1; cmd2` when cmd2 should only run if cmd1 succeeds.\n   - Ternary (`$cond ? $a : $b`), null-coalescing (`??`), and null-conditional (`?.`) operators are available.\n   - Default file encoding is UTF-8 without BOM.",
        Edition::Unknown => "PowerShell edition: unknown \u{2014} assume Windows PowerShell 5.1 for compatibility\n   - Do NOT use `&&`, `||`, ternary `?:`, null-coalescing `??`, or null-conditional `?.`. These are PowerShell 7+ only and parser-error on 5.1.\n   - To chain commands conditionally: `A; if ($?) { B }`. Unconditionally: `A; B`.",
    }
}

fn detected_build_tools() -> Vec<&'static str> {
    let Some(path) = std::env::var_os("PATH") else { return Vec::new() };
    let extensions: Vec<String> = if cfg!(windows) {
        std::env::var("PATHEXT")
            .unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".into())
            .to_ascii_lowercase()
            .split(';')
            .filter(|ext| !ext.is_empty())
            .map(str::to_string)
            .collect()
    } else {
        Vec::new()
    };
    let mut found = std::collections::HashSet::new();
    for dir in std::env::split_paths(&path) {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        for entry in entries.flatten() {
            let Some(name) = entry.file_name().to_str().map(str::to_string) else { continue };
            let stem = if cfg!(windows) {
                let lower = name.to_ascii_lowercase();
                match lower.rfind('.') {
                    Some(dot) if dot > 0 && extensions.iter().any(|ext| *ext == lower[dot..]) => lower[..dot].to_string(),
                    _ => continue,
                }
            } else {
                name.clone()
            };
            if BUILD_TOOLS.contains(&stem.as_str()) && crate::platform::is_executable(&entry.path()) {
                found.insert(stem);
            }
        }
    }
    BUILD_TOOLS.iter().copied().filter(|tool| found.contains(*tool)).collect()
}

fn js_number(value: f64) -> String {
    if value.fract() == 0.0 && value.abs() < 1e15 {
        format!("{}", value as i64)
    } else {
        format!("{value}")
    }
}

pub struct Settings {
    pub background_runs: bool,
    pub completion_notice: bool,
    pub stops_after_reply: bool,
    pub can_yield: bool,
    pub deadline: bool,
    pub single_shot: bool,
    pub git_left_out: bool,
    pub on_windows: bool,
    pub edition: Edition,
    pub build_tools: Vec<&'static str>,
    pub foreground_default_ms: u64,
    pub foreground_max_ms: u64,
    pub output_chars: usize,
}

impl Settings {
    pub fn current(single_shot: bool) -> Self {
        let (foreground_default_ms, foreground_max_ms) = super::bash_timeout_bounds();
        let cwd = std::env::current_dir().unwrap_or_default();
        Self {
            background_runs: !super::background_tasks_disabled(),
            completion_notice: true,
            stops_after_reply: false,
            can_yield: false,
            deadline: super::background_deadline(),
            single_shot,
            git_left_out: !crate::prompt::git_instructions_enabled(&cwd),
            on_windows: cfg!(windows),
            edition: edition(),
            build_tools: if crate::config::growthbook_feature("tengu_brass_sled") == Some(Value::Bool(true)) {
                detected_build_tools()
            } else {
                Vec::new()
            },
            foreground_default_ms,
            foreground_max_ms,
            output_chars: super::persist::bash_read_cap(),
        }
    }

    fn background_bounds(&self) -> (u64, u64) {
        super::background_timeout_bounds(self.single_shot, (self.foreground_default_ms, self.foreground_max_ms))
    }
}

fn deadline_sentence(settings: &Settings) -> String {
    if !settings.deadline {
        return String::new();
    }
    let (default_ms, max_ms) = settings.background_bounds();
    let max_text = if max_ms < 7_200_000 {
        format!("{} minutes", (max_ms as f64 / 60_000.0).round() as u64)
    } else {
        format!("{} hours", (max_ms as f64 / 3_600_000.0).round() as u64)
    };
    format!(
        " With `run_in_background` the timeout is instead how long the command may run in the background (default {default_ms}ms / {} minutes, max {max_ms}ms / {max_text}); at that limit it is stopped{}.",
        (default_ms as f64 / 60_000.0).round() as u64,
        if settings.stops_after_reply { "" } else { " and you are notified" },
    )
}

fn background_line(settings: &Settings) -> Option<String> {
    if !settings.background_runs {
        return None;
    }
    const NO_NOTICE: &str = "Nothing notifies you when the command finishes: read the output file that the result names to check on it. The file gets no line when the command ends, so if you need to know that it has, end the command with an `echo` of your own.";
    if !settings.completion_notice {
        return Some(format!(
            "  - You can use the `run_in_background` parameter to run the command in the background. Only use this if you don't need the result immediately. {NO_NOTICE}"
        ));
    }
    let advice = if settings.stops_after_reply {
        "Only use this if you don't need the result immediately; you'll be notified if it finishes while you are still working. After your reply you may not be told when it ends, and a few minutes later it is likely stopped, so if you need its result, wait for it before you reply."
    } else {
        "Only use this if you don't need the result immediately and are OK being notified when the command completes later. You do not need to check the output right away - you'll be notified when it finishes."
    };
    Some(format!(
        "  - You can use the `run_in_background` parameter to run the command in the background. {advice}{}",
        deadline_sentence(settings)
    ))
}

fn sleep_lines(settings: &Settings) -> Option<String> {
    if !settings.background_runs {
        return None;
    }
    let notice = settings.completion_notice;
    let stops = settings.stops_after_reply;
    let mut text = String::from("  - Avoid unnecessary `Start-Sleep` commands:\n    - Do not sleep between commands that can run immediately \u{2014} just run them.");
    if notice && !stops {
        text.push_str("\n    - If your command is long running and you would like to be notified when it finishes \u{2014} simply run your command using `run_in_background`. There is no need to sleep in this case.");
    }
    text.push_str("\n    - Do not retry failing commands in a sleep loop \u{2014} diagnose the root cause or consider an alternative approach.");
    if settings.can_yield {
        text.push_str("\n    - To wait on background work, call Yield.");
    }
    if notice {
        text.push_str(&format!(
            "\n    - If waiting for a background task you started with `run_in_background`, you will be notified {} \u{2014} do not poll.",
            if stops { "if it completes while you are still working" } else { "when it completes" }
        ));
    }
    text.push_str("\n    - If you must poll an external process, use a check command rather than sleeping first.\n    - If you must sleep, keep the duration short to avoid blocking the user.");
    Some(text)
}

pub fn description(settings: &Settings) -> String {
    let msvc = if settings.on_windows {
        "\n   - Exception: the MSVC toolchain (`cl`, `nmake`, `msbuild`) is only on PATH inside a Visual Studio developer shell, so it may be installed even if not listed. Environment changes do NOT persist between commands, so initialize and build in ONE command: `cmd /c '\"C:\\Program Files\\Microsoft Visual Studio\\<year>\\<edition>\\VC\\Auxiliary\\Build\\vcvarsall.bat\" x64 && <build command>'`"
    } else {
        ""
    };
    let tools = if settings.build_tools.is_empty() {
        String::new()
    } else {
        format!(
            "\nDeveloper tools verified on this machine's PATH: {}\n   - Prefer these. A build/dev tool NOT in this list is likely not installed \u{2014} do not assume `make`, `gcc`, or a package manager is available unless listed. Check with `if (Get-Command <name> -ErrorAction SilentlyContinue) {{ ... }}` before relying on an unlisted tool, and prefer a listed equivalent.{msvc}\n",
            settings.build_tools.join(", ")
        )
    };
    let mut text = String::with_capacity(9000);
    text.push_str(HEAD);
    text.push_str(edition_text(settings.edition));
    text.push('\n');
    text.push_str(&tools);
    text.push('\n');
    text.push_str(BEFORE);
    text.push_str(if settings.git_left_out { "tool" } else { "git commit" });
    text.push_str(AFTER_GIT_WORD);
    let max = settings.foreground_max_ms as f64;
    let default = settings.foreground_default_ms as f64;
    text.push_str(&format!(
        "{}ms / {} minutes for a foreground command). If not specified, commands will timeout after {}ms ({} minutes).\n",
        js_number(max),
        js_number(max / 60_000.0),
        js_number(default),
        js_number(default / 60_000.0),
    ));
    text.push_str(DESCRIPTION_LINE);
    text.push_str(&format!(
        "  - If the output exceeds {} characters, output will be truncated before being returned to you.\n",
        settings.output_chars
    ));
    if let Some(line) = background_line(settings) {
        text.push_str(&line);
        text.push('\n');
    }
    text.push_str(AVOID);
    if let Some(sleep) = sleep_lines(settings) {
        text.push('\n');
        text.push_str(&sleep);
    }
    text.push_str(GIT_COMMANDS);
    text
}

pub fn def(single_shot: bool) -> ToolDef {
    let settings = Settings::current(single_shot);
    let mut properties = json!({
        "command": {"description": "The PowerShell command to execute", "type": "string"},
        "timeout": {"description": format!("Optional timeout in milliseconds (max {} for a foreground command)", settings.foreground_max_ms), "type": "number"},
        "description": {"description": "Clear, concise description of what this command does in active voice.", "type": "string"},
        "run_in_background": {"description": background_property(&settings), "type": "boolean"},
        "dangerouslyDisableSandbox": {"description": "Set this to true to dangerously override sandbox mode and run commands without sandboxing.", "type": "boolean"}
    });
    if !settings.background_runs {
        if let Some(map) = properties.as_object_mut() {
            map.remove("run_in_background");
        }
    }
    ToolDef {
        name: "PowerShell".into(),
        description: description(&settings),
        input_schema: json!({
            "$schema": "https://json-schema.org/draft/2020-12/schema",
            "type": "object",
            "properties": properties,
            "required": ["command"],
            "additionalProperties": false
        }),
        defer_loading: false,
    }
}

fn background_property(settings: &Settings) -> String {
    if !settings.deadline {
        return "Set to true to run this command in the background.".into();
    }
    let (default_ms, max_ms) = settings.background_bounds();
    format!(
        "Set to true to run this command in the background. With it, `timeout` limits how long the command may run in the background before it is stopped (default {default_ms} ms, max {max_ms} ms)."
    )
}

/// The PowerShell the tool runs, or the edition's usual name when none was
/// found on this machine.
pub(crate) fn shell_or_default() -> std::path::PathBuf {
    shell_path().unwrap_or_else(|| std::path::PathBuf::from(if cfg!(windows) { "powershell" } else { "pwsh" }))
}

// Automatic helpers must never resolve powershell.exe via a project's
// PATH, working directory, or a settings-provided SystemRoot.
#[cfg(windows)]
pub(super) fn desktop_shell() -> Option<&'static std::path::Path> {
    use std::os::windows::ffi::OsStringExt;
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    static SHELL: std::sync::LazyLock<Option<std::path::PathBuf>> = std::sync::LazyLock::new(|| {
        let mut dir = [0u16; 260];
        // SAFETY: dir is writable for exactly the buffer size supplied.
        let len = unsafe { GetSystemDirectoryW(dir.as_mut_ptr(), dir.len() as u32) } as usize;
        if len == 0 || len >= dir.len() {
            return None;
        }
        let shell = std::path::PathBuf::from(std::ffi::OsString::from_wide(&dir[..len]))
            .join(r"WindowsPowerShell\v1.0\powershell.exe");
        shell.is_file().then_some(shell)
    });
    SHELL.as_deref()
}

fn launch_flags(respect_execution_policy: bool) -> Vec<&'static str> {
    let mut flags = vec!["-NoProfile", "-NonInteractive"];
    if !respect_execution_policy {
        flags.extend(["-ExecutionPolicy", "Bypass"]);
    }
    flags
}

pub(crate) fn shell_argv(shell: &std::path::Path, script: &str) -> Vec<std::ffi::OsString> {
    let respect = crate::env_registry::js_truthy("CLAUDE_CODE_POWERSHELL_RESPECT_EXECUTION_POLICY");
    std::iter::once(shell.as_os_str().to_owned())
        .chain(launch_flags(respect).into_iter().map(std::ffi::OsString::from))
        .chain(["-Command".into(), script.into()])
        .collect()
}

// Desktop PowerShell can prepend the console encoding's BOM to a native
// program's stdin, turning its first command into an unknown command.
#[cfg(any(windows, test))]
const WINDOWS_PRELUDE: &str = "try { $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8' } catch {}; try { $global:ProgressPreference = 'SilentlyContinue' } catch {}; try { if ($PSVersionTable.PSVersion.Major -ge 7) { $ErrorView = 'ConciseView' } } catch {}; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { try { $OutputEncoding = [System.Text.UTF8Encoding]::new() } catch {}; try { if ([Console]::InputEncoding.GetPreamble()) { [Console]::InputEncoding = [System.Text.UTF8Encoding]::new() } } catch {}; if ($null -ne $PSStyle) { try { $PSStyle.OutputRendering = 'PlainText' } catch {} } }; ";
#[cfg(windows)]
const UTF8_PRELUDE: &str = WINDOWS_PRELUDE;
#[cfg(not(windows))]
const UTF8_PRELUDE: &str = "try { $PSDefaultParameterValues['Out-File:Encoding'] = 'utf8' } catch {}; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') { try { $OutputEncoding = [System.Text.UTF8Encoding]::new() } catch {}; if ($null -ne $PSStyle) { try { $PSStyle.OutputRendering = 'PlainText' } catch {} } }; ";

/// A script that opens with `using`, `param(`, a named block or an
/// attribute must stay first, so nothing may be put in front of it.
fn must_lead(script: &str) -> bool {
    static NAMED_BLOCK: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)^(begin|process|end|clean|dynamicparam)\s*\{").expect("valid named-block pattern"));
    static USING: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)^using\s+(namespace|module|assembly)\b").expect("valid using pattern"));
    static PARAM: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"(?i)^param\s*\(").expect("valid param pattern"));
    static ATTRIBUTE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| regex::Regex::new(r"^\[\w").expect("valid attribute pattern"));
    static STATIC_CALL: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"^\[[\w.]+\]::").expect("valid static-call pattern"));
    let mut rest = script;
    loop {
        rest = rest.trim_start_matches(|c: char| c.is_whitespace() || c == ';');
        if rest.starts_with('#') {
            rest = rest.find('\n').map_or("", |at| &rest[at..]);
            continue;
        }
        if let Some(after) = rest.strip_prefix("<#") {
            rest = after.find("#>").map_or("", |at| &after[at + 2..]);
            continue;
        }
        break;
    }
    USING.is_match(rest) || PARAM.is_match(rest) || NAMED_BLOCK.is_match(rest) || (ATTRIBUTE.is_match(rest) && !STATIC_CALL.is_match(rest))
}

fn single_quoted(text: &str, what: &str) -> Result<String, String> {
    if let Some(quote) = text.chars().find(|c| ('\u{2018}'..='\u{201f}').contains(c)) {
        return Err(format!(
            "Cannot safely quote {what} in a PowerShell single-quoted string literal: it contains U+{:04X}, which PowerShell's tokenizer treats as a quote delimiter",
            quote as u32
        ));
    }
    Ok(format!("'{}'", text.replace('\'', "''")))
}

/// The script PowerShell runs for `command`: UTF-8 output, the command's own
/// exit code kept, and the final location written to `cwd_file` so the next
/// command starts there.
pub(crate) fn command_string(command: &str, cwd_file: Option<&std::path::Path>) -> Result<String, String> {
    command_with_prelude(command, cwd_file, UTF8_PRELUDE)
}

fn command_with_prelude(command: &str, cwd_file: Option<&std::path::Path>, prelude: &str) -> Result<String, String> {
    let prelude = if must_lead(command) { "" } else { prelude };
    let location = match cwd_file {
        Some(path) => format!(
            "\n; (Get-Location).Path | Out-File -FilePath {} -Encoding utf8 -NoNewline",
            single_quoted(&path.to_string_lossy(), "the temp-directory path (override with CLAUDE_CODE_TMPDIR)")?
        ),
        None => String::new(),
    };
    Ok(format!(
        "{prelude}{command}\n; $_ec = if ($null -ne $LASTEXITCODE) {{ $LASTEXITCODE }} elseif ($?) {{ 0 }} else {{ 1 }}{location}\n; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {{ $host.SetShouldExit($_ec) }} else {{ exit $_ec }}"
    ))
}

fn env_defaults(set: impl Fn(&str) -> bool) -> Vec<(&'static str, &'static str)> {
    [("PYTHONIOENCODING", "utf-8:surrogateescape"), ("NO_COLOR", "1")]
        .into_iter()
        .filter(|(name, _)| !set(name) && !(*name == "NO_COLOR" && set("FORCE_COLOR")))
        .collect()
}

/// Output settings a PowerShell command gets unless this session's
/// environment already chose them.
pub(crate) fn apply_env(command: &mut tokio::process::Command) {
    #[cfg(windows)]
    command.env_remove("SHELL");
    for (name, value) in env_defaults(|name| std::env::var_os(name).is_some()) {
        command.env(name, value);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn settings(edition: Edition) -> Settings {
        Settings {
            background_runs: true,
            completion_notice: true,
            stops_after_reply: false,
            can_yield: false,
            deadline: true,
            single_shot: true,
            git_left_out: false,
            on_windows: false,
            edition,
            build_tools: Vec::new(),
            foreground_default_ms: 120_000,
            foreground_max_ms: 600_000,
            output_chars: 30_000,
        }
    }

    #[test]
    fn default_prompt_names_the_edition_and_the_background_deadline() {
        let text = description(&settings(Edition::Unknown));
        assert!(text.contains("PowerShell edition: unknown"));
        assert!(text.contains("(default 600000ms / 10 minutes, max 7200000ms / 2 hours); at that limit it is stopped and you are notified."));
        assert!(text.contains("up to 600000ms / 10 minutes for a foreground command). If not specified, commands will timeout after 120000ms (2 minutes)."));
        assert!(text.ends_with("Warn the user if they specifically request to commit those files."));
    }

    #[test]
    fn switches_remove_their_lines() {
        let mut off = settings(Edition::Core);
        off.background_runs = false;
        off.git_left_out = true;
        off.build_tools = vec!["git", "node"];
        let text = description(&off);
        assert!(text.contains("PowerShell 7+ (pwsh)"));
        assert!(!text.contains("run_in_background"));
        assert!(!text.contains("Start-Sleep"));
        assert!(text.contains("tool -m @'"));
        assert!(text.contains("Developer tools verified on this machine's PATH: git, node\n"));
    }

    #[test]
    fn powershell_starts_without_profile_or_prompts_and_bypasses_the_execution_policy_unless_told() {
        assert_eq!(launch_flags(false), ["-NoProfile", "-NonInteractive", "-ExecutionPolicy", "Bypass"]);
        assert_eq!(launch_flags(true), ["-NoProfile", "-NonInteractive"]);
    }

    #[test]
    fn the_script_keeps_the_exit_code_and_writes_the_final_location() {
        let script = command_string("Get-ChildItem", Some(std::path::Path::new("/tmp/it's/cwd"))).unwrap();
        assert_eq!(
            script,
            format!(
                "{UTF8_PRELUDE}Get-ChildItem\n; $_ec = if ($null -ne $LASTEXITCODE) {{ $LASTEXITCODE }} elseif ($?) {{ 0 }} else {{ 1 }}\n; (Get-Location).Path | Out-File -FilePath '/tmp/it''s/cwd' -Encoding utf8 -NoNewline\n; if ($ExecutionContext.SessionState.LanguageMode -eq 'FullLanguage') {{ $host.SetShouldExit($_ec) }} else {{ exit $_ec }}"
            )
        );
        let background = command_string("Get-ChildItem", None).unwrap();
        assert!(!background.contains("Out-File -FilePath"));
        assert_eq!(
            command_string("x", Some(std::path::Path::new("/tmp/\u{2019}"))).unwrap_err(),
            "Cannot safely quote the temp-directory path (override with CLAUDE_CODE_TMPDIR) in a PowerShell single-quoted string literal: it contains U+2019, which PowerShell's tokenizer treats as a quote delimiter"
        );
    }

    #[test]
    fn a_script_that_must_come_first_gets_no_prelude() {
        for script in ["param($a)\n$a", "  # note\nusing namespace System", "<# doc #> begin { 1 }", "[CmdletBinding()]\nparam()"] {
            assert!(command_string(script, None).unwrap().starts_with(script), "{script}");
        }
        for script in ["Get-Date", "[System.IO.Path]::GetTempPath()", "parameter"] {
            assert!(command_string(script, None).unwrap().starts_with(UTF8_PRELUDE), "{script}");
        }
    }

    #[test]
    fn windows_pipeline_disables_the_input_bom_before_the_first_command() {
        let pipeline = r#""echo first`necho second" | cmd.exe /d /q"#;
        let script = command_with_prelude(pipeline, None, WINDOWS_PRELUDE).unwrap();
        let before = script.split_once(pipeline).unwrap().0;
        assert!(before.contains("if ([Console]::InputEncoding.GetPreamble()) { [Console]::InputEncoding = [System.Text.UTF8Encoding]::new() }"));
        assert!(before.contains("$global:ProgressPreference = 'SilentlyContinue'"));
        assert!(command_with_prelude("param($a)\n$a", None, WINDOWS_PRELUDE).unwrap().starts_with("param("));
    }

    #[test]
    #[cfg(windows)]
    fn desktop_pipeline_sends_the_first_command_without_a_bom() {
        let Some(shell) = desktop_shell() else { return };
        let script = command_string(r#""echo first`necho second" | cmd.exe /d /q"#, None).unwrap();
        let result = std::process::Command::new(shell)
            .args(["-NoProfile", "-NonInteractive", "-Command"])
            .arg(format!("[Console]::InputEncoding = [Text.Encoding]::UTF8; {script}"))
            .stdin(std::process::Stdio::null())
            .output().unwrap();
        let output = String::from_utf8_lossy(&result.stdout);
        assert!(result.status.success(), "{result:?}");
        // Interactive cmd may prefix the first line of each response with
        // the working directory prompt, even with command echo disabled.
        let replies: Vec<_> = output.lines().map(|line| line.rsplit('>').next().unwrap()).collect();
        assert!(replies.contains(&"first"), "{output}");
        assert!(replies.contains(&"second"), "{output}");
    }

    #[test]
    fn output_settings_yield_to_the_sessions_own() {
        assert_eq!(env_defaults(|_| false), [("PYTHONIOENCODING", "utf-8:surrogateescape"), ("NO_COLOR", "1")]);
        assert_eq!(env_defaults(|name| name == "FORCE_COLOR"), [("PYTHONIOENCODING", "utf-8:surrogateescape")]);
        assert_eq!(env_defaults(|name| name == "PYTHONIOENCODING"), [("NO_COLOR", "1")]);
    }
}
