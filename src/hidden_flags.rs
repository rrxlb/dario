#[cfg(unix)]
use std::path::Path;

pub(crate) struct CloudFlags<'a> {
    pub cloud: Option<&'a str>,
    pub attach_serve: Option<&'a str>,
    pub environment: Option<&'a str>,
    pub pool: Option<&'a str>,
    pub git_ref: Option<&'a str>,
    pub on_branch: Option<&'a str>,
    pub correlation_id: Option<&'a str>,
    pub metadata: &'a [String],
    pub forward_home_settings: Option<&'a str>,
    pub resume_or_continue: bool,
    pub teleport: bool,
    pub init_only: bool,
    pub session_id: bool,
    pub print: bool,
    pub stream_json_output: bool,
    pub interactive: bool,
    pub stdin_tty: bool,
}

fn quoted(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| format!("\"{value}\""))
}

fn cloud_session_id(value: &str) -> bool {
    value.strip_prefix("cse_").is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'))
}

pub(crate) fn cloud_refusal(flags: &CloudFlags<'_>) -> Option<String> {
    let mut serve = false;
    if let Some(id) = flags.attach_serve {
        if flags.cloud.is_some() {
            return Some("Error: --attach-serve cannot be combined with --cloud/--remote".to_string());
        }
        if !cloud_session_id(id) {
            return Some(format!("Error: --attach-serve expects a session id (cse_...), got {}", quoted(id)));
        }
        serve = true;
    }
    let attaching = flags.cloud.is_some_and(|value| cloud_session_id(value)) || serve;
    let mut on_environment = false;
    if let Some((flag, id)) = flags.environment.map(|id| ("--environment", id)).or_else(|| flags.pool.map(|id| ("--pool", id))) {
        let invalid = format!("Error: --environment expects a self-hosted environment id (ccpool_...), got {}", quoted(id));
        if !id.starts_with("ccpool_") {
            return Some(invalid);
        }
        if flags.resume_or_continue || flags.teleport {
            return Some(format!("Error: {flag} cannot be combined with --resume, --continue, or --teleport"));
        }
        if flags.init_only || flags.session_id {
            return Some(format!("Error: {flag} cannot be combined with {}", if flags.init_only { "--init-only" } else { "--session-id" }));
        }
        if attaching {
            return Some("Error: --environment creates a new session; it cannot be combined with --cloud <session_id|url>".to_string());
        }
        if (flags.print || !flags.interactive) && flags.stream_json_output {
            return Some(format!("Error: {flag} does not support --output-format stream-json"));
        }
        on_environment = true;
    }
    let launching = flags.cloud.is_some() || serve || on_environment;
    if let Some(reference) = flags.git_ref {
        if !launching {
            return Some("Error: --ref sets the base branch for a cloud session; pass --cloud or --environment".to_string());
        }
        if attaching {
            return Some("Error: --ref sets the base for a new cloud session; it cannot be combined with --cloud <session_id|url>".to_string());
        }
        if reference.is_empty() {
            return Some("Error: --ref requires a non-empty branch, tag, or SHA".to_string());
        }
    }
    if let Some(branch) = flags.on_branch {
        if !launching {
            return Some("Error: --on-branch resumes work on a branch in a cloud session; pass --cloud or --environment".to_string());
        }
        if attaching {
            return Some("Error: --on-branch resumes a branch in a new cloud session; it cannot be combined with --cloud <session_id|url>".to_string());
        }
        if flags.git_ref.is_some() {
            return Some("Error: --on-branch and --ref both set the cloud session's base branch; pass one or the other".to_string());
        }
        if branch.is_empty() {
            return Some("Error: --on-branch requires a non-empty branch name".to_string());
        }
    }
    let labelled = if flags.correlation_id.is_some() {
        Some("--correlation-id")
    } else {
        (!flags.metadata.is_empty()).then_some("--metadata")
    };
    if let Some(flag) = labelled {
        if !on_environment {
            return Some(format!("Error: {flag} requires --environment"));
        }
    }
    let mut labels: Vec<&str> = Vec::new();
    if let Some(id) = flags.correlation_id {
        let printable = !id.is_empty()
            && id.len() <= 512
            && id.bytes().all(|b| (0x21..=0x7e).contains(&b))
            && id.as_bytes()[0] != b'-';
        if !printable {
            return Some("Error: --correlation-id must be 1-512 printable ASCII characters with no spaces and no leading \"-\"".to_string());
        }
        labels.push("correlation_id");
    }
    for item in flags.metadata {
        let Some(key) = metadata_key(item) else {
            return Some("Error: --metadata takes key=value, as in --metadata size=large. A key is lower-case letters and digits with single \"_\" between them, and starts with a letter".to_string());
        };
        if labels.contains(&key) {
            return Some(format!("Error: the label {key} is given twice"));
        }
        labels.push(key);
    }
    if serve && !(!flags.interactive && flags.stream_json_output) {
        return Some("Error: --attach-serve requires the serve-only headless launch (non-interactive, --input-format stream-json and --output-format stream-json) and an enabled headless cloud client; it never falls back to a plain attach".to_string());
    }
    if let Some(value) = flags.forward_home_settings {
        if !matches!(value, "true" | "false" | "1" | "0") {
            return Some(format!("Error: --forward-home-settings takes true or false, not {}.", quoted(value)));
        }
        if !launching {
            return Some("Error: --forward-home-settings says whether this machine's settings go into a cloud session; pass --cloud (a new session, or one to attach to) or --environment".to_string());
        }
    }
    None
}

fn metadata_key(item: &str) -> Option<&str> {
    let (key, value) = item.split_once('=')?;
    let word = |part: &str| !part.is_empty() && part.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    (key.as_bytes().first().is_some_and(u8::is_ascii_lowercase) && key.split('_').all(word) && !value.is_empty()).then_some(key)
}

pub(crate) struct StreamOptions {
    pub prompt_suggestions: bool,
    pub include_partial_messages: bool,
    pub forward_subagent_text: bool,
    pub forward_subagent_text_env: bool,
    pub non_interactive: bool,
    pub stream_json_output: bool,
}

pub(crate) fn stream_options(options: &StreamOptions) -> Result<bool, &'static str> {
    let streamed = options.non_interactive && options.stream_json_output;
    if options.prompt_suggestions && !streamed {
        return Err("Error: --prompt-suggestions requires --print and --output-format=stream-json (prompt_suggestion messages only appear in stream-json output).");
    }
    if options.include_partial_messages && !streamed {
        return Err("Error: --include-partial-messages requires --print and --output-format=stream-json.");
    }
    if options.forward_subagent_text && !streamed {
        return Err("Error: --forward-subagent-text requires --print and --output-format=stream-json.");
    }
    Ok((options.forward_subagent_text || options.forward_subagent_text_env) && streamed)
}

pub(crate) fn watch_artifact_refusal(cloud_or_ssh: bool, interactive: bool) -> Option<String> {
    if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        return Some("Error: --watch-artifact isn't supported yet from remote sessions \u{2014} run it in Claude Code on your own machine".to_string());
    }
    if !interactive {
        return Some("Error: --watch-artifact requires an interactive session (not print mode, --sdk-url, --init-only, or redirected output)".to_string());
    }
    cloud_or_ssh.then(|| "Error: --watch-artifact is not available in sessions attached to a remote environment \u{2014} run it in a plain local session".to_string())
}

pub(crate) fn teammate_refusal(agent_id: bool, agent_name: bool, team_name: bool) -> Option<String> {
    let teams = crate::teams::enabled();
    let any = agent_id || agent_name || team_name;
    let all = agent_id && agent_name && team_name;
    (teams && any && !all).then(|| "Error: --agent-id, --agent-name, and --team-name must be used together".to_string())
}

pub(crate) async fn client_data_url_refusal(flag: Option<&str>) -> Option<String> {
    let from_env = std::env::var("CLAUDE_CODE_CLIENT_DATA_URL").ok().filter(|value| !value.is_empty());
    let url = flag.map(str::to_string).or(from_env)?;
    let wrap = |reason: String| {
        format!("Error: --client-data-url: {reason}. Claude Code does not start without the configuration it was given; to start without it, remove the flag, or remove CLAUDE_CODE_CLIENT_DATA_URL from your environment or settings.")
    };
    let parsed = reqwest::Url::parse(&url).ok();
    let acceptable = parsed.as_ref().is_some_and(|parsed| {
        parsed.scheme() == "https" && parsed.host_str() == Some("downloads.claude.ai") && parsed.port().is_none() && parsed.username().is_empty() && parsed.password().is_none() && parsed.as_str() == url
    });
    if !acceptable {
        return Some(wrap("the URL must be the https://downloads.claude.ai/ address Anthropic gave you, exactly as given".to_string()));
    }
    if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        return Some(wrap("it cannot be used in a cloud, remote-environment or ssh session, which runs Claude Code on another machine".to_string()));
    }
    let client = crate::cloud::http_client();
    let fetched = tokio::time::timeout(std::time::Duration::from_secs(10), client.get(&url).send()).await;
    let kind = match fetched {
        Err(_) => "timeout".to_string(),
        Ok(Err(_)) => "network".to_string(),
        Ok(Ok(response)) if response.status().as_u16() == 404 => {
            return Some(wrap("there is nothing at that URL; it may have been withdrawn, so ask Anthropic for a new one".to_string()));
        }
        Ok(Ok(response)) if !response.status().is_success() => format!("HTTP {}", response.status().as_u16()),
        // The signed document itself is not applied by this build.
        Ok(Ok(_)) => return None,
    };
    Some(wrap(format!("Claude Code could not fetch the document from downloads.claude.ai ({kind}); check that your network or proxy allows https://downloads.claude.ai")))
}

#[cfg(windows)]
pub(crate) fn messaging_socket_path(value: &str) -> Result<String, String> {
    if !crate::platform::shell::win32_is_absolute(value) {
        return Err(if value.is_empty() {
            "--messaging-socket-path was given an empty value (an unset shell variable?). Pass an absolute socket path.".to_string()
        } else {
            format!("--messaging-socket-path must be an absolute path, got: {value}")
        });
    }
    if !crate::platform::local_socket::is_pipe_name(std::path::Path::new(value)) {
        return Err(format!(r"--messaging-socket-path on Windows must be a named-pipe path like \\.\pipe\<name>, got: {value}"));
    }
    Ok(value.to_string())
}

#[cfg(unix)]
pub(crate) fn messaging_socket_path(value: &str) -> Result<String, String> {
    use std::os::unix::fs::{DirBuilderExt, MetadataExt};
    let fail = |text: String| Err(text);
    if !value.starts_with('/') {
        return fail(if value.is_empty() {
            "--messaging-socket-path was given an empty value (an unset shell variable?). Pass an absolute socket path.".to_string()
        } else {
            format!("--messaging-socket-path must be an absolute path, got: {value}")
        });
    }
    if value.split('/').any(|part| part == "..") {
        return fail(format!("--messaging-socket-path must not contain '..' segments, got: {value}"));
    }
    let name = value.rsplit('/').next().unwrap_or_default();
    if name.is_empty() || name == "." {
        return fail(format!("--messaging-socket-path must name a socket file inside a directory, got: {value}"));
    }
    let trimmed = value.trim_end_matches('/');
    let folder = Path::new(trimmed).parent().map(Path::to_path_buf).unwrap_or_default();
    if trimmed.is_empty() || folder.as_os_str().is_empty() {
        return fail(format!("--messaging-socket-path must name a socket file inside a directory, got: {value}"));
    }
    if trimmed.len() > 103 {
        return fail(format!(
            "--messaging-socket-path is too long for a Unix socket ({} bytes, max 103): {trimmed}. Choose a shorter path, e.g. under $XDG_RUNTIME_DIR or /tmp/<private-dir>.",
            trimmed.len()
        ));
    }
    let advice = "Use a private directory you own that only you use, e.g. mkdir -m 700 <dir> (or chmod 700 an existing one).";
    let shown = folder.display().to_string();
    // SAFETY: getuid has no preconditions and cannot fail.
    let uid = unsafe { libc::getuid() };
    let check = |meta: &std::fs::Metadata| -> Result<(), String> {
        if meta.file_type().is_symlink() {
            return Err(format!("--messaging-socket-path directory must be a real directory, not a symlink: {shown}. {advice}"));
        }
        if !meta.is_dir() {
            return Err(format!("--messaging-socket-path parent is not a directory: {shown}."));
        }
        if meta.uid() != uid {
            return Err(format!("--messaging-socket-path directory {shown} is not owned by you (uid {}). {advice}", meta.uid()));
        }
        if meta.mode() & 0o077 != 0 {
            return Err(format!(
                "--messaging-socket-path directory {shown} is not private (mode {:o}); the socket directory must be mode 0700 so no other user or group can reach or replace the socket. {advice}",
                meta.mode() & 0o7777
            ));
        }
        Ok(())
    };
    match std::fs::symlink_metadata(&folder) {
        Ok(meta) => {
            check(&meta)?;
            return Ok(trimmed.to_string());
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            let code = match crate::platform::errno(&error) {
                Some(libc::ENOTDIR) => "ENOTDIR",
                Some(libc::EACCES) => "EACCES",
                Some(libc::ELOOP) => "ELOOP",
                Some(libc::ENAMETOOLONG) => "ENAMETOOLONG",
                _ => return fail(format!("--messaging-socket-path directory could not be examined: {shown} ({error}). {advice}")),
            };
            return fail(format!("--messaging-socket-path directory is not usable: {shown} ({code}). Fix the path or its permissions, or choose another path. {advice}"));
        }
    }
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(&folder)
        .map_err(|error| format!("--messaging-socket-path directory {shown} does not exist and could not be created ({error}). {advice}"))?;
    let meta = std::fs::symlink_metadata(&folder).map_err(|_| format!("--messaging-socket-path directory {shown} vanished while being set up. {advice}"))?;
    check(&meta)?;
    Ok(trimmed.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn flags<'a>(environment: Option<&'a str>, correlation_id: Option<&'a str>, metadata: &'a [String]) -> CloudFlags<'a> {
        CloudFlags {
            cloud: None,
            attach_serve: None,
            environment,
            pool: None,
            git_ref: None,
            on_branch: None,
            correlation_id,
            metadata,
            forward_home_settings: None,
            resume_or_continue: false,
            teleport: false,
            init_only: false,
            session_id: false,
            print: false,
            stream_json_output: false,
            interactive: true,
            stdin_tty: true,
        }
    }

    fn labels(values: &[&str]) -> Vec<String> {
        values.iter().map(|value| value.to_string()).collect()
    }

    #[test]
    fn metadata_labels_are_refused_as_the_reference_refuses_them() {
        let refusal = |environment, correlation, values: &[&str]| cloud_refusal(&flags(environment, correlation, &labels(values)));
        assert_eq!(refusal(None, None, &["size=large"]).as_deref(), Some("Error: --metadata requires --environment"));
        assert_eq!(refusal(None, Some("job-1"), &["size=large"]).as_deref(), Some("Error: --correlation-id requires --environment"));
        let mut with_ref = flags(None, None, &[]);
        let given = labels(&["size=large"]);
        with_ref.metadata = &given;
        with_ref.git_ref = Some("main");
        assert_eq!(
            cloud_refusal(&with_ref).as_deref(),
            Some("Error: --ref sets the base branch for a cloud session; pass --cloud or --environment"),
            "the --ref checks come first"
        );

        let pool = Some("ccpool_abc");
        assert_eq!(refusal(pool, None, &["size=large", "cpus=8", "gpu_count_2=x=y", "note=two\nlines"]), None);
        assert_eq!(refusal(Some("ccpool_"), None, &["size=large"]), None, "the prefix alone is a pool id");
        let malformed = "Error: --metadata takes key=value, as in --metadata size=large. A key is lower-case letters and digits with single \"_\" between them, and starts with a letter";
        for bad in ["size", "size=", "=large", "Size=large", "1size=large", "size__x=1", "size_=1", "_size=1", "si-ze=1", ""] {
            assert_eq!(refusal(pool, None, &[bad]).as_deref(), Some(malformed), "{bad:?}");
        }
        assert_eq!(refusal(pool, None, &["size=large", "size=small"]).as_deref(), Some("Error: the label size is given twice"));
        assert_eq!(
            refusal(pool, Some("job-1"), &["correlation_id=x"]).as_deref(),
            Some("Error: the label correlation_id is given twice")
        );
        assert_eq!(
            refusal(pool, Some("-job"), &["size"]).as_deref(),
            Some("Error: --correlation-id must be 1-512 printable ASCII characters with no spaces and no leading \"-\""),
            "the correlation id is checked before the labels"
        );
    }

    #[test]
    fn forwarding_subagent_text_needs_a_stream_json_print_run() {
        let options = |flag, env, non_interactive, stream_json_output| StreamOptions {
            prompt_suggestions: false,
            include_partial_messages: false,
            forward_subagent_text: flag,
            forward_subagent_text_env: env,
            non_interactive,
            stream_json_output,
        };
        let refused = Err("Error: --forward-subagent-text requires --print and --output-format=stream-json.");
        assert_eq!(stream_options(&options(true, false, true, true)), Ok(true));
        assert_eq!(stream_options(&options(false, true, true, true)), Ok(true), "the variable turns it on");
        assert_eq!(stream_options(&options(true, false, true, false)), refused);
        assert_eq!(stream_options(&options(true, false, false, true)), refused, "stream-json without --print");
        assert_eq!(stream_options(&options(false, true, false, true)), Ok(false), "the variable alone is dropped");
        assert_eq!(stream_options(&options(false, true, true, false)), Ok(false));
        assert_eq!(stream_options(&options(false, false, true, true)), Ok(false));

        let mut all = options(true, false, false, false);
        all.include_partial_messages = true;
        assert_eq!(stream_options(&all), Err("Error: --include-partial-messages requires --print and --output-format=stream-json."));
        all.prompt_suggestions = true;
        assert_eq!(
            stream_options(&all),
            Err("Error: --prompt-suggestions requires --print and --output-format=stream-json (prompt_suggestion messages only appear in stream-json output).")
        );
    }
}
