#[cfg(unix)]
pub(crate) mod admin;
pub(crate) mod credential;
#[cfg(unix)]
mod git;
#[cfg(unix)]
mod layout;
#[cfg(unix)]
mod stage;
#[cfg(unix)]
mod verify;
#[cfg(unix)]
mod wip;
mod legacy;

use std::path::{Path, PathBuf};
use std::time::Duration;
#[cfg(unix)]
use std::time::Instant;

use crate::ultrareview;

const DEFAULT_MAX_BYTES: u64 = 104_857_600;
const BUILD_BUDGET: Duration = Duration::from_millis(180_000);

const HIPAA_REFUSED: &str = "Cloud sessions started from an uploaded copy of this working tree are disabled by your organization's policy. Start the session from a GitHub repository source instead.";
const EMPTY_REPO: &str = "Repository has no local branch, tag, or checkout to seed from yet";
const UNBORN_BRANCH: &str = "The current branch has no commits yet";
const COMMIT_FIRST: &str = "Commit the files that you want the cloud session to see (git add <file>, then git commit -m \"initial\"), then retry.";
const COMMIT_CHANGED: &str = "Commit the files that you changed by name (git add <file>, then git commit), then retry.";
const TIP_CAP: usize = 32;
const CONNECT_GITHUB: &str = "https://claude.ai/connect-github";

pub(crate) fn enabled(cwd: &Path) -> bool {
    crate::config::is_git_repo(cwd)
        && (crate::tools::agent_prompt::env_bool("CCR_ENABLE_BUNDLE")
            || crate::config::growthbook_feature("tengu_ccr_bundle_seed_enabled").and_then(|value| value.as_bool()) == Some(true))
}

#[derive(Clone, Copy)]
pub(crate) enum Why {
    NoRemote,
    NoSharedHistory,
    GithubNotConnected,
    PreflightTransient,
    AppMissing,
}

impl Why {
    fn hint(self) -> String {
        match self {
            Why::NoRemote => String::new(),
            Why::NoSharedHistory => {
                ". This branch shares no history with the remote as last fetched here; push it to start from GitHub instead".into()
            }
            Why::GithubNotConnected => format!(". {}", github_not_connected()),
            Why::PreflightTransient => {
                ". The GitHub App preflight failed transiently (network or service hiccup) \u{2014} retry in a moment to start from GitHub instead".into()
            }
            Why::AppMissing => {
                ". A cloud session can start from GitHub instead if the Claude GitHub App has access to this repository: https://claude.ai/code".into()
            }
        }
    }
}

fn github_not_connected() -> String {
    let desktop = matches!(std::env::var("CLAUDE_CODE_ENTRYPOINT").as_deref(), Ok("claude-desktop" | "claude-desktop-3p" | "local-agent"));
    let how = if !desktop && crate::commands::web_setup_enabled() {
        format!("Run /web-setup to connect with your GitHub CLI login, or connect on the web at {CONNECT_GITHUB}")
    } else {
        format!("Connect it on the web at {CONNECT_GITHUB}")
    };
    format!("GitHub isn't connected to your Claude account, so this repository can't be cloned in the cloud. {how}")
}

pub(crate) async fn github_preflight(token: &str, org: &str, repo: &str) -> Option<Why> {
    let (owner, name) = repo.split_once('/')?;
    let check = ultrareview::github_app_check("claude_code_cli", token, org, owner, name, true).await;
    if check.installed {
        None
    } else if check.linked_access == "github_not_connected" {
        Some(Why::GithubNotConnected)
    } else if check.transient {
        Some(Why::PreflightTransient)
    } else {
        Some(Why::AppMissing)
    }
}

enum Failure {
    Refused(String),
    TooLarge(String),
    Git(String),
}

#[cfg(unix)]
fn unborn_index(layout: &git::Layout) -> &'static str {
    let run = |args: &[&str], input: Option<&[u8]>| git::hardened(&layout.work_tree, Some(layout), args, &[], input);
    let differs = |tree: &str| {
        let out = run(&["diff-index", "--cached", "--quiet", "--ita-invisible-in-index", tree, "--"], None);
        match out.exit_code {
            Some(1) => Some(true),
            Some(0) => Some(false),
            _ if out.code == 0 => Some(false),
            _ => None,
        }
    };
    let empty = run(&["hash-object", "-t", "tree", "--stdin"], Some(&b""[..]));
    let tips = run(
        &[
            "for-each-ref",
            &format!("--count={}", TIP_CAP + 1),
            "--sort=-creatordate",
            "--format=%(if)%(*objecttype)%(then)%(*objecttype)%(else)%(objecttype)%(end) %(objectname)",
            "refs/heads/",
            "refs/tags/",
        ],
        None,
    );
    let commits: Option<Vec<String>> = (tips.code == 0).then(|| {
        tips.text().split('\n').filter_map(|line| line.split_once(' ').filter(|(kind, _)| *kind == "commit").map(|(_, id)| id.to_string())).collect()
    });
    let index_empty = if empty.code == 0 { differs(empty.text().trim()) } else { None };
    if index_empty == Some(false) {
        return "empty";
    }
    let (Some(_), Some(commits)) = (index_empty, commits) else { return "unread" };
    let mut matched = Some(false);
    for commit in commits.iter().take(TIP_CAP) {
        match differs(&format!("{commit}^{{tree}}")) {
            Some(true) => {}
            Some(false) => {
                matched = Some(true);
                break;
            }
            None => {
                matched = None;
                break;
            }
        }
    }
    match matched {
        None => return "unread",
        Some(false) => return if commits.len() > TIP_CAP { "over_cap" } else { "off_branch" },
        Some(true) => {}
    }
    let unstaged = run(&["--no-optional-locks", "diff-files", "--quiet", "--ignore-submodules=dirty"], None);
    match unstaged.exit_code {
        Some(1) => "unstaged",
        Some(0) => "on_branch",
        _ if unstaged.code == 0 => "on_branch",
        _ => "worktree_unread",
    }
}

fn git_root(cwd: &Path) -> Option<PathBuf> {
    cwd.ancestors().find(|dir| std::fs::symlink_metadata(dir.join(".git")).is_ok()).map(Path::to_path_buf)
}

fn bundle_temp_root() -> PathBuf {
    if let Ok(dir) = std::env::var("CLAUDE_CODE_TMPDIR") {
        if !dir.is_empty() {
            return PathBuf::from(dir);
        }
    }
    if !cfg!(target_os = "macos") {
        for name in ["TMPDIR", "TMP", "TEMP"] {
            if let Ok(dir) = std::env::var(name) {
                if !dir.is_empty() {
                    return PathBuf::from(if dir.len() > 1 { dir.trim_end_matches('/') } else { &dir });
                }
            }
        }
    }
    PathBuf::from("/tmp")
}

#[cfg(unix)]
struct BundleDir(PathBuf);

#[cfg(unix)]
impl BundleDir {
    fn make() -> Option<BundleDir> {
        let template = bundle_temp_root().join("claude-seed-XXXXXX");
        let mut bytes = template.to_string_lossy().into_owned().into_bytes();
        bytes.push(0);
        if unsafe { libc::mkdtemp(bytes.as_mut_ptr().cast()) }.is_null() {
            return None;
        }
        bytes.pop();
        Some(BundleDir(PathBuf::from(String::from_utf8_lossy(&bytes).into_owned())))
    }
}

#[cfg(unix)]
impl Drop for BundleDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

#[cfg(unix)]
fn seed_refs() -> (String, String) {
    let id = uuid::Uuid::new_v4();
    let random: String = id.as_bytes()[..8].iter().map(|byte| format!("{byte:02x}")).collect();
    let stamp = format!("{}-{random}", chrono::Utc::now().timestamp_millis());
    (format!("refs/seed/{stamp}/stash"), format!("refs/seed/{stamp}/root"))
}

pub(crate) struct Seeded {
    pub bundle: Vec<u8>,
    pub left_out: Vec<String>,
    pub deleted_here: Vec<String>,
}

pub(crate) struct Uploaded {
    pub file_id: String,
    pub notices: Vec<String>,
}

#[cfg(unix)]
fn build(cwd: &Path) -> Result<Seeded, Failure> {
    let started = Instant::now();
    let over_budget = |phase: &str| {
        (started.elapsed() > BUILD_BUDGET).then(|| {
            crate::skills::debug_log_line(&format!("[gitBundle] build budget expired at {phase}"));
            Failure::Git("Preparing the upload took too long and was stopped (a file in this checkout that git reads, such as a .gitattributes, may be a pipe or otherwise blocking). Check the checkout, then retry.".into())
        })
    };
    let Some(root) = git_root(cwd) else { return Err(Failure::Refused("Not in a git repository".into())) };
    if layout::has_backslash(&root) || layout::has_backslash(cwd) {
        return Err(Failure::Refused(layout::BACKSLASH.into()));
    }
    let Ok(resolved) = crate::platform::canonicalize(&root) else { return Err(Failure::Refused(layout::ROOT_UNRESOLVED.into())) };
    if layout::has_backslash(&resolved) {
        return Err(Failure::Refused(layout::BACKSLASH.into()));
    }
    let held_root = layout::dir_id(&resolved);
    let enclosing = layout::enclosing_checkouts(&resolved);
    if let Some(refusal) = layout::root_refusal(&root) {
        return Err(Failure::Refused(refusal));
    }
    let (seed_stash, seed_root) = seed_refs();
    let seeds = [seed_stash.as_str(), seed_root.as_str()];

    let mut checked = match layout::read(&root) {
        layout::Read::Read(checked) => *checked,
        layout::Read::Tampered(tampered) => {
            crate::skills::debug_log_line(&format!("[gitBundle] Refusing to bundle: misplaced {}", tampered.misplaced.name()));
            return Err(layout::tampered_failure(&tampered, &resolved));
        }
        layout::Read::Failed(failed) => {
            crate::skills::debug_log_line(&format!("[gitBundle] could not read the checkout's git layout: {}", failed.detail.chars().take(200).collect::<String>()));
            return Err(layout::failed_failure(&failed));
        }
    };
    if let Some(stop) = over_budget("layout_read") {
        return Err(stop);
    }
    if !admin::root_unmoved(&checked, held_root.as_deref()) {
        return Err(admin::fault_failure("work_tree_replaced"));
    }
    let repository = checked.layout.checkout_linked.then(|| {
        let common = &checked.layout.common_dir;
        if common.file_name().is_some_and(|name| name.to_string_lossy().eq_ignore_ascii_case(".git")) { layout::parent(common) } else { common.clone() }
    });
    let repository_enclosed = repository.as_deref().map(layout::enclosing_checkouts).unwrap_or_default();
    let enclosed = !enclosing.is_empty() || !repository_enclosed.is_empty();
    let under_home_checkout = !enclosed && (layout::home_checkout(&resolved).is_some() || repository.as_deref().and_then(layout::home_checkout).is_some());
    let steered = enclosed || under_home_checkout || checked.layout.worktree_config.is_some();

    if let Some(refusal) = layout::ambiguous_filter_driver(&checked) {
        return Err(Failure::Refused(refusal));
    }
    if let Some(fault) = admin::mid_build(&checked, &seeds) {
        return Err(admin::fault_failure(fault));
    }
    let config = git::hardened(&root, Some(&checked.layout), &["config", "-z", "--list"], &[], None);
    let partial_clone = config.code != 0 || verify::partial_clone_config(&config.text());
    if let Some(stop) = over_budget("promisor_probe") {
        return Err(stop);
    }
    if partial_clone {
        crate::skills::debug_log_line("[gitBundle] partial clone \u{2014} bundling a snapshot of the working tree, without history");
    }
    if steered {
        if let Some(refusal) = layout::steering(&checked.layout.work_tree, cwd) {
            return Err(Failure::Refused(refusal));
        }
    }
    let private = admin::make(&root, &checked)?;
    if let Some(stop) = over_budget("admin_dir") {
        return Err(stop);
    }
    checked.layout.admin_dir = Some(private.path.clone());
    checked.layout.borrowed_objects = Some(checked.layout.common_dir.join("objects"));
    if let Some(fault) = admin::mid_build(&checked, &seeds) {
        return Err(admin::fault_failure(fault));
    }
    let layout = checked.layout.clone();
    let run = |args: &[&str]| git::hardened(&root, Some(&layout), args, &[], None);

    let head = run(&["rev-parse", "--verify", "--quiet", "HEAD"]);
    let head_resolves = head.code == 0;
    let refs = run(&["for-each-ref", "--count=1", "refs/heads/", "refs/tags/"]);
    if let Some(stop) = over_budget("ref_probe") {
        return Err(stop);
    }
    if refs.code == 0 && refs.text().trim().is_empty() && !head_resolves {
        return Err(Failure::Refused(format!("{EMPTY_REPO}. {COMMIT_FIRST}")));
    }
    if head.exit_code == Some(1) && !matches!(unborn_index(&layout), "empty" | "on_branch") {
        return Err(Failure::Refused(format!("{UNBORN_BRANCH}. {COMMIT_CHANGED}")));
    }

    let (stash_commit, left_out, deleted_here) = match wip::capture(&layout, partial_clone) {
        wip::Capture::Stopped { message, reason } => return Err(if reason == "git_error" { Failure::Git(message) } else { Failure::Refused(message) }),
        wip::Capture::None { left_out } => (None, left_out, Vec::new()),
        wip::Capture::Created { commit, left_out, deleted_here } => (Some(commit), left_out, deleted_here),
    };
    if let Some(stop) = over_budget("wip_stash") {
        return Err(stop);
    }
    let seeded = (|| {
        if let Some(commit) = &stash_commit {
            if let Some(fault) = admin::mid_build(&checked, &seeds) {
                return Err(admin::fault_failure(fault));
            }
            let held = run(&["update-ref", "--no-deref", &seed_stash, commit]);
            if held.code != 0 {
                return Err(verify::seed_ref_failure(&held.stderr, Some(&private.path)));
            }
        }
        let Some(dir) = BundleDir::make() else { return Err(Failure::Git("Could not create a private directory for the bundle.".into())) };
        let max_bytes = crate::config::growthbook_feature("tengu_ccr_bundle_max_bytes").and_then(|value| value.as_u64()).unwrap_or(DEFAULT_MAX_BYTES);
        let shallow = verify::shallow(&root, &layout);
        if shallow != "not_shallow" {
            crate::skills::debug_log_line(&format!("[gitBundle] shallow repository: {}", verify::shallow_note(shallow)));
        }
        if shallow == "unborn_cut" {
            return Err(Failure::Refused("The current branch has no commits yet, and the other branches of this shallow clone are cut short, so nothing here can be bundled; commit first, or deepen the clone (git fetch --unshallow)".into()));
        }
        let built = verify::bundle(&verify::Bundling {
            root: &root,
            checked: &checked,
            path: dir.0.join("out.bundle"),
            max_bytes,
            seed_stash: &seed_stash,
            seed_root: &seed_root,
            stash_commit: stash_commit.as_deref(),
            head_resolves,
            force_squashed: partial_clone || shallow == "cut",
            skip_all_refs: shallow == "complete" || shallow == "cut",
            partial_clone,
        })?;
        let bundle = verify::read_back(&built.path, max_bytes)?;
        verify::checked_before_upload(&root, &layout, &bundle, &dir.0)?;
        crate::skills::debug_log_line(&format!("[gitBundle] bundle built: {} scope, {} bytes", built.scope, built.size));
        Ok(Seeded { bundle, left_out, deleted_here })
    })();
    if admin::mid_build(&checked, &seeds).is_none() {
        for name in seeds {
            run(&["update-ref", "--no-deref", "-d", name]);
        }
    }
    drop(private);
    seeded
}

pub(crate) async fn upload(cwd: &Path, token: &str, why: Why) -> Result<Uploaded, String> {
    if crate::policy_limits::tainted("hipaa") {
        return Err(HIPAA_REFUSED.into());
    }
    let owned = cwd.to_path_buf();
    #[cfg(unix)]
    let built = tokio::task::spawn_blocking(move || build(&owned))
        .await
        .unwrap_or_else(|_| Err(Failure::Git("bundle build stopped".into())));
    #[cfg(windows)]
    let built = tokio::task::spawn_blocking(move || legacy::build(&owned))
        .await
        .unwrap_or_else(|_| Err(Failure::Git("bundle build stopped".into())));
    let seeded = match built {
        Ok(seeded) => seeded,
        Err(Failure::Refused(message)) => return Err(message),
        Err(Failure::TooLarge(message)) => return Err(format!("{message}{}", why.hint())),
        Err(Failure::Git(message)) => return Err(format!("Failed to create git bundle ({message}){}", why.hint())),
    };
    let file_id = ultrareview::upload_bundle(token, seeded.bundle)
        .await
        .map_err(|error| format!("Could not upload repo bundle ({error}){}", why.hint()))?;
    #[cfg_attr(windows, allow(unused_mut))]
    let mut notices = Vec::new();
    #[cfg(unix)]
    {
        if !seeded.left_out.is_empty() {
            notices.push(wip::left_out_notice(&seeded.left_out));
        }
        if !seeded.deleted_here.is_empty() {
            notices.push(wip::deleted_notice(&seeded.deleted_here));
        }
    }
    Ok(Uploaded { file_id, notices })
}

pub(crate) async fn discard(token: &str, file_id: &str) {
    ultrareview::delete_file(token, file_id).await;
}
