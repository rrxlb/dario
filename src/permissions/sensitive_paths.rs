use super::write_guard::write_guard;
use super::{abs_display, canonical_path, edit_target, edits, lexical_absolute, normalize, Denial, Mode, PermissionPolicy, Verdict};
use serde_json::Value;
use std::path::{Path, PathBuf};

const PROTECTED_DIRS: [&str; 11] =
    [".git", ".vscode", ".idea", ".claude", ".dario", ".husky", ".cargo", ".devcontainer", ".yarn", ".mvn", ".claude-science"];

const PROTECTED_RUNS: [&[&str]; 4] =
    [&[".config", "git"], &[".docker", "config.json"], &[".docker", "contexts"], &[".docker", "cli-plugins"]];

const PROTECTED_FILES: [&str; 39] = [
    ".gitconfig", ".gitmodules", ".bashrc", ".bash_profile", ".zshrc", ".zprofile", ".profile", ".zshenv", ".zlogin",
    ".zlogout", ".bash_login", ".bash_aliases", ".bash_logout", ".envrc", ".ripgreprc", ".mcp.json", ".claude.json",
    ".npmrc", ".yarnrc", ".yarnrc.yml", ".pnp.cjs", ".pnp.loader.mjs", ".pnp.js", ".pnp.data.json", ".pnpmfile.cjs",
    "bunfig.toml", ".bunfig.toml", ".bazelrc", ".bazelversion", ".bazeliskrc", ".pre-commit-config.yaml",
    "lefthook.yml", ".lefthook.yml", "lefthook.yaml", ".lefthook.yaml", "gradle-wrapper.properties",
    "maven-wrapper.properties", ".devcontainer.json", "pyrightconfig.json",
];

const PROTECTED_WORKTREE_SEGMENTS: [&str; 12] =
    [".vscode", ".idea", ".claude", ".dario", ".husky", ".cargo", ".devcontainer", ".yarn", ".mvn", ".claude-science", ".docker", ".config"];

const MEMORY_SCREENED: [&str; 21] = [
    ".git", "hooks", ".husky", ".githooks", "node_modules", ".vscode", ".idea", "head", "config", "objects", "refs",
    ".claude", ".dario", "skills", "commands", "agents", ".cargo", ".devcontainer", ".yarn", ".mvn", ".claude-science",
];

pub(super) fn fold(segment: &str) -> String {
    let lower = segment.to_lowercase().replace('\u{131}', "i").replace('\u{17f}', "s");
    let visible: String = lower
        .chars()
        .filter(|c| !matches!(*c, '\u{200c}'..='\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{206a}'..='\u{206f}' | '\u{feff}'))
        .collect();
    let from = visible
        .char_indices()
        .filter(|(_, c)| matches!(*c, ' ' | '\r' | '\u{2028}' | '\u{2029}'))
        .map(|(at, c)| at + c.len_utf8())
        .next_back()
        .unwrap_or(0);
    let stream = match visible[from..].find(':') {
        Some(colon) => &visible[..from + colon],
        None => visible.as_str(),
    };
    let trimmed = stream.trim_end_matches(['.', ' ']);
    if trimmed.is_empty() { lower } else { trimmed.to_string() }
}

fn segments(path: &str) -> Vec<&str> {
    let mut out: Vec<&str> = path.split(|c: char| c == '/' || (cfg!(windows) && c == '\\')).collect();
    if out.len() > 1 && out.last() == Some(&"") {
        out.pop();
    }
    out
}

fn folded_segments(path: &Path) -> Vec<String> {
    let text = normalize(path).display().to_string();
    segments(&text).into_iter().map(fold).collect()
}

fn under(path: &[String], dir: &Path) -> bool {
    let dir = folded_segments(dir);
    path.len() >= dir.len() && path.iter().zip(&dir).all(|(a, b)| a == b)
}

fn claude_floor(parts: &[&str], working: &[PathBuf]) -> usize {
    let mut floor = 0;
    for dir in working {
        let text = dir.display().to_string();
        let dir_parts = segments(&text);
        let same = |at: usize, a: &str, b: &str| a == b || (cfg!(windows) && at == 0 && a.len() == 2 && a.ends_with(':') && a.eq_ignore_ascii_case(b));
        let shared = parts.iter().zip(&dir_parts).enumerate().take_while(|(at, (a, b))| same(*at, a, b)).count();
        if shared != dir_parts.len() {
            continue;
        }
        let mut reach = shared;
        for at in 0..shared {
            let next = dir_parts.get(at + 1).map(|segment| fold(segment)).unwrap_or_default();
            let part = fold(dir_parts[at]);
            if part == ".dario" || (part == ".claude" && next != "worktrees") {
                reach = at;
                break;
            }
        }
        floor = floor.max(reach);
    }
    floor
}

fn in_code_folder(cwd: &Path, path: &[String]) -> bool {
    let config = crate::config::config_dir();
    let mut folders = vec![config.join("dev-mods"), config.join("plugins"), config.join("cowork_plugins")];
    let cache = std::env::var_os("CLAUDE_CODE_PLUGIN_CACHE_DIR").filter(|dir| !dir.is_empty()).map(PathBuf::from);
    let cache = cache.map(|dir| normalize(&cwd.join(dir))).unwrap_or_else(|| config.join("plugins"));
    let seeds = std::env::var_os("CLAUDE_CODE_PLUGIN_SEED_DIR").unwrap_or_default();
    if !folders.contains(&cache) {
        folders.push(cache.clone());
    }
    folders.extend(std::env::split_paths(&seeds).filter(|dir| !dir.as_os_str().is_empty()).map(|dir| normalize(&cwd.join(dir))));
    let mcpb = std::env::var_os("CLAUDE_CODE_PLUGIN_MCPB_DIR").filter(|dir| crate::platform::is_absolute(dir)).map(|dir| normalize(&cwd.join(dir)));
    folders.push(match mcpb {
        Some(dir) if !cwd.starts_with(&dir) => dir,
        _ => cache.join("mcpb"),
    });
    // A folder that holds the working directory is the session's own.
    let real_cwd = canonical_path(cwd);
    folders.iter().any(|dir| {
        if cwd.starts_with(dir) {
            return false;
        }
        let real = canonical_path(dir);
        !real_cwd.starts_with(&real) && (under(path, dir) || (real != *dir && under(path, &real)))
    })
}

fn local_marketplace_plugin(path: &[String]) -> bool {
    let Some(known) = crate::config::read_json_cached(&crate::plugin_market::known_path()) else { return false };
    let Some(markets) = known.as_object() else { return false };
    markets.iter().any(|(market, entry)| {
        if !matches!(entry["source"]["source"].as_str(), Some("directory" | "file")) {
            return false;
        }
        let Some(location) = entry["installLocation"].as_str().map(Path::new) else { return false };
        if !location.is_absolute() || crate::plugin_market::local_location_failure(entry).is_some() {
            return false;
        }
        if !under(path, location) && !under(path, &canonical_path(location)) {
            return false;
        }
        let Some(registry) = crate::config::read_json_cached(&crate::plugin_market::installed_path()) else { return false };
        let Some(installed) = registry["plugins"].as_object() else { return false };
        let Some(catalog) = crate::plugin_market::known_catalog(entry) else { return false };
        let Some(plugins) = catalog["plugins"].as_array() else { return false };
        plugins.iter().any(|plugin| {
            let (Some(name), Some(source)) = (plugin["name"].as_str(), plugin["source"].as_str()) else { return false };
            let Some(records) = installed.get(&format!("{name}@{market}")).and_then(Value::as_array) else { return false };
            // installPath names the cache copy, not the folder the loader reads in place.
            if !records.iter().any(|record| record["installPath"].is_string()) {
                return false;
            }
            let Ok(root) = crate::plugin_list::plugin_folder(entry, &catalog, source) else { return false };
            under(path, &root) || under(path, &canonical_path(&root))
        })
    })
}

pub(super) fn sensitive(path: &str, working: &[PathBuf]) -> bool {
    let parts = segments(path);
    let floor = claude_floor(&parts, working);
    let folded: Vec<String> = parts.iter().map(|segment| fold(segment)).collect();

    if in_code_folder(working.first().map_or(Path::new(""), PathBuf::as_path), &folded) {
        return true;
    }
    if crate::agents::flag_agents_files().iter().any(|file| folded_segments(file) == folded) {
        return true;
    }
    if let Some(home) = dirs::home_dir() {
        let docker = home.join(".docker");
        if under(&folded, &docker) || under(&folded, &canonical_path(&docker)) {
            return true;
        }
    }

    let mut nested_worktree = false;
    for (at, segment) in folded.iter().enumerate() {
        if !PROTECTED_DIRS.contains(&segment.as_str()) {
            continue;
        }
        if segment == ".claude" {
            if nested_worktree {
                return true;
            }
            if folded.get(at + 1).is_some_and(|next| next == "worktrees") {
                if at >= floor {
                    nested_worktree = true;
                }
                continue;
            }
        }
        return true;
    }
    if PROTECTED_RUNS.iter().any(|run| folded.windows(run.len()).any(|window| window.iter().zip(run.iter()).all(|(a, b)| a == b))) {
        return true;
    }
    folded.last().is_some_and(|last| PROTECTED_FILES.contains(&last.as_str()))
        || crate::skills::cli_plugin_roots().iter().any(|dir| under(&folded, dir) || under(&folded, &canonical_path(dir)))
        || local_marketplace_plugin(&folded)
}

pub(crate) fn protected_worktree_segment(name: &str) -> Option<&str> {
    name.split('/').find(|segment| {
        let folded = segment.to_lowercase();
        PROTECTED_WORKTREE_SEGMENTS.contains(&folded.trim_end_matches('.'))
    })
}

fn launch_config(cwd: &Path, raw: &str) -> bool {
    normalize(Path::new(&lexical_absolute(cwd, raw))) == normalize(&cwd.join(".claude").join("launch.json"))
}

fn memory_file(cwd: &Path, raw: &str) -> bool {
    let path = normalize(Path::new(&lexical_absolute(cwd, raw)));
    if !path.extension().is_some_and(|ext| ext == "md") {
        return false;
    }
    let remote = std::env::var_os("CLAUDE_CODE_REMOTE_MEMORY_DIR").filter(|dir| !dir.is_empty()).map(PathBuf::from);
    let mut bases: Vec<(PathBuf, bool)> = vec![
        (remote.clone().unwrap_or_else(crate::config::config_dir).join("agent-memory"), false),
        (cwd.join(".claude").join("agent-memory"), false),
    ];
    bases.push(match &remote {
        Some(remote) => (remote.join("projects"), true),
        None => (cwd.join(".claude").join("agent-memory-local"), false),
    });
    bases.extend(crate::config::auto_memory_path(cwd, false).map(|dir| (dir, false)));
    let spellings = [path.clone(), PathBuf::from(super::existing_prefix(&path.display().to_string()))];
    bases.iter().any(|(base, local_only)| {
        let base = normalize(base);
        spellings.iter().any(|candidate| {
            if *local_only && !candidate.display().to_string().contains("/agent-memory-local/") {
                return false;
            }
            [base.clone(), canonical_path(&base)].iter().any(|base| {
                candidate.strip_prefix(base).is_ok_and(|rest| {
                    rest.components().count() > 0
                        && !rest.components().any(|part| {
                            part.as_os_str().to_str().is_some_and(|name| MEMORY_SCREENED.contains(&fold(name).as_str()))
                        })
                })
            })
        })
    })
}

impl PermissionPolicy {
    pub(super) fn allowed_before_safety_check(&self, cwd: &Path, tool: &str, input: &Value) -> bool {
        edit_target(input).filter(|_| edits(tool)).is_some_and(|raw| self.written_before_safety_check(cwd, raw))
    }

    // Paths the write check allows ahead of its safety checks, for the file
    // tools and a shell command's writes alike (2.1.346 82239566 "Agent
    // memory files are allowed for writing", 82237172 launch config).
    pub(super) fn written_before_safety_check(&self, cwd: &Path, raw: &str) -> bool {
        (self.mode != Mode::Auto && launch_config(cwd, raw)) || memory_file(cwd, raw)
    }

    pub(super) fn guarded_edit_verdict(&self, cwd: &Path, tool: &str, input: &Value, can_prompt: bool, ask_rule: bool) -> Option<Verdict> {
        if self.mode == Mode::BypassPermissions {
            return None;
        }
        let raw = edit_target(input)?;
        if self.plan_write_path(input).is_some() {
            return None;
        }
        let roots = self.roots();
        let working: Vec<PathBuf> = roots.iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
        let origins = [self.root.clone(), canonical_path(&self.root)];
        // A write a link carries out of the tree is a person's to approve,
        // whatever the allow rules say; plan mode refuses it first (2.1.346,
        // 82236982 "resolves through a symlink to", 82237142).
        let landing = super::write_guard::landing(cwd, raw, &working, &origins);
        if self.mode != Mode::Plan && landing.as_ref().is_some_and(|link| link.carried_out) {
            return Some(match self.mode {
                Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
                _ => self.ask_verdict(tool, input, can_prompt),
            });
        }
        let guard = write_guard(cwd, raw, &working, &origins)?;
        let person_only = ask_rule || (self.mode == Mode::Auto && guard.person_only()) || landing.as_ref().is_some_and(|link| link.person_only);
        let mut message = guard.message(&abs_display(cwd, raw));
        if let Some(link) = landing {
            message = link.after(&message);
        }
        Some(match self.mode {
            Mode::DontAsk => Verdict::Deny(self.dont_ask_denial(tool)),
            Mode::Plan | Mode::Auto if self.classifier_judges() && !person_only => Verdict::Classify,
            _ if can_prompt => Verdict::Ask,
            _ => Verdict::Deny(Denial {
                reason: Some(message.clone()),
                message,
                code: "safetyCheck",
                kind: "user-rejected",
                reason_type: Some("safetyCheck"),
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }),
        })
    }
}

fn skill_rule(cwd: &Path, path: &Path) -> Option<String> {
    let home = dirs::home_dir();
    let roots = [
        (normalize(&cwd.join(".claude").join("skills")), "/.claude/skills/", false),
        (home.map(|home| normalize(&home.join(".claude").join("skills")))?, "~/.claude/skills/", true),
    ];
    for (dir, prefix, user) in roots {
        let Ok(rest) = path.strip_prefix(&dir) else { continue };
        let rest: Vec<&str> = rest.iter().filter_map(|part| part.to_str()).collect();
        let [name, inner @ ..] = rest.as_slice() else { return None };
        if inner.is_empty() || name.is_empty() || *name == "." || name.contains("..") {
            return None;
        }
        if name.contains(['*', '?', '[', ']', '\\']) || user && fold(name).starts_with('.') {
            return None;
        }
        if fold(name) == ".claude" || inner.iter().any(|part| fold(part) == ".claude") {
            return None;
        }
        return Some(format!("{prefix}{name}/**"));
    }
    None
}

impl PermissionPolicy {
    pub(super) fn edit_prompt_facts(&self, tool: &str, input: &Value) -> Option<(String, Vec<Value>)> {
        let raw = edit_target(input)?;
        let path = normalize(Path::new(&lexical_absolute(&self.cwd, raw)));
        let shown = [self.cwd.clone(), canonical_path(&self.cwd)]
            .iter()
            .find_map(|root| path.strip_prefix(root).ok().map(|rest| rest.display().to_string()))
            .or_else(|| {
                let home = dirs::home_dir()?;
                [home.clone(), canonical_path(&home)]
                    .iter()
                    .find_map(|root| path.strip_prefix(root).ok().map(|rest| format!("~/{}", rest.display())))
            })
            .unwrap_or_else(|| path.display().to_string());
        let roots = self.roots();
        let working: Vec<PathBuf> = roots.iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
        let origins = [self.root.clone(), canonical_path(&self.root)];
        if write_guard(&self.cwd, raw, &working, &origins).is_some() {
            let text = path.display().to_string();
            let parts = segments(&text);
            let floor = claude_floor(&parts, &working);
            let nested = parts.iter().skip(floor).filter(|part| fold(part) == ".claude").count();
            if nested <= 1 {
                if let Some(rule) = skill_rule(&self.cwd, &path) {
                    return Some((shown, vec![serde_json::json!({
                        "type": "addRules",
                        "rules": [{"toolName": "Edit", "ruleContent": rule}],
                        "behavior": "allow",
                        "destination": "session",
                    })]));
                }
            }
        }
        let mut suggestions = Vec::new();
        if matches!(self.mode, Mode::Default | Mode::Manual) {
            suggestions.push(serde_json::json!({"type": "setMode", "mode": "acceptEdits", "destination": "session"}));
        }
        if let Some(super::PromptGrant::Directories(directories)) = self.prompt_grant(tool, input) {
            suggestions.push(serde_json::json!({"type": "addDirectories", "directories": directories, "destination": "session"}));
        }
        Some((shown, suggestions))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn working() -> Vec<PathBuf> {
        vec![PathBuf::from("/w")]
    }

    #[test]
    fn a_segment_is_folded_the_way_the_guards_compare_it() {
        assert_eq!(fold(".VSCode"), ".vscode");
        assert_eq!(fold(".zshrc. ."), ".zshrc");
        assert_eq!(fold(".z\u{200b}shrc"), ".z\u{200b}shrc");
        assert_eq!(fold(".zsh\u{200d}rc"), ".zshrc");
        assert_eq!(fold(".npmrc:stream"), ".npmrc");
        assert_eq!(fold("a:b c"), "a:b c");
        assert_eq!(fold("..."), "...");
        assert_eq!(fold("\u{131}\u{17f}"), "is");
    }

    #[test]
    fn protected_folders_files_and_runs_are_sensitive_anywhere_in_the_path() {
        for path in [
            "/w/.zshrc", "/w/src/.bashrc", "/w/.vscode/settings.json", "/w/.git/hooks/pre-commit", "/w/x/.idea/a.xml",
            "/w/.dario/x", "/w/.claude-science/x", "/w/.claude/rules/x.md", "/w/.npmrc", "/w/.pnp.js", "/w/.pnp.data.json",
            "/w/.docker/config.json", "/w/.docker/contexts/a", "/w/.docker/cli-plugins/a", "/w/a/.config/git/config",
            "/w/.ZSHRC", "/w/.Claude/x", "/w/pyrightconfig.json", "/w/.mvn/wrapper",
        ] {
            assert!(sensitive(path, &working()), "{path}");
        }
        for path in [
            "/w/.docker/x", "/w/.docker", "/w/.config/fish/conf.d/x.fish", "/w/src/main.rs", "/w/CLAUDE.md",
            "/w/.claude/worktrees/w/a.txt", "/w/.githooks/x", "/w/.github/workflows/x.yml", "/w/.env",
            "/w/package.json", "/w/.claude-plugin/plugin.json", "/w/.gitignore", "/w/Dockerfile",
        ] {
            assert!(!sensitive(path, &working()), "{path}");
        }
        assert!(sensitive("/w/.claude/worktrees/a/.claude/x", &working()));
    }

    #[test]
    fn local_marketplace_plugin_edits_ask_even_with_an_allow_rule() {
        const CHILD: &str = "CLAUDE_TEST_LOCAL_PLUGIN_EDITS";
        if std::env::var_os(CHILD).is_none() {
            let dir = std::env::temp_dir().join(format!("local-plugin-edits-{}", uuid::Uuid::new_v4()));
            std::fs::create_dir_all(&dir).unwrap();
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "permissions::sensitive_paths::tests::local_marketplace_plugin_edits_ask_even_with_an_allow_rule"])
                .env(CHILD, "1")
                .env("HOME", &dir)
                .env("CLAUDE_CONFIG_DIR", dir.join("config"))
                .current_dir(&dir)
                .status()
                .unwrap();
            std::fs::remove_dir_all(dir).unwrap();
            assert!(status.success());
            return;
        }

        let cwd = std::env::current_dir().unwrap();
        let market = cwd.join("market");
        let plugin = market.join("packages/lint");
        std::fs::create_dir_all(&plugin).unwrap();
        std::fs::create_dir_all(market.join(".claude-plugin")).unwrap();
        std::fs::create_dir_all(crate::plugin_market::plugins_dir()).unwrap();
        let catalog = market.join(".claude-plugin/marketplace.json");
        std::fs::write(&catalog, serde_json::json!({
            "name": "acme", "owner": {"name": "Acme"},
            "plugins": [{"name": "lint", "source": "./packages/lint"}, {"name": "other", "source": "./packages/other"}]
        }).to_string()).unwrap();
        std::fs::write(crate::plugin_market::installed_path(), serde_json::json!({
            "version": 2, "plugins": {"lint@acme": [{"scope": "user", "installPath": cwd.join("config/plugins/cache/acme/lint/1")}]}
        }).to_string()).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&plugin, cwd.join("alias")).unwrap();
        for (kind, source) in [("directory", &market), ("file", &catalog)] {
            std::fs::write(crate::plugin_market::known_path(), serde_json::json!({
                "acme": {"source": {"source": kind, "path": source}, "installLocation": market}
            }).to_string()).unwrap();
            for mode in [Mode::Default, Mode::AcceptEdits] {
                let policy = PermissionPolicy::new(mode, &["Edit".into(), "Write".into()], &[], &[], cwd.clone(), vec![], true);
                let judge = |tool, file: &str| policy.judge_at(&cwd, tool, &serde_json::json!({"file_path": file}));
                assert!(matches!(judge("Edit", "market/packages/lint/gate.sh"), Verdict::Ask));
                assert!(matches!(judge("Write", "market/packages/lint/hooks/new.json"), Verdict::Ask));
                #[cfg(unix)]
                assert!(matches!(judge("Write", "alias/new.json"), Verdict::Ask));
                for sibling in ["market/packages/linter/file", "market/packages/other/file", "market/README.md"] {
                    assert!(matches!(judge("Write", sibling), Verdict::Allow(_)), "{kind} {mode:?} {sibling}");
                }
            }
        }
    }

    #[test]
    fn worktree_names_may_not_carry_a_protected_folder() {
        for name in ["a/.claude-science", "x/.docker", "y/.config", "z/.mvn", ".vscode", "p/.IDEA", "q/.claude", "q/.dario", ".docker.", "v/.claude-science."] {
            assert!(protected_worktree_segment(name).is_some(), "{name}");
        }
        for name in ["ok-name", ".configs", "docker", "a/.gitx", "claude-science"] {
            assert_eq!(protected_worktree_segment(name), None, "{name}");
        }
    }

    #[test]
    fn a_skills_file_offers_its_own_allow_rule() {
        let cwd = Path::new("/w");
        let rule = |path: &str| skill_rule(cwd, Path::new(path));
        assert_eq!(rule("/w/.claude/skills/x/SKILL.md").as_deref(), Some("/.claude/skills/x/**"));
        assert_eq!(rule("/w/.claude/skills/.hidden/SKILL.md").as_deref(), Some("/.claude/skills/.hidden/**"));
        assert_eq!(rule("/w/.claude/skills/a b/n/SKILL.md").as_deref(), Some("/.claude/skills/a b/**"));
        assert_eq!(rule("/w/.claude/skills/x/.claude/y"), None);
        assert_eq!(rule("/w/.claude/skills/x"), None);
        assert_eq!(rule("/w/.claude/skills/x*/y"), None);
        assert_eq!(rule("/w/.claude/commands/x/y"), None);
    }

    #[test]
    fn only_the_sessions_own_launch_config_is_let_through() {
        let cwd = Path::new("/w");
        assert!(launch_config(cwd, ".claude/launch.json"));
        assert!(launch_config(cwd, "/w/.claude/./launch.json"));
        assert!(launch_config(cwd, "sub/../.claude/launch.json"));
        assert!(!launch_config(cwd, ".claude/launch.ipynb"));
        assert!(!launch_config(cwd, "sub/.claude/launch.json"));
        assert!(!launch_config(cwd, ".claude/Launch.json"));
    }

    #[test]
    fn agent_memory_markdown_is_let_through_unless_it_passes_a_protected_folder() {
        let cwd = Path::new("/w");
        assert!(memory_file(cwd, ".claude/agent-memory/x/MEMORY.md"));
        assert!(memory_file(cwd, ".claude/agent-memory-local/x/notes/n.md"));
        assert!(!memory_file(cwd, ".claude/agent-memory/x/MEMORY.txt"));
        assert!(!memory_file(cwd, ".claude/agent-memory/x/.git/n.md"));
        assert!(!memory_file(cwd, ".claude/agent-memory/x/skills/n.md"));
        assert!(!memory_file(cwd, ".claude/memory/x.md"));
        assert!(!memory_file(cwd, ".claude/rules/x.md"));
    }

    #[test]
    fn a_refused_edit_asks_whatever_would_allow_it_and_modes_decide_who_answers() {
        let cwd = if cfg!(windows) { std::env::temp_dir().join("sensitive-paths-policy") } else { PathBuf::from("/tmp/sensitive-paths-policy") };
        let input = serde_json::json!({"file_path": ".zshrc", "content": "x"});
        let ordinary = serde_json::json!({"file_path": "notes.txt", "content": "x"});
        let policy = |mode, allow: &[String]| {
            let mut policy = PermissionPolicy::new(mode, allow, &[], &[], cwd.clone(), vec![], false);
            policy.model = "claude-opus-4-8".into();
            policy
        };
        let allow_write = ["Write".to_string()];
        for mode in [Mode::Default, Mode::Manual, Mode::AcceptEdits] {
            let verdict = policy(mode, &allow_write).judge_at(&cwd, "Write", &input);
            let Verdict::Deny(denial) = verdict else { panic!("{mode:?}: {verdict:?}") };
            let tmp = crate::platform::canonicalize(cwd.parent().unwrap()).unwrap();
            assert_eq!(denial.message, format!("Claude requested permissions to edit {} which is a sensitive file.", tmp.join("sensitive-paths-policy").join(".zshrc").display()));
            assert_eq!(denial.reason_type, Some("safetyCheck"));
            assert!(matches!(policy(mode, &allow_write).judge_at(&cwd, "Write", &ordinary), Verdict::Allow(_) | Verdict::Deny(_)));
        }
        assert!(matches!(policy(Mode::BypassPermissions, &[]).judge_at(&cwd, "Write", &input), Verdict::Allow("mode")));
        let plan = policy(Mode::Plan, &[]);
        assert_eq!(matches!(plan.judge_at(&cwd, "Write", &input), Verdict::Classify), plan.classifier_judges());
        assert!(matches!(policy(Mode::Auto, &[]).judge_at(&cwd, "Write", &input), Verdict::Classify));
        let Verdict::Deny(denial) = policy(Mode::DontAsk, &allow_write).judge_at(&cwd, "Write", &input) else { panic!() };
        assert_eq!(denial.code, "mode:dontAsk");
        let launch = serde_json::json!({"file_path": ".claude/launch.json", "content": "{}"});
        assert!(matches!(policy(Mode::Default, &[]).judge_at(&cwd, "Write", &launch), Verdict::Allow("other")));
        assert!(matches!(policy(Mode::Auto, &[]).judge_at(&cwd, "Write", &launch), Verdict::Classify));
        let interactive = PermissionPolicy::new(Mode::Default, &allow_write, &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(interactive.judge_at(&cwd, "Write", &input), Verdict::Ask));
    }
}
