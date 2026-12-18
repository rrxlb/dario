use super::write_guard::{landing, write_guard, Guard, Landing};
use super::{canonical_path, fence, file_rules, home_dir, rule_code, Denial, Mode, PermissionPolicy, Rule, Verdict};
use crate::bash_ast::perm::{self, Env, PartRule, Perm, Reason, Safety, B};
use crate::bash_ast::perm_flow;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};

pub(super) fn definition_read(cwd: &Path, roots: &[PathBuf], raw: &str) -> bool {
    let path = PathBuf::from(super::existing_prefix(&super::lexical_absolute(cwd, raw)));
    crate::bash_ast::perm_kvn::definition_read(&path, roots.iter().map(PathBuf::as_path))
}

fn safety_of(guard: Guard, shown: &str, landing: Option<Landing>) -> Safety {
    let (approvable, breaker, also) = guard.safety();
    let mut safety = Safety { message: guard.message(shown), approvable, breaker, also };
    if let Some(landing) = landing {
        safety.message = landing.after(&safety.message);
        safety.approvable &= !landing.person_only;
    }
    safety
}

fn miss_code(kind: &str) -> &'static str {
    match kind {
        "too-complex" => "bashMiss:too-complex",
        "semantics" => "bashMiss:semantics",
        "multi-cd" => "bashMiss:multi-cd",
        "shell-operators" => "bashMiss:shell-operators",
        "cd-git-compound" => "bashMiss:cd-git-compound",
        "process-substitution" => "bashMiss:process-substitution",
        "cd-compound-write" => "bashMiss:cd-compound-write",
        "cd-compound-read" => "bashMiss:cd-compound-read",
        "cd-compound-redirect" => "bashMiss:cd-compound-redirect",
        "flag-validation" => "bashMiss:flag-validation",
        "cd-multi-positional" => "bashMiss:cd-multi-positional",
        "shell-expansion" => "bashMiss:shell-expansion",
        "net-redirect" => "bashMiss:net-redirect",
        "sed-dangerous" => "bashMiss:sed-dangerous",
        "assigned-variable" => "bashMiss:assigned-variable",
        "git-untrusted-checkout" => "bashMiss:git-untrusted-checkout",
        _ => "bashMiss:no-rule-match",
    }
}

pub(super) fn wire_reason(perm: &Perm) -> (Option<&'static str>, Option<String>) {
    match &perm.reason {
        None => (None, None),
        Some(Reason::Other { reason, .. }) => (Some("other"), Some(reason.clone())),
        Some(Reason::Safety { reason, .. }) => (Some("safetyCheck"), Some(reason.clone())),
        Some(Reason::WorkingDir { reason }) => (Some("workingDir"), Some(reason.clone())),
        Some(Reason::Mode { .. }) => (Some("mode"), None),
        Some(Reason::Rule { .. }) => (Some("rule"), None),
        Some(Reason::Sub { on_wire_safety, .. }) => {
            let visible = |r: &Reason| {
                matches!(r, Reason::Safety { breaker, also, .. }
                    if !breaker.iter().chain(also).any(|b| matches!(b.as_str(), "outsideReadsBlocked" | "unfinishedCheck")))
            };
            let hard = perm::wi(&perm.reason, &|r| visible(r) && matches!(r, Reason::Safety { approvable: false, .. }));
            let text = hard.or_else(|| perm::wi(&perm.reason, &|_| true)).and_then(|r| match r {
                Reason::Safety { reason, .. } if visible(r) => Some(reason.clone()),
                _ => None,
            });
            (Some(if *on_wire_safety { "safetyCheck" } else { "subcommandResults" }), text)
        }
    }
}

fn rule_of(reason: &Option<Reason>) -> Option<&'static str> {
    match reason {
        Some(Reason::Rule { code }) => Some(*code),
        Some(Reason::Sub { reasons, .. }) => reasons.iter().find_map(|(_, part)| if part.b == B::Deny { rule_of(&part.reason) } else { None }),
        _ => None,
    }
}

/// The code of an ask rule that made a part of the command ask.
fn asked_by_rule(reason: &Option<Reason>) -> Option<&'static str> {
    match reason {
        Some(Reason::Rule { code }) => Some(*code),
        Some(Reason::Sub { reasons, .. }) => reasons.iter().find_map(|(_, part)| if part.b == B::Ask { asked_by_rule(&part.reason) } else { None }),
        _ => None,
    }
}

/// A rule on all of Bash: `Bash` or `Bash(*)` (settings skip `Bash()`).
fn whole_bash(rule: &Rule) -> bool {
    rule.tool == "Bash" && matches!(rule.spec.as_deref(), None | Some("*"))
}

/// The scoped Bash rules among `rules`, as the check applies them to parts.
fn part_rules(rules: &[Rule]) -> Vec<PartRule> {
    rules
        .iter()
        .filter(|rule| rule.tool == "Bash" && !whole_bash(rule))
        .filter_map(|rule| Some(PartRule { content: rule.spec.clone()?, code: rule_code(rule.source), session: rule.source == "session" }))
        .collect()
}

fn unfinished_check() -> Perm {
    let message = super::UNFINISHED_CHECK_MSG;
    Perm {
        b: B::Ask,
        message: message.to_string(),
        reason: Some(Reason::Safety {
            reason: message.to_string(),
            approvable: false,
            breaker: Some("unfinishedCheck".to_string()),
            also: vec![],
            removal_rule: None,
        }),
        suggestions: Some(vec![]),
        blocked_path: None,
        overridable: false,
    }
}

impl PermissionPolicy {
    pub(super) fn git_bash_link_verdict(platform: crate::platform::Platform, input: &Value, can_prompt: bool) -> Option<Verdict> {
        if platform != crate::platform::Platform::Windows {
            return None;
        }
        let command = input.get("command")?.as_str()?;
        let message = crate::bash_ast::paths::git_bash_link_check(command)?;
        Some(if can_prompt {
            Verdict::Ask
        } else {
            Verdict::Deny(Denial {
                message: message.into(),
                reason: Some("Git Bash can follow a .lnk, desktop.ini, Thumbs.db or very long name here as a link".into()),
                reason_type: Some("safetyCheck"),
                code: "safetyCheck",
                kind: "user-rejected",
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            })
        })
    }

    /// A whole-tool grant answers the tool ask. A pattern or an edit-mode
    /// allowance still has to pass the Git Bash link check.
    pub(super) fn windows_link_decision(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let link = Self::git_bash_link_verdict(crate::platform::platform(), input, can_prompt)?;
        if self.classifier_judges() {
            return Some(Verdict::Classify);
        }
        if self.mode == Mode::BypassPermissions || self.allows_whole_bash(input) {
            return None;
        }
        if can_prompt {
            return Some(link);
        }
        let command = input.get("command")?.as_str()?;
        if !self.allow.iter().any(|rule| rule.matches_allow("Bash", input)) {
            let perm = if self.mode == Mode::AcceptEdits {
                self.with_flow_env(|env| {
                    let mut env = env.with_cwd(&env.cwd);
                    env.mode = perm::Mode::AcceptEdits;
                    perm_flow::check(&env, command)
                })
            } else {
                self.flow_perm(command)
            };
            if matches!(perm.b, B::Ask | B::Deny) {
                return Some(Verdict::Deny(self.flow_denial(&perm)));
            }
            if self.mode == Mode::AcceptEdits && perm.b == B::Pass {
                // Accept-edits doesn't grant moves, even between two
                // in-project paths. The ordinary ask wins in that case.
                if let crate::bash_ast::analyze::Outcome::Simple(simple) = crate::bash_ast::analyze::analyze(command) {
                    if simple.commands.iter().any(|part| part.argv.first().is_some_and(|name| name == "mv")) {
                        return Some(Verdict::Deny(self.command_approval_denial()));
                    }
                }
            }
        }
        Some(match link {
            Verdict::Deny(mut denial) => {
                if let Some(reason) = denial.reason.as_ref() {
                    denial.message.clone_from(reason);
                }
                Verdict::Deny(denial)
            }
            other => other,
        })
    }

    /// A deny rule on a path the command names, or a scoped Bash deny rule
    /// on one of its parts (2.1.346 refuses `ls; echo hi` under
    /// `Bash(echo:*)`: "Permission to use Bash with command ls; echo hi has
    /// been denied.").
    pub(super) fn bash_path_denial(&self, input: &Value) -> Option<Verdict> {
        if !self.deny.iter().any(|rule| matches!(rule.tool.as_str(), "Read" | "Edit") || (rule.tool == "Bash" && !whole_bash(rule))) {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty())?;
        let p = self.flow_perm(command);
        (p.b == B::Deny && rule_of(&p.reason).is_some()).then(|| Verdict::Deny(self.flow_denial(&p)))
    }

    fn faithful_bash(&self) -> bool {
        matches!(self.mode, Mode::Default | Mode::Manual | Mode::Plan)
            && !self.allow.iter().chain(self.deny.iter()).chain(self.ask.iter()).any(|rule| rule.tool == "Bash")
            && !crate::sandbox::Policy::session().active()
            && !fence::Fence::current().reads
    }

    fn flow_roots(&self) -> Vec<String> {
        let mut dirs: Vec<String> = Vec::new();
        let mut push = |p: &PathBuf| {
            let s = p.display().to_string();
            if !dirs.contains(&s) {
                dirs.push(s);
            }
        };
        let roots = self.roots();
        for r in &roots {
            push(&canonical_path(r));
        }
        for r in &roots {
            push(r);
        }
        dirs
    }

    pub(crate) fn with_flow_env<T>(&self, f: impl FnOnce(&Env) -> T) -> T {
        let roots = self.roots();
        let working: Vec<PathBuf> = roots.iter().flat_map(|root| [root.clone(), canonical_path(root)]).collect();
        let origins = [self.root.clone(), canonical_path(&self.root)];
        let guard = |path: &str| {
            if self.written_before_safety_check(&self.cwd, path) {
                return None;
            }
            write_guard(&self.cwd, path, &working, &origins).map(|g| safety_of(g, path, landing(&self.cwd, path, &working, &origins)))
        };
        let denied = |path: &str, kind: &'static str| {
            let tool = if kind == "read" { "Read" } else { "Edit" };
            let input = json!({ "file_path": path });
            let file = file_rules::FileRulePath::new(&self.cwd, &self.root, &self.additional_dirs, tool, &input);
            file_rules::matching_restriction(&self.deny, tool, &input, file.as_ref(), true).map(|rule| rule_code(rule.source))
        };
        let carried_out = |path: &str| landing(&self.cwd, path, &working, &origins).filter(|landing| landing.carried_out).map(|landing| landing.sentence);
        let internal = |path: &str| self.written_before_safety_check(&self.cwd, path);
        let env = Env {
            cwd: self.cwd.display().to_string(),
            roots: self.flow_roots(),
            home: home_dir().display().to_string(),
            mode: perm::Mode::Default,
            offer_accept_edits: true,
            guard: &guard,
            allow_rules: vec![],
            deny_rules: part_rules(&self.deny),
            ask_rules: part_rules(&self.ask),
            read_dirs: vec![],
            reads_checked: fence::Fence::current().reads || self.deny.iter().any(|rule| rule.tool == "Read"),
            denied: &denied,
            carried_out: &carried_out,
            internal: &internal,
        };
        f(&env)
    }

    /// Auto mode's acceptEdits fast path for a shell command (2.1.346,
    /// 85013977): `Allow("mode")` when acceptEdits would run it, a person's
    /// ask when only a person may approve it (a write a link carries out of
    /// the tree), `None` for the classifier. Rules for other commands do not
    /// keep a command from it; one that matches this command does.
    pub(super) fn auto_bash_fast_path(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let command = input.get("command").and_then(Value::as_str)?;
        match self.flow_outside_rules(command, perm::Mode::AcceptEdits)? {
            (result, ..) if result.b == B::Ask && perm::wi(&result.reason, &|r| matches!(r, Reason::Safety { approvable: false, .. })).is_some() => {
                Some(if can_prompt { Verdict::Ask } else { Verdict::Deny(self.flow_denial(&result)) })
            }
            (result, accepted, _) => (matches!(result.b, B::Allow | B::Pass) && accepted).then_some(Verdict::Allow("mode")),
        }
    }

    /// A scoped allow rule auto mode keeps runs a command the check, with
    /// those rules in force, allows: 2.1.337 returns the tool's own allow
    /// ahead of the classifier (`if(Lt.behavior==="allow"){…return Lt}`
    /// @340665320). Paired `plans.sh` auto `bashsync:allow=Bash(sync)` and
    /// `Bash(sync:*)` (every source) run `sync`; `Bash(*)` and no rule reach
    /// the classifier. A rule that would skip the classifier counts for
    /// nothing here even before it is set aside. `None` leaves the command
    /// to the classifier.
    pub(super) fn auto_bash_rule_allow(&self, input: &Value) -> Option<Verdict> {
        if crate::sandbox::Policy::session().active() || fence::Fence::current().reads {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty())?;
        let kept: Vec<Rule> = self.allow.iter()
            .filter(|rule| rule.tool == "Bash" && !whole_bash(rule) && !super::dangerous_allow_rule(rule))
            .cloned()
            .collect();
        if !kept.iter().any(|rule| rule.matches_allow("Bash", input)) || self.untrusted_checkout(command).is_some() {
            return None;
        }
        let allow_rules: Vec<String> = part_rules(&kept).into_iter().map(|rule| rule.content).collect();
        let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.with_flow_env(|base| {
                let mut env = base.with_cwd(&base.cwd);
                env.allow_rules = allow_rules;
                perm_flow::check(&env, command)
            })
        }))
        .ok()?;
        (p.b == B::Allow).then_some(Verdict::Allow("rule"))
    }

    /// The faithful check for a command the analyzer judges instead (Bash
    /// rules in force, or acceptEdits and dontAsk mode). 2.1.346 runs what
    /// its path checks allow, agent memory and the launch config included,
    /// whatever mode asks about other writes, and acceptEdits runs a chain of
    /// writes inside the working directories; a protected path the
    /// analyzer misses still asks with the check's own words.
    pub(super) fn flow_outside_faithful(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        if self.faithful_bash() {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty())?;
        let (mode, reason) = match self.mode {
            Mode::AcceptEdits => (perm::Mode::AcceptEdits, "mode"),
            Mode::Default | Mode::Manual | Mode::Plan | Mode::DontAsk => (perm::Mode::Default, "subcommandResults"),
            _ => return None,
        };
        // An allow rule on all of Bash is the decision's rule whatever the
        // check's own reason (2.1.337 `mVt` @340762490: outside bypass mode
        // `eGi` returns the whole-tool rule and the call is allowed as
        // `{type:"rule",rule}`; 2.1.346 `--allowedTools Bash` `echo hi`
        // records `reasonType: "rule"`, `ruleSource: "cliArg"`). A command
        // the classifier holds keeps the check's reason, so it is still held.
        let reason = if self.allows_whole_bash(input) && !self.classifier_judges() { "rule" } else { reason };
        let (result, accepted, clean) = self.flow_outside_rules(command, mode)?;
        match result.b {
            B::Allow if accepted || (clean && mode == perm::Mode::Default) => Some(Verdict::Allow(reason)),
            B::Pass if accepted && mode == perm::Mode::AcceptEdits => Some(Verdict::Allow(reason)),
            B::Ask if clean && mode == perm::Mode::AcceptEdits && perm::wi(&result.reason, &|r| matches!(r, Reason::Safety { .. })).is_some() => {
                Some(self.analyzer_verdict(self.flow_denial(&result), can_prompt))
            }
            _ => None,
        }
    }

    /// The flow's verdict on `command` in `mode`, whether every part is one
    /// acceptEdits runs, and whether the command splits into parts no deny
    /// or ask rule names; `None` when such a rule names the whole command or
    /// the sandbox, the read fence or an untrusted checkout decide it.
    fn flow_outside_rules(&self, command: &str, mode: perm::Mode) -> Option<(Perm, bool, bool)> {
        let ruled = |command: &str| {
            let input = json!({ "command": command });
            self.deny.iter().chain(self.ask.iter()).any(|rule| rule.tool == "Bash" && rule.matches("Bash", &input))
        };
        if ruled(command) || crate::sandbox::Policy::session().active() || fence::Fence::current().reads {
            return None;
        }
        self.with_flow_env(|base| {
            if self.untrusted_checkout(command).is_some() {
                return None;
            }
            let mut env = base.with_cwd(&base.cwd);
            env.mode = mode;
            let result = perm_flow::check(&env, command);
            let crate::bash_ast::analyze::Outcome::Simple(simple) = crate::bash_ast::analyze::analyze(command) else {
                return Some((result, false, false));
            };
            let clean = !simple.commands.iter().any(|part| ruled(&part.text) || ruled(super::command_before_redirect(&part.text)));
            let accepted = clean && simple.bare_assignment_names.is_empty() && !simple.commands.is_empty() && simple.commands.iter().all(|part| {
                if !part.env_vars.is_empty() {
                    return false;
                }
                // A script that a PreToolUse or PermissionRequest hook runs
                // is reviewed: writing it changes what checks later calls.
                // Instruction files (CLAUDE.md, AGENTS.md) are ordinary
                // workspace files here, as in 2.1.346; the acceptEdits check
                // above routes protected `.claude` paths to review.
                let safe_path = |target: &str| {
                    !Path::new(target).components().any(|c| matches!(c.as_os_str().to_str(), Some(".git" | "..")))
                        && !crate::hooks::runs_guard_script(&self.cwd, Path::new(target))
                };
                if !part.redirects.iter().all(|r| safe_path(&r.target)) {
                    return false;
                }
                let command = super::command_before_redirect(&part.text);
                match part.argv.first().map(String::as_str) {
                    Some("cp") if part.argv.len() >= 3 && part.argv[1..].iter().all(|arg| !arg.starts_with('-')) => {
                        safe_path(part.argv.last().unwrap()) && part.argv[1..part.argv.len()-1].iter()
                            .all(|arg| safe_path(arg) || definition_read(&self.cwd, &self.roots(), arg))
                    }
                    Some("sed") if !super::in_place_edit(command) && crate::bash_ast::sed::allowed_with(command, false, Some(part)) => true,
                    Some("mkdir" | "touch" | "rm" | "rmdir" | "cp" | "sed") => {
                        part.argv.iter().skip(1).filter(|a| !a.starts_with('-')).all(|a| safe_path(a))
                    }
                    _ => matches!(crate::bash_ast::readonly::check(command, false), crate::bash_ast::readonly::RoVerdict::Allow),
                }
            });
            Some((result, accepted, clean))
        })
    }

    /// Whether the faithful check asks with a safety check bypass mode
    /// cannot answer (a dangerous removal, `X=; rm -f "$X"`), whatever the
    /// analyzer's own reason for asking was.
    pub(super) fn bypass_immune_ask(&self, command: &str) -> bool {
        let p = self.flow_perm(command);
        p.b == B::Ask && perm::wi(&p.reason, &|r| perm::p3(r)).is_some()
    }

    pub(super) fn flow_perm(&self, command: &str) -> Perm {
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.with_flow_env(|env| perm_flow::check(env, command))))
            .unwrap_or_else(|_| unfinished_check())
    }

    pub(super) fn bash_perm(&self, command: &str) -> Option<Perm> {
        self.faithful_bash().then(|| self.flow_perm(command))
    }

    pub(super) fn bash_prompt_facts(&self, command: &str) -> Option<(Option<Vec<Value>>, Option<String>)> {
        if !self.faithful_bash() {
            return None;
        }
        let facts = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.with_flow_env(|env| {
                let p = perm_flow::check(env, command);
                if p.b == B::Allow {
                    (None, None)
                } else {
                    (perm_flow::prompt_suggestions(env, command, &p), p.blocked_path.clone())
                }
            })
        }));
        Some(facts.unwrap_or_else(|_| (unfinished_check().suggestions, None)))
    }

    fn flow_denial(&self, p: &Perm) -> Denial {
        let (reason_type, reason) = wire_reason(p);
        let ruled = if p.b == B::Deny { rule_of(&p.reason) } else { None };
        let code = match (ruled, &p.reason) {
            (Some(code), _) => code,
            (None, Some(Reason::Other { miss: Some(k), .. })) => miss_code(k),
            (None, Some(Reason::Safety { .. })) => "bashMiss:no-rule-match",
            _ => "unknown",
        };
        let message = if p.message.is_empty() { "This command requires approval".to_string() } else { p.message.clone() };
        let kind = if ruled.is_some() { "permission-rule" } else { "user-rejected" };
        let recorded = ruled.and(reason_type);
        Denial { message, code, kind, reason_type, reason, transcript_reason_type: recorded, stream_reason_type: recorded, hook_source: None }
    }

    /// A Bash ask rule that applies to the command, judged as 2.1.346 does
    /// (in every mode but don't-ask, which refuses in its own words): a
    /// scoped rule asks for each part it names ahead of that part's path
    /// checks, and the parts combine as they do without rules ("This Bash
    /// command contains multiple operations. The following parts require
    /// approval: …", 102602213); a rule on all of Bash asks in the words of
    /// the check itself when that check asks (an output redirection, a
    /// sensitive file, several parts), and otherwise by its own name. The
    /// check runs as acceptEdits mode's in acceptEdits mode and as the
    /// default mode's in every other. `whole` is the rule naming the whole
    /// command, if one does; `None` when no ask rule applies.
    pub(super) fn bash_ask_rule_verdict(&self, input: &Value, whole: Option<&Rule>, can_ask: bool) -> Option<Verdict> {
        let whole_tool = self.ask.iter().find(|rule| whole_bash(rule));
        let whole = whole.or(whole_tool);
        let scoped = self.ask.iter().any(|rule| rule.tool == "Bash" && !whole_bash(rule));
        if whole.is_none() && !scoped {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty());
        let checked = command.map(|command| {
            let mode = if self.mode == Mode::AcceptEdits { perm::Mode::AcceptEdits } else { perm::Mode::Default };
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                self.with_flow_env(|base| {
                    let mut env = base.with_cwd(&base.cwd);
                    env.mode = mode;
                    env.allow_rules = part_rules(&self.allow).into_iter().map(|rule| rule.content).collect();
                    perm_flow::check(&env, command)
                })
            }))
            .ok()
        }).flatten();
        let by_part = checked.as_ref().filter(|p| p.b == B::Ask).and_then(|p| asked_by_rule(&p.reason));
        let code = match (whole, by_part) {
            (_, Some(code)) => code,
            (Some(rule), None) => rule_code(rule.source),
            (None, None) => return None,
        };
        if can_ask {
            return Some(Verdict::Ask);
        }
        let check_words = by_part.is_some() || whole_tool.is_some();
        let message = checked
            .filter(|p| check_words && p.b == B::Ask && !p.message.is_empty())
            .map_or_else(|| perm::BASH_ASK_RULE.to_string(), |p| p.message);
        Some(Verdict::Deny(Denial {
            message,
            code,
            kind: "user-rejected",
            reason_type: Some("rule"),
            reason: None,
            transcript_reason_type: None,
            stream_reason_type: None,
            hook_source: None,
        }))
    }

    /// An exact ask rule from settings for the whole command answers ahead
    /// of a prefix or wildcard deny rule; an exact deny rule still answers
    /// first, and a session's exact ask rule gives way (2.1.346: `echo hi`
    /// under deny `Bash(echo:*)` and a project ask `Bash(echo hi)` asks).
    pub(super) fn exact_ask_precedes(&self, deny: &Rule, input: &Value) -> bool {
        use crate::bash_ast::rules::{first_restriction, Mode as Match};
        if whole_bash(deny) || !self.ask.iter().any(|rule| rule.tool == "Bash" && !whole_bash(rule)) {
            return false;
        }
        let Some(command) = input.get("command").and_then(Value::as_str) else {
            return false;
        };
        let settings_asks: Vec<PartRule> = part_rules(&self.ask).into_iter().filter(|rule| !rule.session).collect();
        first_restriction(&settings_asks, command, Match::Exact).is_some()
            && first_restriction(&part_rules(&self.deny), command, Match::Exact).is_none()
    }

    /// A command a scoped Bash allow rule covers is still asked about when
    /// the check, with the allow rules in force, asks: 2.1.346 matches the
    /// rules after the path checks, and no rule answers an output
    /// redirection's ask (`printf demo > shell` under `Bash(printf:*)`:
    /// "Output redirection to '…' needs approval." in default and dontAsk
    /// mode; plan mode sends it to the classifier; paired `plans.sh`
    /// `bash:allow=Bash(printf:*)`, `bashw2:allow=Bash(printf:*)`). Nor does
    /// a prefix rule cover a later part of a compound command (`ls &&
    /// python3 -c 'print(1)'` under `Bash(ls:*)`: "… The following part
    /// requires approval: python3 -c 'print(1)'", acceptEdits mode too,
    /// whose check runs writes inside the working directories). A rule on
    /// all of Bash still runs it; bypassPermissions and auto mode answer it
    /// themselves. `None` leaves the rule's allow.
    pub(super) fn bash_allow_rule_held(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let mode = match self.mode {
            Mode::Default | Mode::Manual | Mode::Plan | Mode::DontAsk => perm::Mode::Default,
            Mode::AcceptEdits => perm::Mode::AcceptEdits,
            _ => return None,
        };
        if crate::sandbox::Policy::session().active() || fence::Fence::current().reads {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty())?;
        let mut covered = self.allow.iter().filter(|rule| rule.tool == "Bash" && rule.matches_allow("Bash", input)).peekable();
        covered.peek()?;
        if covered.any(whole_bash) {
            return None;
        }
        let allow_rules: Vec<String> = part_rules(&self.allow).into_iter().map(|rule| rule.content).collect();
        let p = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            self.with_flow_env(|base| {
                let mut env = base.with_cwd(&base.cwd);
                env.mode = mode;
                env.allow_rules = allow_rules;
                perm_flow::check(&env, command)
            })
        }))
        .ok()?;
        if !matches!(p.b, B::Ask | B::Pass) {
            return None;
        }
        Some(if perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { approvable: false, .. })).is_some() {
            if can_prompt { Verdict::Ask } else { Verdict::Deny(self.flow_denial(&p)) }
        } else {
            self.analyzer_verdict(self.flow_denial(&p), can_prompt)
        })
    }

    pub(super) fn faithful_bash_verdict(&self, input: &Value, can_prompt: bool) -> Option<Verdict> {
        let command = input.get("command").and_then(Value::as_str).unwrap_or("");
        if command.trim().is_empty() {
            return None;
        }
        let p = self.bash_perm(command)?;
        Some(match p.b {
            B::Allow => Verdict::Allow("subcommandResults"),
            // A check only a person may answer (a write a link carries out of
            // the tree) never goes to plan mode's classifier (2.1.346, paired
            // `plan-bashlink`).
            B::Ask if perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { approvable: false, .. })).is_some() => {
                if can_prompt { Verdict::Ask } else { Verdict::Deny(self.flow_denial(&p)) }
            }
            B::Ask | B::Pass => self.analyzer_verdict(self.flow_denial(&p), can_prompt),
            B::Deny => Verdict::Deny(self.flow_denial(&p)),
        })
    }

    pub(super) fn untrusted_checkout(&self, command: &str) -> Option<String> {
        use crate::bash_ast::analyze::{analyze, Outcome};
        let names_git = matches!(analyze(command), Outcome::Simple(simple) if simple.commands.iter().any(|c| crate::bash_ast::readonly::is_git(&c.text)));
        names_git.then(|| crate::bash_ast::untrusted_checkout::reason(&self.cwd, &canonical_path(&self.root))).flatten()
    }

    pub(super) fn untrusted_checkout_verdict(&self, reason: String, can_prompt: bool) -> Verdict {
        match self.mode {
            Mode::Plan | Mode::Auto if self.classifier_judges() => Verdict::Classify,
            Mode::DontAsk if self.interactive => Verdict::Deny(self.dont_ask_denial("Bash")),
            _ if can_prompt => Verdict::Ask,
            _ => Verdict::Deny(Denial {
                message: reason.clone(),
                code: miss_code("git-untrusted-checkout"),
                kind: "user-rejected",
                reason_type: Some("other"),
                reason: Some(reason),
                transcript_reason_type: None,
                stream_reason_type: None,
                hook_source: None,
            }),
        }
    }

    pub fn circuit_breaker_ask(&self, tool: &str, input: &Value) -> Option<Denial> {
        if tool != "Bash" {
            return None;
        }
        let command = input.get("command").and_then(Value::as_str).filter(|command| !command.trim().is_empty())?;
        if let Some(p) = self.bash_perm(command) {
            let breaker = perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { breaker: Some(_), .. }));
            return breaker.is_some().then(|| self.flow_denial(&p));
        }
        match super::analyze_bash(command, &self.cwd, &self.roots(), self.shell_ready) {
            super::BashEffect::Refuse { message, reason } => {
                Some(self.analyzer_denial(message, reason)).filter(|denial| denial.reason_type == Some("safetyCheck"))
            }
            super::BashEffect::Background => Some(Self::background_denial()),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_read_only_git_command_asks_outside_the_projects_repository_with_bash_rules_in_force() {
        let base = std::env::temp_dir().join(format!("untrusted-rules-{}", uuid::Uuid::new_v4()));
        let base = {
            std::fs::create_dir_all(base.join("project/.git")).unwrap();
            std::fs::create_dir_all(base.join("other/.git")).unwrap();
            crate::platform::canonicalize(&base).unwrap()
        };
        let (project, other) = (base.join("project"), base.join("other"));
        let status = json!({ "command": "git status" });
        let in_other = |allow: &[String], interactive: bool| {
            let mut policy = PermissionPolicy::new(Mode::Default, allow, &[], &[], project.clone(), vec![other.clone()], interactive);
            policy.cwd = other.clone();
            policy.judge_at(&other, "Bash", &status)
        };
        for allow in [vec!["Bash(npm test:*)".to_string()], vec![]] {
            match in_other(&allow, false) {
                Verdict::Deny(denial) => {
                    assert_eq!(denial.code, "bashMiss:git-untrusted-checkout", "{allow:?}");
                    assert!(denial.message.starts_with("Git would use a repository that Claude Code cannot match to this project"), "{allow:?}: {}", denial.message);
                    assert!(denial.message.ends_with(&format!("Its folder: \"{}\"", other.display())), "{}", denial.message);
                }
                verdict => panic!("{allow:?}: {verdict:?}"),
            }
            assert!(matches!(in_other(&allow, true), Verdict::Ask), "{allow:?}");
        }
        assert!(matches!(in_other(&["Bash(git status:*)".to_string()], false), Verdict::Allow(_)));
        let policy = PermissionPolicy::new(Mode::Default, &["Bash(npm test:*)".to_string()], &[], &[], project.clone(), vec![other.clone()], false);
        assert!(matches!(policy.judge_at(&project, "Bash", &status), Verdict::Allow(_)));
        std::fs::remove_dir_all(&base).unwrap();
    }

    #[test]
    fn an_unfinished_bash_check_asks_a_person_and_is_refused_when_no_one_can_answer() {
        let message = super::super::UNFINISHED_CHECK_MSG;
        let policy = PermissionPolicy::new(Mode::Auto, &[], &[], &[], std::env::temp_dir(), vec![], false);
        let flow = policy.flow_denial(&unfinished_check());
        let word_level = policy.analyzer_denial(message.into(), Some(message.into()));
        for denial in [flow, word_level] {
            assert_eq!((denial.reason_type, denial.reason.as_deref(), denial.message.as_str()), (Some("safetyCheck"), Some(message), message));
            assert!(matches!(policy.analyzer_verdict(denial.clone(), true), Verdict::Ask));
            match policy.analyzer_verdict(denial, false) {
                Verdict::Deny(refused) => assert_eq!(refused.message, message),
                verdict => panic!("{verdict:?}"),
            }
        }
        assert_eq!(unfinished_check().suggestions, Some(vec![]));
    }

    #[test]
    fn git_bash_link_writes_need_a_person_even_in_compounds() {
        use crate::platform::Platform;
        let check = |command: &str, prompt| PermissionPolicy::git_bash_link_verdict(Platform::Windows, &json!({"command": command}), prompt);
        for command in [
            "echo ok && rm -- 'app.LNK'",
            "touch 'shortcut.lnk/notes.txt'",
            "mv foo Desktop.ini",
            "mv Thumbs.db foo",
            "unlink -- 'App.lnk'",
            "dd if=in of=Thumbs.db",
            "cp --target-directory=out.lnk in",
            "printf ok >> 'a b.lnk'",
            "echo ok > des'ktop'.ini",
            "tee 'app.lnk. '",
            &format!("touch {}", "x".repeat(256)),
        ] {
            assert!(matches!(check(command, true), Some(Verdict::Ask)), "{command}");
            assert!(matches!(check(command, false), Some(Verdict::Deny(d)) if d.reason_type == Some("safetyCheck")), "{command}");
            assert!(PermissionPolicy::git_bash_link_verdict(Platform::Macos, &json!({"command": command}), true).is_none());
        }
        for command in ["cat app.lnk", "cat < Thumbs.db", "echo app.lnk", "rm app.lnk.bak", "echo hi > log.txt"] {
            assert!(check(command, true).is_none(), "{command}");
        }
    }

    #[test]
    fn a_whole_bash_allow_rule_is_the_decisions_rule() {
        let echo = json!({"command": "echo hi"});
        let mut cli = PermissionPolicy::new(Mode::Default, &["Bash".into()], &[], &[], std::env::temp_dir(), vec![], false);
        cli.label_allow_sources(|_| "cliArg");
        assert!(matches!(cli.judge("Bash", &echo), Verdict::Allow("rule")), "{:?}", cli.judge("Bash", &echo));
        assert_eq!(cli.allow_rule_reason("Bash", &echo), ("rule", Some("cliArg")));
        let mut both = PermissionPolicy::new(Mode::Default, &["Bash(echo:*)".into(), "Bash".into()], &[], &[], std::env::temp_dir(), vec![], false);
        both.label_allow_sources(|_| "userSettings");
        assert_eq!(both.allow_rule_reason("Bash", &echo), ("rule", Some("userSettings")));
        let scoped = PermissionPolicy::new(Mode::Default, &["Bash(echo:*)".into()], &[], &[], std::env::temp_dir(), vec![], false);
        assert_eq!(scoped.allow_rule_reason("Bash", &echo), ("subcommandResults", None));
        let edits = PermissionPolicy::new(Mode::AcceptEdits, &["Bash".into()], &[], &[], std::env::temp_dir(), vec![], false);
        let touch = json!({"command": "touch notes.txt"});
        assert!(matches!(edits.judge("Bash", &touch), Verdict::Allow("rule")), "{:?}", edits.judge("Bash", &touch));
    }

    #[test]
    fn auto_mode_runs_a_command_a_kept_scoped_allow_rule_covers() {
        let judge = |allow: &[&str], command: &str| {
            let allow: Vec<String> = allow.iter().map(|rule| rule.to_string()).collect();
            PermissionPolicy::new(Mode::Auto, &allow, &[], &[], std::env::temp_dir(), vec![], false).judge("Bash", &json!({ "command": command }))
        };
        for rule in ["Bash(sync)", "Bash(sync:*)"] {
            assert!(matches!(judge(&[rule], "sync"), Verdict::Allow("rule")), "{rule}: {:?}", judge(&[rule], "sync"));
        }
        assert!(matches!(judge(&[], "sync"), Verdict::Classify));
        assert!(matches!(judge(&["Bash(*)"], "sync"), Verdict::Classify));
        assert!(matches!(judge(&["Bash(python3:*)"], "python3 -c 'print(1)'"), Verdict::Classify), "a rule that skips the classifier never runs a command");
    }

    #[test]
    fn plan_mode_decides_as_bypass_only_in_an_interactive_session_that_could_bypass() {
        let mut policy = PermissionPolicy::new(Mode::Plan, &[], &[], &[], std::env::temp_dir(), vec![], true);
        assert!(!policy.plan_runs_as_bypass(true));
        policy.bypass_available = true;
        assert!(policy.plan_runs_as_bypass(true));
        assert!(!policy.plan_runs_as_bypass(false), "a print or SDK session's plan mode still asks");
        policy.mode = Mode::Default;
        assert!(!policy.plan_runs_as_bypass(true));
    }

    #[cfg(windows)]
    mod windows_links {
        use super::*;

        fn check(mode: Mode, allow: &[String], deny: &[String], mut assert_result: impl FnMut(&str, &str, Verdict)) {
            let root = std::env::temp_dir();
            let policy = PermissionPolicy::new(mode, allow, deny, &[], root, vec![], false);
            for file in ["sample.lnk", "desktop.ini", "Thumbs.db"] {
                for verb in ["touch", "mv", "rm"] {
                    let extra = if verb == "mv" { " dest" } else { "" };
                    let input = json!({"command": format!("{verb} {file}{extra}")});
                    assert_result(verb, file, policy.judge("Bash", &input));
                }
            }
        }

        fn path_ask(verb: &str, file: &str, verdict: Verdict) {
            let Verdict::Deny(reason) = verdict else { panic!("{verdict:?}") };
            assert!(reason.message.starts_with(&format!("{verb} in '")), "{}", reason.message);
            assert!(reason.message.contains(&format!(r"\{file}' needs approval.")), "{}", reason.message);
        }

        #[test]
        fn default_asks_for_the_written_path() {
            check(Mode::Default, &[], &[], path_ask);
        }

        #[test]
        fn accept_edits_keeps_the_move_ask_and_checks_other_links() {
            check(Mode::AcceptEdits, &[], &[], |verb, _, verdict| {
                let Verdict::Deny(reason) = verdict else { panic!("{verdict:?}") };
                assert_eq!(reason.message, if verb == "mv" { "This command requires approval" } else {
                    "Git Bash can follow a .lnk, desktop.ini, Thumbs.db or very long name here as a link"
                });
            });
        }

        #[test]
        fn auto_reviews_link_writes() {
            check(Mode::Auto, &[], &[], |_, _, verdict| assert!(matches!(verdict, Verdict::Classify)));
        }

        #[test]
        fn plan_reviews_links_or_asks_when_the_classifier_is_off() {
            let classify = PermissionPolicy::new(Mode::Plan, &[], &[], &[], std::env::temp_dir(), vec![], false).classifier_judges();
            check(Mode::Plan, &[], &[], |verb, file, verdict| {
                if classify { assert!(matches!(verdict, Verdict::Classify)); } else { path_ask(verb, file, verdict); }
            });
        }

        #[test]
        fn bypass_answers_the_ask() {
            check(Mode::BypassPermissions, &[], &[], |_, _, verdict| assert!(matches!(verdict, Verdict::Allow("mode")), "{verdict:?}"));
        }

        #[test]
        fn whole_bash_grant_answers_the_ask_even_in_accept_edits() {
            for mode in [Mode::Default, Mode::AcceptEdits] {
                check(mode, &["Bash".into()], &[], |_, _, verdict| assert!(matches!(verdict, Verdict::Allow("rule")), "{verdict:?}"));
            }
        }

        #[test]
        fn narrow_grant_still_checks_the_link() {
            check(Mode::Default, &["Bash(touch *)".into()], &[], |verb, file, verdict| {
                if verb == "touch" {
                    assert!(matches!(verdict, Verdict::Deny(d) if d.message.starts_with("Git Bash can follow")));
                } else { path_ask(verb, file, verdict); }
            });
        }

        #[test]
        fn deny_rule_precedes_link_approval() {
            check(Mode::Default, &[], &["Bash(touch *)".into()], |verb, file, verdict| {
                if verb == "touch" {
                    assert!(matches!(verdict, Verdict::Deny(d) if d.message == format!("Permission to use Bash with command touch {file} has been denied.")));
                } else { path_ask(verb, file, verdict); }
            });
        }
    }

    fn safety_text(p: &Perm) -> Option<String> {
        perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { .. })).and_then(|r| match r {
            Reason::Safety { reason, breaker, approvable, .. } => {
                assert_eq!(breaker.as_deref(), Some("outsideReadsBlocked"));
                assert!(!approvable);
                Some(reason.clone())
            }
            _ => None,
        })
    }

    #[test]
    fn glob_before_dotdot_read_refused_under_read_deny() {
        let cwd = std::env::temp_dir().join(format!("glob-dotdot-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let glob_refusal = |p: &Perm| perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { breaker: Some(b), .. } if b == "outsideReadsBlocked")).is_some();
        let denied = PermissionPolicy::new(Mode::Default, &[], &["Read(/elsewhere/**)".into()], &[], cwd.clone(), vec![], true);
        let p = denied.flow_perm("cat src/*/../notes.txt");
        assert_ne!(p.b, B::Allow);
        if cfg!(windows) {
            assert!(!glob_refusal(&p), "{:?}", p.reason);
        } else {
            let text = safety_text(&p).expect("glob-before-dotdot refusal");
            assert_eq!(text, "A glob before the '..' in 'src/*/../notes.txt' is expanded by the shell before the path is opened, so the target cannot be checked against the read block (permissions.blockReadsOutsideWorkingDirectories) or the Read deny rules. Spell the path without the glob.");
        }
        let open = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd, vec![], true);
        let p = open.flow_perm("cat src/*/../notes.txt");
        assert!(!glob_refusal(&p));
    }

    #[test]
    fn glob_before_dotdot_shapes() {
        assert!(perm::glob_before_dotdot("a/*/../b"));
        assert!(perm::glob_before_dotdot("a/[x/../y]"));
        assert!(!perm::glob_before_dotdot("a/b/../c*"));
        assert!(!perm::glob_before_dotdot("a/[x/../y"));
    }

    #[test]
    fn copying_a_definition_checks_the_destination_and_keeps_read_denies() {
        const CHILD: &str = "PLUGIN_DEFINITION_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "permissions::bash_flow::tests::copying_a_definition_checks_the_destination_and_keeps_read_denies"])
                .env(CHILD, "1").status().unwrap();
            assert!(status.success());
            return;
        }
        let cwd = std::env::temp_dir().join(format!("copy-definition-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let policy = PermissionPolicy::new(Mode::AcceptEdits, &[], &[], &[], cwd.clone(), vec![], true);
        std::fs::create_dir(cwd.join("plugin")).unwrap();
        crate::skills::init_cli_plugin_dirs(&cwd, &[cwd.join("plugin")]).unwrap();
        for kind in [".claude/skills", ".claude/agents", ".claude/commands", "plugin"] {
            let source = format!("{kind}/sample.md");
            assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command":format!("sed -n 1p {source}")})), Verdict::Allow(_)), "{kind}");
            let copy = format!("cp {source} copy.txt");
            assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command":copy})), Verdict::Allow(_)), "{kind}");
            for write in [format!("cp copy.txt {source}"), format!("sed -i s/a/b/ {source}")] {
                assert!(matches!(policy.judge_at(&cwd, "Bash", &json!({"command":write})), Verdict::Ask), "{write}");
            }
            let denied = PermissionPolicy::new(Mode::AcceptEdits, &[], &[format!("Read({source})")], &[], cwd.clone(), vec![], false);
            for read in [copy, format!("sed -n 1p {source}")] {
                assert!(matches!(denied.judge_at(&cwd, "Bash", &json!({"command":read})), Verdict::Deny(_)));
            }
        }
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[test]
    fn a_shell_path_under_a_read_or_edit_deny_rule_refuses_the_command_in_every_mode() {
        let cwd = std::env::temp_dir().join(format!("shell-deny-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        std::fs::write(cwd.join("secret.txt"), "").unwrap();
        std::fs::write(cwd.join("notes.txt"), "").unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let deny = ["Read(secret.txt)".to_string(), "Edit(locked.txt)".to_string()];
        for mode in [Mode::Default, Mode::BypassPermissions, Mode::AcceptEdits] {
            let mut policy = PermissionPolicy::new(mode, &[], &deny, &[], cwd.clone(), vec![], true);
            for rule in &mut policy.deny {
                rule.source = "userSettings";
            }
            let judged = |command: &str| policy.judge_at(&cwd, "Bash", &json!({ "command": command }));
            let refused = |command: &str| match judged(command) {
                Verdict::Deny(denial) => denial,
                other => panic!("{command} in {mode:?}: {other:?}"),
            };
            let read = refused("cat secret.txt");
            assert_eq!(read.message, "Permission to use Bash with command cat secret.txt has been denied.");
            assert_eq!((read.code, read.kind), ("rule:userSettings", "permission-rule"));
            let part = policy.flow_perm("cat secret.txt");
            let Some(Reason::Sub { reasons, .. }) = &part.reason else { panic!("{part:?}") };
            assert_eq!(reasons[0].1.message, format!("cat from '{}' was blocked by a deny rule.", cwd.join("secret.txt").display()));
            for (command, sentence) in [
                ("echo hi > locked.txt", format!("Output redirection to '{}' was blocked by a deny rule.", cwd.join("locked.txt").display())),
                ("wc -l < secret.txt", format!("Input redirection from '{}' was blocked by a deny rule.", cwd.join("secret.txt").display())),
            ] {
                let denial = refused(command);
                assert_eq!(denial.message, format!("Permission to use Bash with command {command} has been denied."));
                assert_eq!(denial.code, "rule:userSettings");
                let part = policy.flow_perm(command);
                let Some(Reason::Sub { reasons, .. }) = &part.reason else { panic!("{part:?}") };
                assert_eq!(reasons[0].1.message, sentence);
            }
            assert!(!matches!(judged("cat notes.txt"), Verdict::Deny(_)), "{mode:?}");
        }
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[test]
    fn a_shell_write_a_link_carries_out_of_the_tree_names_where_it_lands() {
        let root = std::env::temp_dir().join(format!("shell-carried-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(root.join("proj")).unwrap();
        std::fs::create_dir_all(root.join("elsewhere")).unwrap();
        let root = crate::platform::canonicalize(&root).unwrap();
        crate::platform::symlink(root.join("elsewhere"), root.join("proj/out")).unwrap();
        let proj = root.join("proj");
        let policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], proj.clone(), vec![], true);
        let p = policy.flow_perm("echo hi > out/f.txt");
        assert_eq!(p.b, B::Ask);
        let sentence = format!(
            "{} resolves through a symlink to {}, which is outside the allowed working directories",
            proj.join("out").join("f.txt").display(),
            root.join("elsewhere").join("f.txt").display()
        );
        assert_eq!(p.message, sentence);
        assert!(matches!(&p.reason, Some(Reason::Safety { reason, approvable: false, .. }) if *reason == sentence), "{:?}", p.reason);
        let inside = policy.flow_perm("echo hi > here.txt");
        assert!(!inside.message.contains("resolves through a symlink"), "{}", inside.message);
        std::fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn a_hooks_allow_does_not_lift_a_shell_write_to_a_store_the_file_tools_refuse() {
        let cwd = std::env::temp_dir().join(format!("store-hook-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let mut policy = PermissionPolicy::new(Mode::Default, &["Bash".to_string()], &[], &[], cwd.clone(), vec![], true);
        let in_shell = |path: PathBuf| if cfg!(windows) { path.display().to_string().replace('\\', "/") } else { path.display().to_string() };
        let store = crate::config::config_dir().join("shell-snapshots/x.sh");
        let write = json!({ "command": format!("echo hi > {}", in_shell(store)) });
        assert!(matches!(policy.judge_at(&cwd, "Bash", &write), Verdict::Ask));
        assert_eq!(policy.hook_allow_floor(&cwd, "Bash", &write), Some(super::super::Decision::Ask));
        assert_eq!(policy.hook_allow_floor(&cwd, "Bash", &json!({ "command": "echo hi > out.txt" })), None);
        let bypass = PermissionPolicy::new(Mode::BypassPermissions, &[], &[], &[], cwd.clone(), vec![], true);
        assert!(matches!(bypass.judge_at(&cwd, "Bash", &write), Verdict::Allow(_)));
        let hybrid = json!({ "command": format!("echo x > {}", in_shell(crate::config::config_dir().join("state/hybrid-settings.json"))) });
        assert!(matches!(bypass.judge_at(&cwd, "Bash", &hybrid), Verdict::Allow(_)));
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn a_git_bash_drive_path_is_judged_as_the_windows_file_it_opens() {
        let cwd = std::env::temp_dir().join(format!("shell-drive-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let deny = [r"Read(C:\Users\me\secret)".to_string(), "Read(//d/vault/**)".to_string()];
        for mode in [Mode::Default, Mode::BypassPermissions, Mode::AcceptEdits] {
            let mut policy = PermissionPolicy::new(mode, &[], &deny, &[], cwd.clone(), vec![], true);
            for rule in &mut policy.deny {
                rule.source = "userSettings";
            }
            let by_rule = |verdict: Verdict| matches!(verdict, Verdict::Deny(denial) if denial.code == "rule:userSettings");
            for path in [r"C:\Users\me\secret", "C:/Users/me/secret", r"c:\users\ME\Secret", r"D:\vault\keys\a.pem", r"d:\Vault"] {
                let read = json!({ "file_path": path });
                assert!(matches!(policy.judge_at(&cwd, "Read", &read), Verdict::Deny(_)), "{path} in {mode:?}");
                assert_eq!(policy.rule_floor(&cwd, "Read", &read), Some(crate::permissions::Decision::Deny), "{path} in {mode:?}");
            }
            for command in [
                "cat /c/Users/me/secret",
                "cat /C/Users/me/secret",
                "cat /cygdrive/c/Users/me/secret",
                "cat C:/Users/me/secret",
                "wc -l < /c/Users/me/secret",
                "cat /d/vault/keys/a.pem",
            ] {
                assert!(by_rule(policy.judge_at(&cwd, "Bash", &json!({ "command": command }))), "{command} in {mode:?}");
            }
            assert!(!by_rule(policy.judge_at(&cwd, "Bash", &json!({ "command": "cat /c/Users/me/public" }))), "{mode:?}");
        }
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[cfg(windows)]
    #[test]
    fn removing_a_drive_root_is_critical_in_every_spelling() {
        let cwd = std::env::temp_dir().join(format!("rm-drive-{}", uuid::Uuid::new_v4()));
        std::fs::create_dir_all(&cwd).unwrap();
        let cwd = crate::platform::canonicalize(&cwd).unwrap();
        let policy = PermissionPolicy::new(Mode::BypassPermissions, &["Bash".to_string()], &[], &[], cwd.clone(), vec![], true);
        let safety = |command: &str| {
            let p = policy.flow_perm(command);
            assert_ne!(p.b, B::Allow, "{command}");
            assert!(!matches!(policy.judge_at(&cwd, "Bash", &json!({ "command": command })), Verdict::Allow(_)), "{command}");
            match perm::wi(&p.reason, &|r| matches!(r, Reason::Safety { .. })) {
                Some(Reason::Safety { reason, approvable: false, .. }) => reason.clone(),
                other => panic!("{command}: {other:?}"),
            }
        };
        for command in ["rm -rf /c/", "rm -rf /c", "rm -rf /cygdrive/c/", "rm -rf C:/", "rm -rf /c/Users", "rm -rf C:/Windows"] {
            let reason = safety(command);
            assert!(reason.starts_with("Dangerous rm operation on critical path"), "{command}: {reason}");
        }
        assert_eq!(safety(r"rm -rf '\'"), r"Dangerous rm operation on drive root: \");
        assert_eq!(safety("rm -rf C:build"), "Dangerous rm operation on a Windows path this check cannot place: C:build");
        std::fs::remove_dir_all(&cwd).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_circuit_breakers_ask_is_kept_for_the_block_limit() {
        let cwd = PathBuf::from("/fixture/project");
        for mode in [Mode::Auto, Mode::Plan] {
            let policy = PermissionPolicy::new(mode, &[], &[], &[], cwd.clone(), vec![], true);
            let kept = policy.circuit_breaker_ask("Bash", &json!({ "command": "rm -rf /" })).unwrap_or_else(|| panic!("{mode:?}"));
            assert_eq!(kept.reason_type, Some("safetyCheck"), "{mode:?}");
            assert!(kept.reason.as_deref().is_some_and(|reason| reason.starts_with("Dangerous rm operation")), "{mode:?}: {kept:?}");
            assert!(policy.circuit_breaker_ask("Bash", &json!({ "command": "make deploy" })).is_none(), "{mode:?}");
            assert!(policy.circuit_breaker_ask("Write", &json!({ "file_path": "/fixture/project/a" })).is_none(), "{mode:?}");
        }
    }
}
