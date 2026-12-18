use super::super::*;

impl App {
    const PLUGIN_INSTRUCTIONS_SEARCH: &str = concat!(
        "Project instructions cc-plugin-agents-md ",
        "\"claude-md\": CLAUDE.md only, loaded by the engine as today. ",
        "\"claude-md-or-agents-md\" (default): a project with no CLAUDE.md of its own gets its AGENTS.md files instead, loaded exactly where and how CLAUDE.md would be. ",
        "\"claude-md-and-agents-md\": AGENTS.md files are loaded beside CLAUDE.md (a file CLAUDE.md already imports or links to is not loaded twice). ",
        "\"managed-only\": the project's and your own instruction files are dropped; the organization's managed CLAUDE.md and memory stay.",
    );

    pub(in crate::tui) fn settings_rows(&self) -> Vec<panel::SettingRow> {
        let mut rows = self.setting_table();
        let grouped = super::grouped();
        if grouped {
            super::sort_rows(&mut rows);
            for row in rows.iter_mut() {
                if super::group_of(&row.id) == "Advanced" && super::moving_set(&row.id, &self.panel_user, &self.panel_global) {
                    row.desc = Some(match row.desc.take() {
                        Some(desc) => format!("{desc} \u{2192} settings.json"),
                        None => "\u{2192} settings.json".into(),
                    });
                }
            }
        }
        let (filter_empty, messaging) = self.panel.as_ref().map_or((true, false), |state| (state.filter.is_empty(), state.messaging));
        if super::sprout() && filter_empty {
            rows = super::collapse_messaging(rows, messaging);
        }
        rows
    }

    pub(super) fn setting_table(&self) -> Vec<panel::SettingRow> {
        use panel::RowKind;
        let user = &self.panel_user;
        let local = &self.panel_local;
        let global = &self.panel_global;
        let ub = |key: &str| user.get(key).and_then(Value::as_bool);
        let project = &self.panel_project;
        let lb = |key: &str| {
            [local, project, user].into_iter().find_map(|settings| settings.get(key).and_then(Value::as_bool))
        };
        let gb = |key: &str| global.get(key).and_then(Value::as_bool);
        let us = |key: &str| user.get(key).and_then(Value::as_str);
        let ls = |key: &str| local.get(key).and_then(Value::as_str);
        let output_style = ls("outputStyle")
            .or_else(|| self.panel_project.get("outputStyle").and_then(Value::as_str))
            .or_else(|| us("outputStyle"));
        let gs = |key: &str| global.get(key).and_then(Value::as_str);

        let mut rows: Vec<panel::SettingRow> = Vec::new();

        fn boolean(id: &'static str, label: impl Into<String>, value: bool) -> panel::SettingRow {
            panel::SettingRow {
                id: id.into(),
                label: label.into(),
                search: None,
                extra: Vec::new(),
                value: if value { "on".into() } else { "off".into() },
                desc: None,
                disabled: false,
                kind: RowKind::Bool(value),
                dialog: None,
            }
        }
        fn noticed(mut row: panel::SettingRow, notice: Option<String>) -> panel::SettingRow {
            if let Some(notice) = notice {
                row.desc = Some(format!("{} {notice}", super::WARNING));
            }
            row
        }
        let notice = |key: &str| super::override_notice(key, "userSettings", None);
        let local_notice = |key: &str| super::override_notice(key, "localSettings", None);

        fn enumerated(
            id: &'static str,
            label: impl Into<String>,
            ids: &[&str],
            labels: &[&str],
            current: Option<&str>,
            fallback: &str,
        ) -> panel::SettingRow {
            let ids: Vec<String> = ids.iter().map(|value| (*value).to_string()).collect();
            let labels: Vec<String> = labels.iter().map(|value| (*value).to_string()).collect();
            let index = current
                .and_then(|current| ids.iter().position(|id| id == current))
                .or_else(|| ids.iter().position(|id| id == fallback))
                .unwrap_or(0);
            panel::SettingRow {
                id: id.into(),
                label: label.into(),
                search: None,
                extra: Vec::new(),
                value: labels
                    .get(index)
                    .cloned()
                    .unwrap_or_else(|| fallback.to_string()),
                desc: None,
                disabled: false,
                kind: RowKind::Select { ids, labels, index },
                dialog: None,
            }
        }

        fn with_extra(mut row: panel::SettingRow, extra: &[&str]) -> panel::SettingRow {
            row.extra = extra.iter().map(|value| (*value).to_string()).collect();
            row
        }

        fn link(id: &'static str, label: impl Into<String>, value: impl Into<String>) -> panel::SettingRow {
            panel::SettingRow {
                id: id.into(),
                label: label.into(),
                search: None,
                extra: Vec::new(),
                value: value.into(),
                desc: None,
                disabled: false,
                kind: RowKind::Link,
                dialog: None,
            }
        }

        let auto_compact = {
            let sources = config::settings_sources();
            if !sources.is_empty() {
                let aliases = std::path::absolute(self.cwd.join(".claude").join("settings.json")).ok()
                    == std::path::absolute(config::config_dir().join("settings.json")).ok();
                crate::compact::auto_enabled_in(&sources, aliases, gb("autoCompactEnabled"))
            } else {
                lb("autoCompactEnabled").or_else(|| gb("autoCompactEnabled")).unwrap_or(true)
            }
        };
        rows.push(noticed(
            boolean("autoCompact", "Auto-compact", auto_compact),
            notice("autoCompactEnabled"),
        ));
        if let Some(row) = self.compact_window_row() {
            rows.push(row);
        }
        if !super::set_elsewhere("idleCompaction") {
            rows.push(boolean("idleCompaction", "Idle compaction", ub("idleCompaction").unwrap_or(true)));
        }
        if !super::set_elsewhere("autoContinueAtUsageLimit") {
            rows.push(boolean(
                "autoContinueAtUsageLimit",
                "Continue automatically at usage limit",
                ub("autoContinueAtUsageLimit").unwrap_or(true),
            ));
        }
        if let Some((value, _, lock)) = unattended_consent::row() {
            let mut row = with_extra(
                link("unattendedServing", unattended_consent::LABEL, value),
                &[unattended_consent::NOT_ALLOWED, unattended_consent::ALLOWED],
            );
            if let Some(reason) = lock {
                row.desc = Some(reason.to_string());
                row.disabled = true;
            }
            rows.push(row);
        }
        rows.push(with_extra(
            link(
                "switchModelsOnFlag",
                "Switch models when a message is flagged",
                if ub("switchModelsOnFlag") == Some(false) {
                    "Ask each time"
                } else {
                    "Switch automatically"
                },
            ),
            &["Switch automatically", "Ask each time"],
        ));
        rows.push(noticed(
            boolean("tips", "Show tips", lb("spinnerTipsEnabled").unwrap_or(true)),
            local_notice("spinnerTipsEnabled"),
        ));
        if feedback_drafts_row_enabled() {
            let current = feedback_drafts_value(local, project, user);
            rows.push(enumerated(
                "feedbackDrafts",
                "Claude-drafted feedback",
                &["notify", "quiet", "off"],
                &["notify", "quiet", "off"],
                Some(current),
                "notify",
            ));
        }
        rows.push(noticed(
            boolean("reduceMotion", "Reduce motion", lb("prefersReducedMotion").unwrap_or(false)),
            local_notice("prefersReducedMotion"),
        ));
        {
            let mut row = boolean("thinking", "Thinking mode", crate::thinking::enabled(&self.model));
            let warned = self.panel.as_ref().is_some_and(|state| state.thinking_warning);
            let lock = crate::thinking::always_on_reason(&self.model);
            let parts: Vec<String> = [
                warned.then(|| format!("{} {}", super::WARNING, super::THINKING_WARNING)),
                lock.clone(),
            ]
            .into_iter()
            .flatten()
            .collect();
            if !parts.is_empty() {
                row.desc = Some(parts.join(" "));
            }
            row.disabled = lock.is_some();
            rows.push(row);
        }
        if let Some((label, on)) = fast_mode_ui::config_row() {
            rows.push(boolean("fast", label, on));
        }
        // The suggestion line's row only exists once its rollout flag is
        // fetched, which the first launch caches.
        if matches!(
            config::growthbook_feature("tengu_chomp_inflection"),
            Some(Value::Bool(true))
        ) {
            rows.push(boolean(
                "promptSuggestionEnabled",
                "Prompt suggestions",
                ub("promptSuggestionEnabled").unwrap_or(true),
            ));
        }
        rows.push(boolean(
            "recap",
            "Session recap",
            self.away.setting,
        ));
        if !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_FILE_CHECKPOINTING") {
            rows.push(noticed(
                boolean("checkpoints", "Rewind code (checkpoints)", ub("fileCheckpointingEnabled").unwrap_or(true)),
                notice("fileCheckpointingEnabled"),
            ));
        }
        let workflow_rows = crate::tools::workflows_can_be_on()
            && workflow_rows_shown(&config::setting_by_source("disableWorkflows"), notice("enableWorkflows").is_some());
        if workflow_rows {
            rows.push(boolean(
                "workflows",
                "Dynamic workflows",
                if ub("disableWorkflows") == Some(true) {
                    false
                } else {
                    ub("enableWorkflows").unwrap_or(crate::tools::workflows_launch().1)
                },
            ));
            rows.push(noticed(
                boolean("workflowKeywordTriggerEnabled", "Ultracode keyword trigger", ub("workflowKeywordTriggerEnabled").unwrap_or(true)),
                notice("workflowKeywordTriggerEnabled"),
            ));
        }
        let subscription = crate::oauth::load().and_then(|stored| stored.subscription_type);
        let pro = subscription.as_deref() == Some("pro");
        let size_row = (workflow_rows || crate::tools::workflows_enabled())
            .then(|| workflow_size_row(&config::setting_by_source("workflowSizeGuideline"), gs("workflowSizeGuideline"), if pro { "small" } else { "medium" }))
            .flatten();
        if let Some((ids, labels, index)) = size_row {
            rows.push(panel::SettingRow {
                id: "workflowSizeGuideline".into(),
                label: "Dynamic workflow size".into(),
                search: None,
                extra: Vec::new(),
                value: labels[index].clone(),
                desc: None,
                disabled: false,
                kind: RowKind::Select { ids, labels, index },
                dialog: None,
            });
        }
        if crate::oauth::load().is_some() {
            rows.push(boolean(
                "artifacts",
                "Artifacts",
                ub("enableArtifact") != Some(false) && ub("disableArtifact") != Some(true),
            ));
        }
        rows.push(noticed(
            boolean("verbose", super::wording("Verbose output", "Verbose"), self.runtime_verbose),
            notice("verbose"),
        ));
        rows.push(noticed(
            boolean("progressBar", "Terminal progress bar", ub("terminalProgressBarEnabled").unwrap_or(true)),
            notice("terminalProgressBarEnabled"),
        ));
        if crate::sleep_inhibitor::offers_setting() {
            let key = crate::sleep_inhibitor::SETTING;
            rows.push(noticed(
                boolean(key, "Keep computer awake while Claude works (plugged in)", ub(key).unwrap_or(true)),
                notice(key),
            ));
        }
        if show_status_in_terminal_tab_gate(config::growthbook_feature("tengu_terminal_sidebar").as_ref()) {
            rows.push(boolean(
                "showStatusInTerminalTab",
                "Show status in terminal tab",
                gb("showStatusInTerminalTab").unwrap_or(false),
            ));
        }
        rows.push(noticed(
            boolean("turnDuration", "Show turn duration", ub("showTurnDuration").unwrap_or(true)),
            notice("showTurnDuration"),
        ));
        if precompute_compaction_gate(config::growthbook_feature("tengu_sepia_moth").as_ref()) {
            rows.push(noticed(
                boolean(
                    "precomputeCompactionEnabled",
                    "Precompute compaction",
                    lb("precomputeCompactionEnabled").unwrap_or(true),
                ),
                notice("precomputeCompactionEnabled"),
            ));
        }
        if matches!(
            config::growthbook_feature("tengu_silk_hinge"),
            Some(Value::Bool(true))
        ) {
            rows.push(boolean(
                "timestamps",
                "Show message timestamps",
                self.show_message_timestamps,
            ));
        }
        rows.push(with_extra(
            link("timeFormat", "Time format", us("timeFormat").unwrap_or("auto")),
            &["auto", "12-hour", "24-hour", "24-hour-utc"],
        ));
        {
            const MODES: [&str; 5] = ["default", "plan", "acceptEdits", "auto", "dontAsk"];
            const TITLES: [&str; 5] = ["Manual", "Plan", "Accept edits", "Auto", "Don't Ask"];
            let saved = user.pointer("/permissions/defaultMode").and_then(Value::as_str);
            let launch = crate::classifier_rules::resolve_launch_mode(None, None, false, None);
            let fallback = if launch.auto_default_allowed && crate::model::supports_auto_mode(&self.model) { "auto" } else { "default" };
            let current = saved.filter(|mode| MODES.contains(mode)).unwrap_or(fallback);
            let labels: Vec<&str> = TITLES.to_vec();
            let mut row = enumerated("permissionMode", "Default permission mode", &MODES, &labels, Some(current), "default");
            if saved.is_none() {
                if let RowKind::Select { labels, index, .. } = &mut row.kind {
                    labels[*index] = format!("{} (default)", labels[*index]);
                    row.value = labels[*index].clone();
                }
            }
            let override_mode = super::override_notice("permissions", "userSettings", Some("defaultMode"));
            rows.push(noticed(row, override_mode));
        }
        rows.push(enumerated(
            "worktreeBaseRef",
            "Worktree base ref",
            &["fresh", "head"],
            &["fresh", "head"],
            user.pointer("/worktree/baseRef").and_then(Value::as_str),
            "fresh",
        ));
        rows.push(boolean(
            "useAutoModeDuringPlan",
            "Use auto mode during plan",
            ub("useAutoModeDuringPlan").unwrap_or(true),
        ));
        rows.push(boolean(
            "gitignore",
            "Respect .gitignore in file picker",
            gb("respectGitignore").unwrap_or(true),
        ));
        rows.push(boolean(
            "copyFullResponse",
            "Skip the /copy picker",
            gb("copyFullResponse").unwrap_or(false),
        ));
        // Mouse selection and the transcript's follow mode exist only in the
        // fullscreen renderer, and so do their rows.
        if self.fullscreen {
            rows.push(boolean(
                "copyOnSelect",
                "Copy on select",
                gb("copyOnSelect").unwrap_or(true),
            ));
            rows.push(noticed(
                boolean("autoScroll", super::wording("Auto-scroll", "Auto-scroll output"), ub("autoScrollEnabled").unwrap_or(true)),
                notice("autoScrollEnabled"),
            ));
        }
        let left_arrow = gb("leftArrowOpensAgents").unwrap_or(true);
        let agents_default = gb("defaultToAgentsView").unwrap_or(false);
        if super::grouped() {
            rows.push(link("agentsView", "Agents view", if left_arrow || agents_default { "on" } else { "off" }));
        } else {
            rows.push(boolean("defaultToAgentsView", "Open agents view by default", agents_default));
            rows.push(boolean("leftArrowOpensAgents", "\u{2190} opens agents", left_arrow));
        }
        let us = |key: &str| user.get(key).and_then(Value::as_str);
        let updater_off = super::updater_off(global);
        match &updater_off {
            Some(reason) => rows.push(link("autoUpdatesChannel", "Auto-update channel", format!("disabled ({})", reason.text()))),
            None => {
                let channel = match us("autoUpdatesChannel") {
                    Some("rc") => "slow",
                    Some(channel) => channel,
                    None => "latest",
                };
                let mut row = noticed(link("autoUpdatesChannel", "Auto-update channel", channel), notice("autoUpdatesChannel"));
                if channel != "latest" {
                    row.kind = panel::RowKind::LinkQuiet;
                }
                rows.push(row);
            }
        }
        let mut theme = link("theme", "Theme", theme_editor::label_for(&self.theme_name));
        theme.search = Some("dark light");
        rows.push(noticed(theme, notice("theme")));
        let channel = us("preferredNotifChannel").unwrap_or("auto");
        if super::grouped() {
            rows.push(noticed(
                link("notifChannel", "Notifications", super::channel_short(channel)),
                notice("preferredNotifChannel"),
            ));
        } else {
            let labels: Vec<&str> = super::CHANNELS.iter().map(|id| super::channel_label(id)).collect();
            rows.push(noticed(
                enumerated("notifChannel", "Local notifications", &super::CHANNELS, &labels, Some(channel), "auto"),
                notice("preferredNotifChannel"),
            ));
            if super::push_toggles() {
                let pushed = |key: &str| ub(key).or_else(|| gb(key)).unwrap_or(false);
                if super::input_needed_push() {
                    rows.push(noticed(
                        boolean("inputNeededNotifEnabled", "Push when actions required", pushed("inputNeededNotifEnabled")),
                        notice("inputNeededNotifEnabled"),
                    ));
                }
                rows.push(noticed(
                    boolean("agentPushNotifEnabled", "Push when Claude decides", pushed("agentPushNotifEnabled")),
                    notice("agentPushNotifEnabled"),
                ));
            }
        }
        rows.push(noticed(
            link("outputStyle", "Output style", crate::output_style::config_label(output_style.unwrap_or("default"))),
            local_notice("outputStyle"),
        ));
        if crate::tools::brief::entitled() {
            let current = default_view_value(local, project, user);
            rows.push(enumerated(
                "defaultView",
                "Default view",
                &["transcript", "chat", "default"],
                &["transcript", "chat", "default"],
                Some(current),
                "default",
            ));
        }
        rows.push(noticed(
            link("language", "Language", us("language").unwrap_or("Default (English)")),
            notice("language"),
        ));
        rows.push(enumerated(
            "editor",
            "Editor mode",
            &["normal", "vim"],
            &["normal", "vim"],
            match us("editorMode") {
                Some("emacs") | None => Some("normal"),
                other => other,
            },
            "normal",
        ));
        if !super::set_elsewhere("askUserQuestionTimeout") {
            rows.push(enumerated(
                "askUserQuestionTimeout",
                "Question auto-continue timeout",
                &["never", "60s", "5m", "10m"],
                &["never", "60s", "5m", "10m"],
                us("askUserQuestionTimeout"),
                "never",
            ));
        }
        rows.push(boolean(
            "externalEditorContext",
            super::wording("Show last response in external editor", "Show responses in IDE"),
            gb("externalEditorContext").unwrap_or(false),
        ));
        rows.push(boolean(
            "prStatus",
            super::wording("Show PR status footer", "Show PR status"),
            gb("prStatusFooterEnabled").unwrap_or(true),
        ));
        let mut model = link(
            "model",
            "Model",
            match self.model_choice.as_deref() {
                Some(model) => model.to_string(),
                None => "Default (recommended)".to_string(),
            },
        );
        model.search = Some("effort");
        rows.push(model);
        if let Some(current) = diff_tool_row_value(crate::ide::connected().is_some(), gs("diffTool")) {
            rows.push(enumerated(
                "diffTool",
                "Diff tool",
                &["terminal", "auto"],
                &["terminal", "auto"],
                Some(current),
                "auto",
            ));
        }
        if crate::ide::supported_terminal() {
            rows.push(boolean(
                "autoInstallIdeExtension",
                "Auto-install IDE extension",
                gb("autoInstallIdeExtension").unwrap_or(true),
            ));
        } else {
            rows.push(boolean(
                "autoConnectIde",
                "Auto-connect to IDE (external terminal)",
                gb("autoConnectIde").unwrap_or(false),
            ));
        }
        if let Some(mode) = crate::mcp::policy::computer_use::config_mode(global, subscription.as_deref()) {
            rows.push(link("computerUseMode", "How Claude uses the apps you allow", mode));
        }
        rows.push(boolean(
            "chrome",
            super::wording("Claude in Chrome enabled by default", "Claude in Chrome"),
            gb("claudeInChromeDefaultEnabled").unwrap_or(false),
        ));
        if crate::teams::enabled() {
            let label = match crate::teams::mode_override() {
                Some(mode) => format!("Teammate mode [overridden: {mode}]"),
                None => "Teammate mode".to_string(),
            };
            let modes = ["auto", "tmux", "iterm2", "in-process"];
            rows.push(enumerated("teammateMode", label, &modes, &modes, us("teammateMode"), crate::teams::DEFAULT_MODE));
        }
        let remote_control_off = config::remote_control_off_in_settings();
        if remote_control_off || crate::cloud::remote_control_command_listed() {
            let current = match rc_autostart::explicit_value(&self.cwd) {
                Some(true) => "true",
                Some(false) => "false",
                None => "default",
            };
            let options = ["true", "false", "default"];
            let mut row = enumerated("remoteControl", "Enable Remote Control for all sessions", &options, &options, Some(current), "default");
            let lock = if remote_control_off {
                Some(crate::cloud::RC_SETTINGS_DISABLED.to_string())
            } else {
                crate::cloud::remote_control_policy_lock()
            };
            if let Some(reason) = lock {
                row.value = "disabled".into();
                row.desc = Some(reason);
                row.disabled = true;
            }
            rows.push(row);
        }
        if !super::set_elsewhere("dialogExpiry") {
            rows.push(enumerated(
                "dialogExpiry",
                "Dialog expiry",
                &["default", "60s", "5m", "10m", "never"],
                &["default", "60s", "5m", "10m", "never"],
                us("dialogExpiry"),
                "default",
            ));
        }
        let cross_session = crate::tools::session::cross_session_messaging();
        if cross_session && !super::set_elsewhere("crossSessionInbound") {
            rows.push(with_extra(
                link(
                    "crossSessionInbound",
                    "Messages from your other sessions",
                    us("crossSessionInbound").unwrap_or("default"),
                ),
                &["default", "accept", "hold", "refuse"],
            ));
        }
        let always_deliver = always_deliver_row_spec(
            cross_session,
            crate::peer::inbound::always_deliver_applies(),
            crate::peer::inbound::configured_setting(),
            crate::peer::inbound::always_paused(),
            crate::peer::inbound::always_deliver(),
            crate::peer::inbound::session_class(),
        );
        if let Some((value, _, _)) = &always_deliver {
            rows.push(with_extra(
                link("alwaysDeliverInSession", "Always deliver in this session", value.clone()),
                &ALWAYS_DELIVER_LABELS,
            ));
        }
        let remote_receipts = remote_message_receipts_row_spec(
            cross_session,
            matches!(config::growthbook_feature("tengu_toasty_phoenix"), Some(Value::Bool(true))),
            &config::setting_by_source("remoteMessageReceipts"),
        );
        if let Some((value, receipts_notice)) = &remote_receipts {
            rows.push(noticed(
                with_extra(
                    link(
                        "remoteMessageReceipts",
                        "Delivery notices to and from cloud and Remote Control sessions",
                        value.clone(),
                    ),
                    &REMOTE_RECEIPTS_OPTIONS,
                ),
                receipts_notice.clone(),
            ));
        }
        let external_includes = config::external_includes(&self.cwd, self.rt.bare);
        if !external_includes.is_empty() {
            let approved = global
                .get("projects")
                .and_then(|projects| projects.get(config::project_config_key(&self.cwd)))
                .and_then(|project| project.get("hasClaudeMdExternalIncludesApproved"))
                .and_then(Value::as_bool)
                == Some(true);
            rows.push(link(
                "showExternalIncludesDialog",
                super::wording("External CLAUDE.md includes", "External CLAUDE.md files"),
                if approved { "on" } else { "off" },
            ));
        }
        if let Ok(key) = std::env::var("ANTHROPIC_API_KEY") {
            if !key.is_empty() {
                let fingerprint = config::key_fingerprint(&key);
                let approved = global
                    .pointer("/customApiKeyResponses/approved")
                    .and_then(Value::as_array)
                    .is_some_and(|list| list.iter().any(|value| value.as_str() == Some(&fingerprint)));
                let mut row = boolean("apiKey", format!("Use custom API key ({fingerprint:.19})"), approved);
                row.search = Some("Use custom API key");
                rows.push(row);
            }
        }
        if config::enabled_builtin_plugins().contains(&"cc-plugin-agents-md@builtin") {
            let value = user
                .pointer("/pluginConfigs/cc-plugin-agents-md@builtin/options/instructionFiles")
                .and_then(Value::as_str)
                .unwrap_or("claude-md-or-agents-md");
            let mut row = link(
                "pluginInstructionFiles",
                "Project instructions · cc-plugin-agents-md",
                value,
            );
            row.search = Some(Self::PLUGIN_INSTRUCTIONS_SEARCH);
            rows.push(row);
        }

        // Link rows whose Enter opens a picker instead of stepping in place.
        use panel::{Choice, DialogSpec};
        let choice = |id: &str, label: &str, desc: Option<&str>| Choice {
            id: id.to_string(),
            label: label.to_string(),
            desc: desc.map(str::to_string),
            accent: None,
        };
        let indexed = |ids: &[&str], current: Option<&str>| {
            current
                .and_then(|value| ids.iter().position(|id| *id == value))
                .unwrap_or(0)
        };
        let style_ids = ["default", "Proactive", "Concise", "Explanatory", "Learning"];
        let style_labels = ["Default", "Proactive", "Concise", "Explanatory", "Learning"];
        let style_descs = [
            "Claude completes coding tasks efficiently and provides concise responses",
            "Claude executes immediately, minimizes interruptions, and prefers action over planning",
            "Claude responds tersely, leading with results and skipping preamble and narration",
            "Claude explains its implementation choices and codebase patterns",
            "Claude pauses and asks you to write small pieces of code for hands-on practice",
        ];
        let custom_styles = if self.rt.bare { Vec::new() } else { crate::output_style::discover(&self.cwd) };
        let mut style_choices: Vec<Choice> = style_ids.iter().enumerate().map(|(index, id)| {
            let desc = custom_styles.iter().find(|style| style.name == *id)
                .map(|style| style.description.as_str()).unwrap_or(style_descs[index]);
            choice(id, style_labels[index], Some(desc))
        }).collect();
        style_choices.extend(custom_styles.iter().filter(|style| !style_ids.contains(&style.name.as_str()))
            .map(|style| choice(&style.name, &style.name, Some(&style.description))));
        let style_current = output_style.and_then(|value| style_choices.iter().position(|item| item.id == value)).unwrap_or(0);
        let default_model = agent::default_model();
        let default_display = crate::prompt::model_display_name(&default_model);
        let default_family = if default_model.ends_with("[1m]") && ["opus", "sonnet"].iter().any(|alias| agent::family_default(alias).as_deref() == Some(default_model.as_str())) {
            default_display.as_str()
        } else {
            default_display.split(" (").next().unwrap_or(&default_display)
        };
        // A saved user setting can be superseded by an organization default.
        let model_choice = self.model_choice.as_deref().filter(|value| !value.is_empty());
        let model_rows = crate::model::picker_rows(default_family, &default_model, model_choice);
        let selected_model = model_choice.unwrap_or_default();
        let model_current = model_rows
            .iter()
            .position(|row| row.value == selected_model)
            .or_else(|| model_rows.iter().position(|row| !row.value.is_empty() && crate::model::same_model(selected_model, &row.value)))
            .unwrap_or(0);
        let model_targets: Vec<String> = model_rows
            .iter()
            .map(|row| {
                if row.value.is_empty() {
                    default_model.clone()
                } else {
                    crate::model::picker_model(&row.value)
                }
            })
            .collect();
        let effort_level = picker_effort(
            model_targets.get(model_current).map(String::as_str).unwrap_or(&default_model),
            self.effort.as_deref(),
            user,
        );
        let theme_choices = theme_editor::choices(&crate::theme_custom::themes(), false);
        let theme_current = theme_choices
            .iter()
            .position(|choice| choice.id == self.theme_name)
            .unwrap_or(1);
        let plugin_instructions = user
            .pointer("/pluginConfigs/cc-plugin-agents-md@builtin/options/instructionFiles")
            .and_then(Value::as_str)
            .unwrap_or("claude-md-or-agents-md")
            .to_string();
        for row in rows.iter_mut() {
            row.dialog = match row.id.as_ref() {
                "switchModelsOnFlag" => {
                    let automatic = ub("switchModelsOnFlag") != Some(false);
                    Some(DialogSpec::Pick {
                        title: "Switch models when a message is flagged".into(),
                        desc: None,
                        body: Vec::new(),
                        choices: vec![
                            choice("true", "Switch automatically", None),
                            choice("false", "Ask each time", None),
                        ],
                        current: usize::from(!automatic),
                        footer: true,
                    })
                }
                "computerUseMode" => Some(DialogSpec::Pick {
                    title: row.label.clone(),
                    desc: None,
                    body: Vec::new(),
                    choices: vec![
                        choice("background", "Background", None),
                        choice("full_control", "Full control", None),
                    ],
                    current: usize::from(row.value == "Full control"),
                    footer: true,
                }),
                "timeFormat" => {
                    const FORMATS: [&str; 4] = ["auto", "12-hour", "24-hour", "24-hour-utc"];
                    Some(DialogSpec::Pick {
                        title: "Time format".into(),
                        desc: None,
                        body: Vec::new(),
                        choices: FORMATS.iter().map(|id| choice(id, id, None)).collect(),
                        current: FORMATS
                            .iter()
                            .position(|id| *id == us("timeFormat").unwrap_or("auto"))
                            .unwrap_or(usize::MAX),
                        footer: true,
                    })
                }
                "unattendedServing" => {
                    const ANSWERS: [(&str, &str); 2] =
                        [("declined", unattended_consent::NOT_ALLOWED), ("accepted", unattended_consent::ALLOWED)];
                    Some(DialogSpec::Pick {
                        title: unattended_consent::LABEL.into(),
                        desc: None,
                        body: Vec::new(),
                        choices: ANSWERS.iter().map(|(id, label)| choice(id, label, None)).collect(),
                        current: unattended_consent::row().map_or(0, |(_, index, _)| index),
                        footer: true,
                    })
                }
                "crossSessionInbound" => {
                    const MODES: [&str; 4] = ["default", "accept", "hold", "refuse"];
                    Some(DialogSpec::Pick {
                        title: "Messages from your other sessions".into(),
                        desc: Some("With accept, messages from any sender reach Claude without your review, also in sessions that run commands without asking.".into()),
                        body: Vec::new(),
                        choices: MODES.iter().map(|id| choice(id, id, None)).collect(),
                        current: indexed(&MODES, us("crossSessionInbound")),
                        footer: true,
                    })
                }
                "alwaysDeliverInSession" => always_deliver.as_ref().map(|(_, desc, current)| DialogSpec::Pick {
                    title: "Always deliver in this session".into(),
                    desc: Some(desc.clone()),
                    body: Vec::new(),
                    choices: ALWAYS_DELIVER_IDS
                        .iter()
                        .zip(ALWAYS_DELIVER_LABELS.iter())
                        .map(|(id, label)| choice(id, label, None))
                        .collect(),
                    current: *current,
                    footer: true,
                }),
                "remoteMessageReceipts" => remote_receipts.as_ref().map(|(value, _)| DialogSpec::Pick {
                    title: "Delivery notices to and from cloud and Remote Control sessions".into(),
                    desc: None,
                    body: Vec::new(),
                    choices: REMOTE_RECEIPTS_OPTIONS.iter().map(|id| choice(id, id, None)).collect(),
                    current: indexed(&REMOTE_RECEIPTS_OPTIONS, Some(value.as_str())),
                    footer: true,
                }),
                "showExternalIncludesDialog" => Some(DialogSpec::Pick {
                    title: "Allow external CLAUDE.md file imports?".into(),
                    desc: None,
                    body: external_includes_body(&external_includes),
                    choices: vec![
                        choice("false", "No, disable external imports", None),
                        choice("true", "Yes, allow external imports", None),
                    ],
                    current: usize::MAX,
                    footer: true,
                }),
                "autoCompactWindow" => self.compact_window_picker(),
                "outputStyle" => Some(DialogSpec::Style {
                    title: "Output style".into(),
                    desc: "This changes how Claude Code communicates with you".into(),
                    choices: style_choices.clone(),
                    current: style_current,
                }),
                "language" => Some(DialogSpec::Language {
                    title: "Language".into(),
                    placeholder: "e.g., Japanese, \u{65e5}\u{672c}\u{8a9e}, Espa\u{f1}ol\u{2026}".into(),
                    hint: "Leave empty for default (English)".into(),
                }),
                "autoUpdatesChannel" if updater_off.is_none() => Some(DialogSpec::Pick {
                    title: "Switch to stable channel".into(),
                    desc: None,
                    body: vec![
                        (
                            format!("The stable channel may be older than the version you're running ({}).", crate::config::VERSION),
                            false,
                        ),
                        ("Which version do you want?".into(), false),
                    ],
                    choices: vec![
                        choice("downgrade", "Use the stable version, even if older", None),
                        choice("stay", &format!("Stay on {} until stable catches up", crate::config::VERSION), None),
                    ],
                    // Neither option is the saved value, so no check mark.
                    current: usize::MAX,
                    footer: false,
                }),
                // `EnableAutoUpdates`: the config turned the updater off, so it
                // offers both channels; an environment variable or a
                // development build only explains itself.
                "autoUpdatesChannel" => match &updater_off {
                    Some(super::UpdaterOff::Config) => Some(DialogSpec::Pick {
                        title: "Enable auto-updates".into(),
                        desc: None,
                        body: Vec::new(),
                        choices: vec![
                            choice("latest", "Enable with latest channel", None),
                            choice("stable", "Enable with stable channel", None),
                        ],
                        current: usize::MAX,
                        footer: true,
                    }),
                    Some(super::UpdaterOff::Env(var)) => Some(DialogSpec::Info {
                        title: "Enable auto-updates".into(),
                        body: "Auto-updates are set by an environment variable and can't be changed here.".into(),
                        note: format!("Unset {var} to re-enable auto-updates."),
                    }),
                    None => None,
                },
                "notifChannel" if super::grouped() => Some(DialogSpec::Form {
                    title: "Notifications".into(),
                    rows: self.notification_fields(),
                }),
                "agentsView" => Some(DialogSpec::Form { title: "Agents view".into(), rows: self.agents_view_fields() }),
                "theme" => Some(DialogSpec::Theme {
                    choices: theme_choices.clone(),
                    current: theme_current,
                    help: theme_editor::safe_mode_help(&self.theme_name, false),
                }),
                "model" => Some(DialogSpec::Model {
                    title: "Select model".into(),
                    desc: "Switch between Claude models. Your pick becomes the default for new sessions. For other/previous model names, specify with --model.".into(),
                    choices: model_rows
                        .iter()
                        .map(|row| Choice {
                            id: row.value.clone(),
                            label: row.label.clone(),
                            desc: Some(row.desc.clone()),
                            accent: Some("Fable 5.2".to_string()),
                        })
                        .collect(),
                    current: model_current,
                    effort: effort_level.clone(),
                    models: model_targets.clone(),
                    disabled: model_rows.iter().map(|row| row.disabled).collect(),
                    overflow: model_rows.iter().map(|row| row.overflow).collect(),
                }),
                "pluginInstructionFiles" => {
                    const OPTIONS: [&str; 4] = [
                        "claude-md",
                        "claude-md-or-agents-md",
                        "claude-md-and-agents-md",
                        "managed-only",
                    ];
                    Some(DialogSpec::Pick {
                        title: "Project instructions".into(),
                        desc: Some(concat!(
                            "\"claude-md\": CLAUDE.md only, loaded by the engine as today. ",
                            "\"claude-md-or-agents-md\" (default): a project with no CLAUDE.md of its own gets its AGENTS.md files instead, loaded exactly where and how CLAUDE.md would be. ",
                            "\"claude-md-and-agents-md\": AGENTS.md files are loaded beside CLAUDE.md (a file CLAUDE.md already imports or links to is not loaded twice). ",
                            "\"managed-only\": the project's and your own instruction files are dropped; the organization's managed CLAUDE.md and memory stay. · cc-plugin-agents-md"
                        ).into()),
                        body: Vec::new(),
                        choices: OPTIONS.iter().map(|id| choice(id, id, None)).collect(),
                        current: indexed(&OPTIONS, Some(&plugin_instructions)),
                        footer: true,
                    })
                }
                _ => None,
            };
        }
        rows.extend(plugin_option_rows::setting_rows(&self.cwd));
        rows
    }

    pub(super) fn compact_window(&self) -> Option<CompactWindow> {
        Self::compact_window_for(&self.model)
    }

    pub(super) fn compact_window_for(model: &str) -> Option<CompactWindow> {
        use crate::autocompact_command as autocompact;
        if crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") || !config::setting_source_enabled("userSettings") {
            return None;
        }
        const STEP: u64 = 100_000;
        let resolved = autocompact::resolve(model);
        let chosen = resolved.source.chosen().then_some(resolved.configured);
        let stops = autocompact::model_max(model).max(chosen.unwrap_or(0)).min(10_000_000).div_ceil(STEP);
        let mut sizes: Vec<u64> = chosen.into_iter().chain((1..=stops).map(|stop| stop * STEP)).collect();
        sizes.sort_unstable();
        sizes.dedup_by(|a, b| crate::localcmd::window_size(*a) == crate::localcmd::window_size(*b));
        let auto_label = match autocompact::lowered_default(model) {
            Some(window) if crate::compact::auto_enabled() => format!("auto ({} tokens)", crate::localcmd::window_size(window.window)),
            _ => "auto".to_string(),
        };
        let mut options = vec![("auto".to_string(), auto_label)];
        options.extend(sizes.iter().map(|size| (size.to_string(), format!("{} tokens", crate::localcmd::window_size(*size)))));
        let key = crate::model::canonical(model);
        let source = config::settings_sources().into_iter().rev().find_map(|(source, settings)| {
            let per_model = settings
                .get("modelSettings")
                .and_then(Value::as_object)
                .is_some_and(|models| {
                    models.iter().any(|(name, value)| crate::model::canonical(name) == key && value.get("autoCompactWindow").is_some())
                });
            (per_model || settings.get("autoCompactWindow").is_some()).then_some(source)
        });
        let lock = if resolved.source == autocompact::Source::Env {
            Some("Set by CLAUDE_CODE_AUTO_COMPACT_WINDOW. Unset it to change this setting here.")
        } else if source.as_deref() == Some("policySettings") {
            Some("Your organization manages this setting")
        } else {
            None
        };
        let notice = match (&lock, source.as_deref(), chosen) {
            (Some(_), _, _) => None,
            (None, Some(source), _) if source != "userSettings" => Some(format!("{} override what you save here", super::source_name(source))),
            (None, _, Some(tokens)) if crate::localcmd::window_size(tokens) != crate::localcmd::window_size(resolved.window) => {
                Some(format!("Capped to {} tokens by the model", crate::localcmd::window_size(resolved.window)))
            }
            _ => None,
        };
        Some(CompactWindow {
            current: chosen.map_or_else(|| "auto".to_string(), |tokens| tokens.to_string()),
            options,
            lock,
            notice,
            model: crate::prompt::model_display_name(model),
        })
    }

    fn compact_window_row(&self) -> Option<panel::SettingRow> {
        let window = self.compact_window()?;
        let shown = window.label(&window.current);
        let mut row = panel::SettingRow {
            id: "autoCompactWindow".into(),
            label: "Auto-compact window".into(),
            search: Some("autocompact context size"),
            extra: window.options.iter().map(|(id, _)| id.clone()).collect(),
            value: shown,
            desc: window.notice.as_ref().map(|notice| format!("{} {notice}", super::WARNING)),
            disabled: false,
            kind: panel::RowKind::Link,
            dialog: None,
        };
        if let Some(reason) = window.lock {
            row.kind = panel::RowKind::LinkQuiet;
            row.disabled = true;
            row.desc = Some(reason.to_string());
        }
        Some(row)
    }

    fn compact_window_picker(&self) -> Option<panel::DialogSpec> {
        let window = self.compact_window()?;
        let off = if crate::compact::auto_enabled() { "" } else { "Auto-compact is off, so the window has no effect. " };
        Some(panel::DialogSpec::Pick {
            title: "Auto-compact window".into(),
            desc: Some(format!(
                "{off}Applies to {}. Larger sizes use more tokens, especially when resuming long sessions.",
                window.model
            )),
            body: Vec::new(),
            current: window.options.iter().position(|(id, _)| *id == window.current).unwrap_or(0),
            choices: window
                .options
                .iter()
                .map(|(id, label)| panel::Choice { id: id.clone(), label: label.clone(), desc: None, accent: None })
                .collect(),
            footer: true,
        })
    }

    pub(super) fn notification_fields(&self) -> Vec<panel::SettingRow> {
        let global = &self.panel_global;
        let user = &self.panel_user;
        let channel = user.get("preferredNotifChannel").and_then(Value::as_str).unwrap_or("auto");
        let index = super::CHANNELS.iter().position(|id| *id == channel).unwrap_or(0);
        let labels: Vec<String> = super::CHANNELS.iter().map(|id| super::channel_short(id).to_string()).collect();
        let mut fields = vec![panel::SettingRow {
            id: "notifChannel".into(),
            label: "Channel".into(),
            search: None,
            extra: Vec::new(),
            value: labels[index].clone(),
            desc: None,
            disabled: false,
            kind: panel::RowKind::Select { ids: super::CHANNELS.iter().map(|id| (*id).to_string()).collect(), labels, index },
            dialog: None,
        }];
        let flag = |key: &str| {
            user.get(key).or_else(|| global.get(key)).and_then(Value::as_bool).unwrap_or(false)
        };
        let toggle = |id: &'static str, label: &str, on: bool| panel::SettingRow {
            id: id.into(),
            label: label.into(),
            search: None,
            extra: Vec::new(),
            value: if on { "on" } else { "off" }.into(),
            desc: None,
            disabled: false,
            kind: panel::RowKind::Bool(on),
            dialog: None,
        };
        if super::push_toggles() {
            if super::input_needed_push() {
                fields.push(toggle("inputNeededNotifEnabled", "Notify when Claude needs you", flag("inputNeededNotifEnabled")));
            }
            fields.push(toggle("agentPushNotifEnabled", "Notify when Claude is done", flag("agentPushNotifEnabled")));
        }
        fields
    }

    pub(super) fn agents_view_fields(&self) -> Vec<panel::SettingRow> {
        let global = &self.panel_global;
        let toggle = |id: &'static str, label: &str, on: bool| panel::SettingRow {
            id: id.into(),
            label: label.into(),
            search: None,
            extra: Vec::new(),
            value: if on { "on" } else { "off" }.into(),
            desc: None,
            disabled: false,
            kind: panel::RowKind::Bool(on),
            dialog: None,
        };
        vec![
            toggle(
                "leftArrowOpensAgents",
                "\u{2190} opens agents",
                global.get("leftArrowOpensAgents").and_then(Value::as_bool).unwrap_or(true),
            ),
            toggle(
                "defaultToAgentsView",
                "Start in agent view",
                global.get("defaultToAgentsView").and_then(Value::as_bool).unwrap_or(false),
            ),
        ]
    }
}

pub(super) struct CompactWindow {
    pub current: String,
    pub options: Vec<(String, String)>,
    pub lock: Option<&'static str>,
    pub notice: Option<String>,
    pub model: String,
}

impl CompactWindow {
    fn label(&self, value: &str) -> String {
        self.options.iter().find(|(id, _)| id == value).map_or_else(|| value.to_string(), |(_, label)| label.clone())
    }
}

const ALWAYS_DELIVER_IDS: [&str; 3] = ["off", "mine", "anyone"];
const ALWAYS_DELIVER_LABELS: [&str; 3] = [
    "off",
    "from your sessions on this computer",
    "from anyone",
];

fn always_deliver_row_spec(
    cross_session_on: bool,
    applies: bool,
    configured: Option<crate::peer::inbound::Setting>,
    paused: bool,
    choice: Option<crate::peer::inbound::AlwaysDeliver>,
    session_class: &'static str,
) -> Option<(String, String, usize)> {
    if !cross_session_on || !applies || configured.is_some() {
        return None;
    }
    let (value, current) = if paused {
        ("paused in bypass mode".to_string(), usize::MAX)
    } else {
        match choice.map(|entry| entry.scope) {
            None => (ALWAYS_DELIVER_LABELS[0].to_string(), 0),
            Some(crate::peer::inbound::Scope::Mine) => (ALWAYS_DELIVER_LABELS[1].to_string(), 1),
            Some(crate::peer::inbound::Scope::Anyone) => (ALWAYS_DELIVER_LABELS[2].to_string(), 2),
        }
    };
    let risk = if session_class == "bypass" {
        "reach Claude without your review, and this session runs commands without asking."
    } else {
        "reach Claude without your review, and some modes edit files or run commands without asking."
    };
    let desc = format!(
        "When on, messages that this session would hold {risk} \"Your sessions\" includes any program running as you on this computer. \"Anyone\" is any sender that reaches this session."
    );
    Some((value, desc, current))
}

fn external_includes_body(includes: &[(std::path::PathBuf, std::path::PathBuf)]) -> Vec<(String, bool)> {
    const LISTED: usize = 8;
    let mut paths: Vec<String> = Vec::new();
    for (path, _) in includes {
        let display = path.display().to_string();
        if !paths.contains(&display) {
            paths.push(display);
        }
    }
    let mut body = vec![(
        "This project's CLAUDE.md or .claude/rules imports files outside the current working directory. Never allow this for third-party repositories.".into(),
        false,
    )];
    if !paths.is_empty() {
        let shown = paths.len().min(LISTED);
        let mut lines = vec!["External imports:".to_string()];
        for path in &paths[..shown] {
            lines.push(format!("  {path}"));
        }
        if paths.len() > LISTED {
            let extra = paths.len() - LISTED;
            let noun = if extra == 1 { "import" } else { "imports" };
            lines.push(format!("  \u{2026} +{extra} {noun} not shown."));
            lines.push("  Yes covers those too, plus any this project adds later.".into());
        }
        body.push((lines.join(" "), true));
    }
    body.push((
        "Important: Only use Claude Code with files you trust. Accessing untrusted files may pose security risks https://code.claude.com/docs/en/security".into(),
        true,
    ));
    body
}

fn default_view_value<'a>(local: &'a Value, project: &'a Value, user: &'a Value) -> &'a str {
    [local, project, user]
        .into_iter()
        .find_map(|settings| settings.get("defaultView").and_then(Value::as_str))
        .filter(|value| matches!(*value, "transcript" | "chat" | "default"))
        .unwrap_or("default")
}

fn feedback_drafts_row_enabled() -> bool {
    feedback_drafts_gate(
        crate::feedback::gate::select("/feedback"),
        &std::env::var("CLAUDE_CODE_ENTRYPOINT").unwrap_or_default(),
        crate::builtin_agents::sdk_entrypoint(),
        crate::tips::provider(),
        crate::env_registry::env_tri("CLAUDE_CODE_SEND_FEEDBACK"),
        matches!(config::growthbook_feature("tengu_juniper_relay"), Some(Value::Bool(true))),
    )
}

fn feedback_drafts_gate(
    mode: crate::feedback::gate::Mode,
    entrypoint: &str,
    sdk_entrypoint: bool,
    provider: &str,
    send_feedback_env: Option<bool>,
    juniper_relay: bool,
) -> bool {
    const REMOTE_ENTRYPOINTS: &[&str] = &[
        "remote",
        "remote_baku",
        "remote_cowork",
        "remote_trigger",
        "remote_cowork_trigger",
        "remote_aibo",
        "remote_aibo_trigger",
        "remote_desktop",
        "remote_mobile",
        "remote_projects",
        "claude_in_slack",
        "claude-in-slack",
        "claude-in-teams",
    ];
    !matches!(
        mode,
        crate::feedback::gate::Mode::Disabled { .. }
            | crate::feedback::gate::Mode::Bundle { cause: "gateway" | "provider", .. }
    ) && !REMOTE_ENTRYPOINTS.contains(&entrypoint)
        && !sdk_entrypoint
        && provider == "firstParty"
        && send_feedback_env != Some(false)
        && juniper_relay
}

fn feedback_drafts_value<'a>(local: &'a Value, project: &'a Value, user: &'a Value) -> &'a str {
    [local, project, user]
        .into_iter()
        .find_map(|settings| settings.get("feedbackDrafts").and_then(Value::as_str))
        .filter(|value| matches!(*value, "notify" | "quiet" | "off"))
        .unwrap_or("notify")
}

fn show_status_in_terminal_tab_gate(flag: Option<&Value>) -> bool {
    matches!(flag, Some(Value::Bool(true)))
}

fn precompute_compaction_gate(flag: Option<&Value>) -> bool {
    matches!(flag, Some(Value::Bool(true)))
}

fn diff_tool_row_value(ide_connected: bool, stored: Option<&str>) -> Option<&'static str> {
    if !ide_connected {
        return None;
    }
    match stored {
        Some("terminal") => Some("terminal"),
        _ => Some("auto"),
    }
}

const REMOTE_RECEIPTS_OPTIONS: [&str; 3] = ["on", "always", "off"];
const REMOTE_RECEIPTS_ALWAYS_NOTICE: &str =
    "No limit on how often delivery notices, local ones too, wake Claude: two sessions can keep waking each other";

fn remote_message_receipts_row_spec(
    cross_session_on: bool,
    toasty_phoenix: bool,
    by_source: &[(String, Value)],
) -> Option<(String, Option<String>)> {
    if !cross_session_on || !toasty_phoenix {
        return None;
    }
    let winner = by_source
        .iter()
        .rev()
        .find(|(source, value)| source != "flagSettings" || value.as_str() == Some("off"));
    if let Some((source, _)) = winner {
        if source != "userSettings" {
            return None;
        }
    }
    let value = winner
        .and_then(|(_, value)| value.as_str())
        .filter(|value| REMOTE_RECEIPTS_OPTIONS.contains(value))
        .unwrap_or("on")
        .to_string();
    let notice = (value == "always").then(|| REMOTE_RECEIPTS_ALWAYS_NOTICE.to_string());
    Some((value, notice))
}

fn workflow_rows_shown(disable_by_source: &[(String, Value)], enable_set_above_user: bool) -> bool {
    let disabled_elsewhere = disable_by_source.last().is_some_and(|(source, value)| *value == Value::Bool(true) && source != "userSettings");
    !disabled_elsewhere && !enable_set_above_user
}

fn workflow_size_row(by_source: &[(String, Value)], stored: Option<&str>, plan_default: &'static str) -> Option<(Vec<String>, Vec<String>, usize)> {
    if !by_source.is_empty() {
        return None;
    }
    const SIZES: [(&str, usize); 3] = [("small", 5), ("medium", 10), ("large", 50)];
    let ids = ["unrestricted", "small", "medium", "large"];
    let stored = stored.and_then(|stored| ids.into_iter().find(|id| *id == stored));
    let current = stored.unwrap_or(plan_default);
    let is_default = stored.is_none();
    let labels: Vec<String> = ids
        .iter()
        .map(|id| {
            if *id == current && is_default && *id != "unrestricted" {
                format!("{id} (default)")
            } else if let Some((_, agents)) = SIZES.iter().find(|(name, _)| name == id) {
                format!("{id} (aim for <{agents} agents)")
            } else {
                (*id).to_string()
            }
        })
        .collect();
    let index = ids.iter().position(|id| *id == current).unwrap_or(2);
    Some((ids.iter().map(|id| (*id).to_string()).collect(), labels, index))
}

#[cfg(test)]
mod compact_window_tests {
    use super::*;

    #[test]
    fn the_window_row_offers_auto_then_hundred_thousand_steps() {
        let window = App::compact_window_for("claude-sonnet-4-5").expect("a local session with user settings has the row");
        assert_eq!(window.options[0].0, "auto");
        assert!(window.options[0].1.starts_with("auto"));
        let sizes: Vec<u64> = window.options[1..].iter().map(|(id, _)| id.parse().expect("a token count")).collect();
        assert!(!sizes.is_empty());
        assert!(sizes.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(sizes.iter().all(|size| size % 100_000 == 0 || Some(*size) == window.current.parse().ok()));
        assert!(window.options[1..].iter().all(|(_, label)| label.ends_with(" tokens")));
    }
}

#[cfg(test)]
mod workflow_size_tests {
    use super::*;

    #[test]
    fn a_settings_file_naming_the_size_hides_the_config_row() {
        let set = vec![("projectSettings".to_string(), serde_json::json!("small"))];
        assert!(workflow_size_row(&set, Some("large"), "medium").is_none());
        let odd = vec![("policySettings".to_string(), serde_json::json!("huge"))];
        assert!(workflow_size_row(&odd, None, "medium").is_none(), "any value a file sets hides it");

        let (ids, labels, index) = workflow_size_row(&[], None, "medium").expect("no file sets it");
        assert_eq!(ids, ["unrestricted", "small", "medium", "large"]);
        assert_eq!(labels, ["unrestricted", "small (aim for <5 agents)", "medium (default)", "large (aim for <50 agents)"]);
        assert_eq!(index, 2);
        let (_, labels, index) = workflow_size_row(&[], Some("large"), "medium").unwrap();
        assert_eq!((labels[2].as_str(), index), ("medium (aim for <10 agents)", 3));
    }

    #[test]
    fn the_size_row_defaults_to_the_plans_size() {
        let (_, labels, index) = workflow_size_row(&[], None, "small").unwrap();
        assert_eq!((labels[1].as_str(), labels[2].as_str(), index), ("small (default)", "medium (aim for <10 agents)", 1));
        let (_, labels, index) = workflow_size_row(&[], Some("huge"), "medium").unwrap();
        assert_eq!((labels[2].as_str(), index), ("medium (default)", 2));
    }

    #[test]
    fn the_workflows_rows_hide_only_when_another_source_decides() {
        let by = |source: &str, value: Value| vec![(source.to_string(), value)];
        assert!(workflow_rows_shown(&[], false));
        assert!(workflow_rows_shown(&by("userSettings", Value::Bool(true)), false));
        assert!(!workflow_rows_shown(&by("policySettings", Value::Bool(true)), false));
        assert!(workflow_rows_shown(&by("projectSettings", Value::Bool(false)), false));
        let mut both = by("policySettings", Value::Bool(true));
        both.extend(by("userSettings", Value::Bool(true)));
        assert!(workflow_rows_shown(&both, false), "the winning source is the last one");
        assert!(!workflow_rows_shown(&[], true));
    }
}

#[cfg(test)]
mod p0_config_rows_tests {
    use super::*;
    use crate::peer::inbound::{AlwaysDeliver, Scope, Setting};
    use serde_json::json;

    #[test]
    fn always_deliver_row_gates_and_wording_match_reference() {
        assert!(always_deliver_row_spec(false, true, None, false, None, "prompting").is_none());
        assert!(always_deliver_row_spec(true, false, None, false, None, "prompting").is_none());
        assert!(always_deliver_row_spec(true, true, Some(Setting::Hold), false, None, "prompting").is_none());
        assert!(always_deliver_row_spec(true, true, Some(Setting::Accept), false, None, "prompting").is_none());

        let (value, desc, current) = always_deliver_row_spec(true, true, None, false, None, "prompting").unwrap();
        assert_eq!(value, "off");
        assert_eq!(current, 0);
        assert!(desc.contains("some modes edit files or run commands without asking."));

        let (value, _, current) = always_deliver_row_spec(
            true,
            true,
            None,
            false,
            Some(AlwaysDeliver { scope: Scope::Mine, made_in: "prompting" }),
            "prompting",
        )
        .unwrap();
        assert_eq!((value.as_str(), current), ("from your sessions on this computer", 1));

        let (value, desc, current) = always_deliver_row_spec(
            true,
            true,
            None,
            false,
            Some(AlwaysDeliver { scope: Scope::Anyone, made_in: "bypass" }),
            "bypass",
        )
        .unwrap();
        assert_eq!((value.as_str(), current), ("from anyone", 2));
        assert!(desc.contains("this session runs commands without asking."));

        let (value, _, current) = always_deliver_row_spec(
            true,
            true,
            None,
            true,
            Some(AlwaysDeliver { scope: Scope::Mine, made_in: "prompting" }),
            "bypass",
        )
        .unwrap();
        assert_eq!((value.as_str(), current), ("paused in bypass mode", usize::MAX));
    }

    #[test]
    fn external_includes_dialog_deduplicates_and_caps_at_eight_imports() {
        let mut includes = Vec::new();
        for index in 0..10 {
            includes.push((std::path::PathBuf::from(format!("/outside/{index}.md")), std::path::PathBuf::from("/proj/CLAUDE.md")));
        }
        includes.push((std::path::PathBuf::from("/outside/0.md"), std::path::PathBuf::from("/proj/CLAUDE.md")));
        let body = external_includes_body(&includes);
        assert_eq!(body.len(), 3);
        assert!(!body[0].1);
        assert!(body[1].1);
        assert!(body[1].0.contains("External imports:"));
        assert!(body[1].0.contains("/outside/7.md"));
        assert!(!body[1].0.contains("/outside/8.md"));
        assert!(body[1].0.contains("+2 imports not shown."));
        assert!(body[1].0.contains("Yes covers those too, plus any this project adds later."));
        assert!(body[2].0.contains("https://code.claude.com/docs/en/security"));
    }

    #[test]
    fn default_view_reads_local_over_project_over_user_and_falls_back_to_default() {
        let empty = json!({});
        let user_chat = json!({"defaultView": "chat"});
        let project_transcript = json!({"defaultView": "transcript"});
        let local_chat = json!({"defaultView": "chat"});
        let invalid = json!({"defaultView": "bogus"});

        assert_eq!(default_view_value(&empty, &empty, &empty), "default");
        assert_eq!(default_view_value(&empty, &empty, &user_chat), "chat");
        assert_eq!(default_view_value(&empty, &project_transcript, &user_chat), "transcript");
        assert_eq!(default_view_value(&local_chat, &project_transcript, &user_chat), "chat");
        assert_eq!(default_view_value(&invalid, &empty, &empty), "default");
    }

    #[test]
    fn feedback_drafts_gate_and_value_match_reference_rca() {
        use crate::feedback::gate::Mode;
        assert!(!feedback_drafts_gate(Mode::Post, "", false, "firstParty", None, false));
        assert!(feedback_drafts_gate(Mode::Post, "", false, "firstParty", None, true));
        assert!(!feedback_drafts_gate(
            Mode::Bundle { cause: "gateway", label: None, whole_transcript: false },
            "",
            false,
            "firstParty",
            None,
            true
        ));
        assert!(!feedback_drafts_gate(
            Mode::Disabled { reason: "policy".into() },
            "",
            false,
            "firstParty",
            None,
            true
        ));
        assert!(!feedback_drafts_gate(Mode::Post, "remote_desktop", false, "firstParty", None, true));
        assert!(!feedback_drafts_gate(Mode::Post, "", true, "firstParty", None, true));
        assert!(!feedback_drafts_gate(Mode::Post, "", false, "bedrock", None, true));
        assert!(!feedback_drafts_gate(Mode::Post, "", false, "firstParty", Some(false), true));

        let empty = json!({});
        assert_eq!(feedback_drafts_value(&empty, &empty, &empty), "notify");
        assert_eq!(feedback_drafts_value(&empty, &empty, &json!({"feedbackDrafts": "quiet"})), "quiet");
        assert_eq!(
            feedback_drafts_value(
                &json!({"feedbackDrafts": "off"}),
                &json!({"feedbackDrafts": "quiet"}),
                &json!({"feedbackDrafts": "notify"}),
            ),
            "off"
        );
        assert_eq!(feedback_drafts_value(&json!({"feedbackDrafts": "loud"}), &empty, &empty), "notify");
    }

    #[test]
    fn remote_message_receipts_gate_and_notice_match_reference_ica() {
        assert!(remote_message_receipts_row_spec(true, false, &[]).is_none());
        assert!(remote_message_receipts_row_spec(false, true, &[]).is_none());

        assert_eq!(
            remote_message_receipts_row_spec(true, true, &[]),
            Some(("on".to_string(), None))
        );
        assert_eq!(
            remote_message_receipts_row_spec(
                true,
                true,
                &[("userSettings".into(), json!("always"))],
            ),
            Some(("always".to_string(), Some(REMOTE_RECEIPTS_ALWAYS_NOTICE.to_string())))
        );
        assert_eq!(
            remote_message_receipts_row_spec(
                true,
                true,
                &[
                    ("userSettings".into(), json!("off")),
                    ("flagSettings".into(), json!("always")),
                ],
            ),
            Some(("off".to_string(), None))
        );
        assert!(remote_message_receipts_row_spec(
            true,
            true,
            &[("flagSettings".into(), json!("off"))],
        )
        .is_none());
        assert!(remote_message_receipts_row_spec(
            true,
            true,
            &[("policySettings".into(), json!("on"))],
        )
        .is_none());
        assert!(remote_message_receipts_row_spec(
            true,
            true,
            &[("projectSettings".into(), json!("off"))],
        )
        .is_none());
    }

    #[test]
    fn default_offline_gates_hide_all_five_new_rows() {
        assert_eq!(diff_tool_row_value(false, None), None);
        assert_eq!(diff_tool_row_value(false, Some("terminal")), None);
        assert_eq!(diff_tool_row_value(true, None), Some("auto"));
        assert_eq!(diff_tool_row_value(true, Some("terminal")), Some("terminal"));
        assert_eq!(diff_tool_row_value(true, Some("auto")), Some("auto"));
        assert!(!show_status_in_terminal_tab_gate(None));
        assert!(!show_status_in_terminal_tab_gate(Some(&json!(false))));
        assert!(show_status_in_terminal_tab_gate(Some(&json!(true))));
        assert!(!precompute_compaction_gate(None));
        assert!(!precompute_compaction_gate(Some(&json!(false))));
        assert!(precompute_compaction_gate(Some(&json!(true))));
        assert!(!feedback_drafts_gate(
            crate::feedback::gate::Mode::Post,
            "",
            false,
            "firstParty",
            None,
            false,
        ));
        assert!(remote_message_receipts_row_spec(true, false, &[]).is_none());
    }
}
