macro_rules! print {
    ($($arg:tt)*) => {
        $crate::output::print_out(format_args!($($arg)*))
    };
}
macro_rules! println {
    () => {
        $crate::output::print_out(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::output::print_out(format_args!("{}\n", format_args!($($arg)*)))
    };
}
macro_rules! eprint {
    ($($arg:tt)*) => {
        $crate::output::eprint_out(format_args!($($arg)*))
    };
}
macro_rules! eprintln {
    () => {
        $crate::output::eprint_out(format_args!("\n"))
    };
    ($($arg:tt)*) => {
        $crate::output::eprint_out(format_args!("{}\n", format_args!($($arg)*)))
    };
}

mod account_commands;
#[cfg(all(test, unix))]
mod print_launch_tests;
mod hidden_flags;
mod workspace_trust;
mod worktree_hook_cmd;
mod plugin_module_check;
mod argv_fast;
mod schema_check;
mod bash_ast;
mod bash_guards;
mod ultrathink;
mod advisor;
mod agent;
mod agent_hooks;
mod agent_mentions;
mod agent_summary;
mod agent_memory;
mod agent_import;
mod agents;
mod agentview;
mod builtin_agents;
mod ansi;
mod api;
mod autocompact_command;
mod builtin_prompts;
mod insights;
mod auto_mode_setup;
mod auto_mode_critique;
mod away_summary;
mod bundled_assets;
mod classifier;
mod classifier_replay;
mod claudeai_plugins;
mod chrome;
mod compact;
mod pkcs8_decrypt;
mod code_mode;
mod bridge;
mod runner;
mod cloud;
mod cloud_notices;
mod cd_rules;
mod cloud_seed;
mod cloud_viewer;
mod commands;
mod command_availability;
mod cmd_purge;
mod checkpoints;
mod cmd_apply_settings;
mod cmd_import_conversations;
mod cmd_mcp_client_secret;
mod channels;
mod voice;
mod voice_dictation;
mod coordinator;
mod added_folder_roots;
mod design_login;
mod diff_panel;
mod doctor;
mod editor_edits;
mod editor_hooks;
mod editor_permissions;
mod elicitation;
mod effort_command;
mod tool_list_lint;
mod interrupt_hook;
mod hook_fields;
mod async_hooks;
mod dynamic_skills;
mod permission_check;
mod skill_shell_hook;
mod claude_code_docs;
mod schedule_skill;
mod tz_aliases;
mod embedded_search;
mod skill_vars;
mod tool_defer;
mod tool_search_auto;
mod tool_rewrite;
mod tool_executor;
mod message_display;
mod early_input;
mod boring_pem;
mod ecdsa_small;
mod limbs;
mod node_path;
mod name_rule;
mod console;
mod config;
mod config_guard;
mod startup_guards;
mod temp_root;
mod release_verify;
mod bg;
mod bg_argv;
mod bg_env;
mod env_registry;
mod execution_policy;
mod bg_host;
mod bg_rv;
mod autonomous_loop;
mod bg_spare;
mod argv;
mod bg_service;
mod daemon_client;
mod deep_link;
mod demo_mode;
mod keychain;
mod lockfile;
mod paste_store;
mod session_sidecars;
mod sleep_inhibitor;
mod launchd;
mod runtime_files;
mod daemon;
mod gateway;
mod daemon_cli;
mod error_ring;
mod flags;
mod git_remote;
mod git_vet;
mod goal;
mod goal_checkin;
mod helper_trust;
mod classifier_rules;
mod consumer_terms;
mod design_sync_skill;
mod hooks;
mod model_catalog;
mod rate_limits;
mod retention;
mod review_md;
mod scheduled_firing;
mod terminal_io;
// Compatibility fixtures for the standalone planner. The CLI uses the cloud panel.
#[cfg(test)]
mod ultraplan;
mod usage_limits;
mod spend_tags;
mod privacy;
mod private_file;
mod security_settings;
mod privacy_checkup;
mod host_notes;
mod hooks_engine_form;
mod hooks_module_depth;
mod hooks_module_scan;
mod mods;
mod hook_kinds;
mod ide;
mod jsdiff;
mod lsp;
mod image_input;
mod image_store;
mod instruction_refresh;
mod instructions_loaded;
mod memory_dream;
mod memory_extract;
mod memory_hosted;
mod memory_recall;
mod memory_pressure;
mod memory_stamp;
mod memory_text;
mod memory_rules;
mod nested_memory;
mod nested_skill_owners;
mod plugin_containment;
pub(crate) mod util;
mod keybindings;
mod feedback;
mod fleetview;
mod fleet_pr;
mod gh_standin;
mod agent_proxy;
mod file_download;
mod file_watch;
mod fs_wake;
mod fast_mode;
mod localcmd;
mod listing_watch;
mod listed_copy_proof;
mod peer;
mod observer;
mod mcp;
mod mcpb;
mod main_agent;
mod mcp_login;
mod managed_settings;
mod web_isolation;
mod policy_helpers;
mod policy_limits;
mod powershell_guard;
mod managed_jws;
mod mcp_serve;
mod setup_token;
mod mcp_oauth;
mod startup_fetch;
mod gateway_signin;
mod stream_events;
mod updater;
mod cmd_update;
mod desktop_launch;
mod model;
mod model_switch;
mod notify;
mod onboarding;
mod output;
mod output_style;
mod oauth;
mod org_state;
mod official_marketplace;
mod permissions;
mod platform;
mod plugin_eval;
mod code_review_eval;
mod plugin_list;
mod plugin_hooks;
mod plugin_monitors;
mod plugin_watch;
mod plugin_market;
#[path = "plugins/restore_set_aside.rs"]
mod plugin_restore_set_aside;
mod http_headers;
mod plugin_npm;
mod plugin_tag;
mod plugin_usage;
mod plugin_validate;
mod prompt;
mod prompt_as_file;
mod prompt_cache;
mod prompt_suggestion;
mod prompt_tool;
mod qr;
mod thinking;
mod rsa_small;
mod safeguards;
mod sandbox;
mod sandbox_cmd;
mod scratchpad;
mod schema_lint;
mod sdk_control;
mod send_now;
mod resume_mode;
mod session;
mod settings_errors;
mod settings_edit_validation;
mod state_dirs;
mod skills;
mod skills_sync;
mod skill_delta;
mod shutdown_failsafe;
mod spare;
mod registry_names;
mod plan_model;
mod model_client_data;
mod subagent_sanitize;
mod session_title;
mod session_state;
mod session_mirror;
mod session_owner;
mod file_mentions;
mod slashmenu;
mod suggestion;
mod system_theme;
mod theme_custom;
mod teams;
mod tools;
mod tool_pool;
mod tool_use_summary;
mod terminal_setup;
mod tips;
mod transcript;
mod turn_reminders;
mod tmux_probe;
mod tui;
mod quota;
mod quota_state;
mod auto_resume;
mod ultrareview;
mod usage_credits;
mod offer_store;
mod fable_consent;
mod refusal_fallback;
mod redact_secrets;
mod unicode_norm;
mod web_setup;
mod wif;
mod workflow;
mod workflow_agent_bridge;
mod workflow_js;
mod workflow_metadata;
mod workflow_parse;
mod worktree_fill;
mod worktree_launch;
mod workflow_request_relay;
mod ws;

use anyhow::{anyhow, Context, Result};
use clap::{Parser, Subcommand};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use uuid::Uuid;

use crate::api::{ApiClient, Message, Usage};
use crate::config::VERSION;
use crate::hooks::{HookEvent, HookRunner};
use crate::output::{InputFormat, OutputFormat, PrintConfig};
use crate::permissions::{Mode, PermissionPolicy};
use crate::prompt::PromptContext;
use crate::tools::Runtime;

const DEFAULT_SMALL_MODEL: &str = "claude-haiku-5-5";

const SETTING_SOURCES: [&str; 3] = ["user", "project", "local"];

const ALLOWED_BETAS: [&str; 1] = ["context-1m-2025-08-07"];

#[derive(Parser)]
#[command(
    name = "claude",
    about = "Claude Code - starts an interactive session by default, use -p/--print for non-interactive output",
    disable_version_flag = true,
    disable_help_flag = true,
    disable_help_subcommand = true,
    subcommand_precedence_over_arg = true,
    args_override_self = true,
    args_conflicts_with_subcommands = true
)]
#[allow(dead_code)]
struct Cli {
    /// Your prompt
    #[arg(value_name = "prompt")]
    prompt: Vec<String>,

    /// Display version
    #[arg(short = 'v', long = "version")]
    version: bool,

    /// Print help
    #[arg(short = 'h', long = "help")]
    help: bool,

    /// Print response and exit (useful for pipes)
    #[arg(short = 'p', long = "print")]
    print: bool,

    /// Continue the most recent conversation in the current directory
    #[arg(short = 'c', long = "continue")]
    continue_session: bool,

    /// Resume a conversation by session ID, or open the interactive picker
    #[arg(short = 'r', long = "resume", num_args = 0..=1, default_missing_value = "")]
    resume: Option<String>,

    /// Model for the current session
    #[arg(long = "model")]
    model: Option<String>,

    /// Enable automatic fallback to specified model(s)
    #[arg(long = "fallback-model")]
    fallback_model: Option<String>,

    /// Permission mode to use for the session
    #[arg(long = "permission-mode")]
    permission_mode: Option<String>,

    /// Bypass all permission checks
    #[arg(long = "dangerously-skip-permissions")]
    dangerously_skip_permissions: bool,

    /// Make bypass permissions available without enabling it
    #[arg(long = "allow-dangerously-skip-permissions")]
    allow_dangerously_skip_permissions: bool,

    /// Comma or space separated list of tool names to allow
    #[arg(
        long = "allowedTools",
        visible_alias = "allowed-tools",
        num_args = 1..,
        value_delimiter = ','
    )]
    allowed_tools: Vec<String>,

    /// Comma or space separated list of tool names to deny
    #[arg(
        long = "disallowedTools",
        visible_alias = "disallowed-tools",
        num_args = 1..,
        value_delimiter = ','
    )]
    disallowed_tools: Vec<String>,

    /// Additional directories to allow tool access to
    #[arg(long = "add-dir", num_args = 1.., value_name = "directories")]
    add_dir: Vec<PathBuf>,

    /// Path to a settings JSON file or a JSON string
    #[arg(long = "settings")]
    settings: Option<String>,

    /// Comma-separated list of setting sources (user,project,local)
    #[arg(long = "setting-sources")]
    setting_sources: Option<String>,

    /// Policy-tier settings JSON from a spawning parent process (SDK use only)
    #[arg(long = "managed-settings", hide = true)]
    managed_settings: Option<String>,

    /// Read the initialize control request from stdin during startup (SDK use only)
    #[arg(long = "await-initialize", hide = true)]
    await_initialize: bool,

    /// Take the managed settings from the initialize control request (SDK use only)
    #[arg(long = "managed-settings-in-initialize", hide = true)]
    managed_settings_in_initialize: bool,

    /// Read these fields of the initialize control request in place of their flags
    #[arg(long = "initialize-fields", value_name = "names", hide = true)]
    initialize_fields: Option<String>,

    /// Instruction directories as a JSON list of absolute paths (SDK use only)
    #[arg(long = "instruction-dirs", value_name = "json", hide = true, allow_hyphen_values = true)]
    instruction_dirs: Option<String>,

    #[arg(long = "launch-model-request", value_name = "request", hide = true)]
    launch_model_request: Option<String>,

    /// When the teammate was launched, then the key that checks the lead's messages
    #[arg(long = "lead-verify-key", value_name = "time.key", hide = true)]
    lead_verify_key: Option<String>,

    /// Sent by the server: 1 means the session began as a copy of another
    #[arg(long = "session-began-as-copy", value_name = "value", hide = true)]
    session_began_as_copy: Option<String>,

    #[arg(long = "tree-ready-file", value_name = "path", hide = true)]
    tree_ready_file: Option<String>,

    /// Label the session for the script that starts its machine (repeatable)
    #[arg(long = "metadata", value_name = "key=value", hide = true)]
    metadata: Vec<String>,

    /// Read project settings from this folder instead of the working directory's (SDK use only)
    #[arg(long = "project-config-root", value_name = "path", hide = true)]
    project_config_root: Option<String>,
    #[arg(long = "checkout-stand-in", num_args = 1.., hide = true)]
    checkout_stand_in: Vec<PathBuf>,
    #[arg(long = "stand-in-rules-from-checkout", hide = true)]
    stand_in_rules_from_checkout: bool,

    /// Minimal mode: skip hooks, CLAUDE.md discovery, and other integrations
    #[arg(long = "bare")]
    bare: bool,

    /// Append a system prompt to the default system prompt
    #[arg(long = "append-system-prompt")]
    append_system_prompt: Option<String>,

    /// Replace the default system prompt
    #[arg(long = "system-prompt")]
    system_prompt: Option<String>,

    /// Read the replacement system prompt from a file
    #[arg(long = "system-prompt-file")]
    system_prompt_file: Option<PathBuf>,

    /// Read the appended system prompt from a file
    #[arg(long = "append-system-prompt-file")]
    append_system_prompt_file: Option<PathBuf>,

    /// Append instructions to every Task subagent (print mode only).
    #[arg(long = "append-subagent-system-prompt", hide = true)]
    append_subagent_system_prompt: Option<String>,

    /// Read subagent instructions from a file.
    #[arg(long = "append-subagent-system-prompt-file", hide = true)]
    append_subagent_system_prompt_file: Option<PathBuf>,

    /// Control system prompt snapshots (on or off)
    #[arg(long = "system-prompt-snapshot")]
    system_prompt_snapshot: Option<String>,

    /// Move per-machine sections out of the system prompt
    #[arg(long = "exclude-dynamic-system-prompt-sections")]
    exclude_dynamic_system_prompt_sections: bool,

    /// Output format (only works with --print): text, json, or stream-json
    #[arg(long = "output-format")]
    output_format: Option<String>,

    /// Input format (only works with --print): text or stream-json
    #[arg(long = "input-format")]
    input_format: Option<String>,

    /// Include partial message chunks as they arrive
    #[arg(long = "include-partial-messages")]
    include_partial_messages: bool,

    /// Override verbose mode
    #[arg(long = "verbose")]
    verbose: bool,

    /// Enable debug mode with optional category filtering
    #[arg(short = 'd', long = "debug", num_args = 0..=1, default_missing_value = "true")]
    debug: Option<String>,

    /// Write debug logs to a specific file path
    #[arg(long = "debug-file")]
    debug_file: Option<PathBuf>,

    /// Maximum number of agentic turns
    #[arg(long = "max-turns", hide = true, allow_hyphen_values = true)]
    max_turns: Option<f64>,

    /// Maximum dollar amount to spend on API calls
    #[arg(long = "max-budget-usd", allow_hyphen_values = true)]
    max_budget_usd: Option<f64>,

    /// API-side task budget in tokens (output_config.task_budget)
    #[arg(long = "task-budget", hide = true, value_parser = task_budget_tokens)]
    task_budget: Option<u64>,

    /// Thinking mode: enabled (equivalent to adaptive), disabled
    #[arg(long = "thinking", hide = true)]
    thinking: Option<String>,

    /// How thinking content appears in the response
    #[arg(long = "thinking-display", hide = true)]
    thinking_display: Option<String>,

    /// [DEPRECATED. Use --thinking instead for newer models] Maximum number of thinking tokens (only works with --print)
    #[arg(long = "max-thinking-tokens", hide = true, allow_hyphen_values = true)]
    max_thinking_tokens: Option<String>,

    /// Emit transcript_mirror frames on stdout (SDK-internal)
    #[arg(long = "session-mirror", hide = true)]
    session_mirror: bool,

    /// Enable auth status messages in SDK mode
    #[arg(long = "enable-auth-status", hide = true)]
    enable_auth_status: bool,

    /// When resuming, only messages up to and including this message id (print mode)
    #[arg(long = "resume-session-at", value_name = "message id", hide = true)]
    resume_session_at: Option<String>,

    /// With --resume-session-at: the prompt uuid of the turn the truncating resume discards
    #[arg(long = "resume-drops-turn", value_name = "message id", hide = true)]
    resume_drops_turn: Option<String>,

    /// Custom workflow body for plan mode
    #[arg(long = "plan-mode-instructions", hide = true)]
    plan_mode_instructions: Option<String>,

    /// Permission mode carried from a parent session
    #[arg(long = "inherit-permission-mode", hide = true)]
    inherit_permission_mode: Option<String>,

    /// Workload tag for billing-header attribution (cc_workload)
    #[arg(long = "workload", hide = true)]
    workload: Option<String>,

    #[arg(long = "fast-mode", hide = true)]
    fast_mode: Option<String>,

    /// Turn on the advisor tool with this model
    #[arg(long = "advisor", hide = true)]
    advisor: Option<String>,

    /// Load a plugin directory without its MCP servers
    #[arg(long = "plugin-dir-no-mcp", hide = true)]
    plugin_dir_no_mcp: Vec<String>,

    #[arg(long = "await-claim", hide = true)]
    await_claim: bool,

    #[arg(long = "hold-repository-while-parked", hide = true)]
    hold_repository_while_parked: bool,

    /// Use a specific session ID for the conversation (must be a UUID)
    #[arg(long = "session-id")]
    session_id: Option<String>,

    /// Do not persist this session to disk
    #[arg(long = "no-session-persistence")]
    no_session_persistence: bool,

    /// When resuming, create a new session ID instead of reusing the original
    #[arg(long = "fork-session")]
    fork_session: bool,

    #[arg(long = "allow-account-switch", hide = true)]
    allow_account_switch: bool,

    /// When resuming a conversation cut off mid-turn, send its last request again
    #[arg(long = "reply-on-resume", hide = true)]
    reply_on_resume: bool,

    /// Restore files to state at the specified user message and exit (requires --resume)
    #[arg(long = "rewind-files", value_name = "user-message-id", hide = true)]
    rewind_files: Option<String>,

    /// Pre-fill the prompt input with text without submitting it
    #[arg(long = "prefill", hide = true)]
    prefill: Option<String>,

    /// Signal that this session was launched from a deep link
    #[arg(long = "deep-link-origin", hide = true)]
    deep_link_origin: bool,

    /// Repo slug the deep link ?repo= parameter resolved to the current cwd
    #[arg(long = "deep-link-repo", value_name = "slug", hide = true)]
    deep_link_repo: Option<String>,

    /// FETCH_HEAD mtime in epoch ms, precomputed by the deep link trampoline
    #[arg(long = "deep-link-last-fetch", value_name = "ms", hide = true)]
    deep_link_last_fetch: Option<String>,

    /// Base64url-encoded --prefill value (deep-link shell-safe launch paths)
    #[arg(long = "prefill-b64", value_name = "b64", hide = true)]
    prefill_b64: Option<String>,

    /// Base64url-encoded working directory (deep-link shell-safe launch paths)
    #[arg(long = "deep-link-cwd-b64", value_name = "b64", hide = true)]
    deep_link_cwd_b64: Option<String>,

    /// The OS protocol handler's `claude-cli://` link
    #[arg(long = "handle-uri", value_name = "uri", hide = true)]
    handle_uri: Option<String>,

    /// Specify the list of available tools
    #[arg(long = "tools", num_args = 1..)]
    tools: Vec<String>,

    /// JSON object defining custom agents, or a file holding one
    #[arg(long = "agents", action = clap::ArgAction::Append)]
    agents: Vec<String>,

    /// Agent for the current session
    #[arg(long = "agent")]
    agent: Option<String>,

    /// Load MCP servers from JSON files or strings
    #[arg(long = "mcp-config", num_args = 1..)]
    mcp_config: Vec<String>,

    /// Only use MCP servers from --mcp-config
    #[arg(long = "strict-mcp-config")]
    strict_mcp_config: bool,

    /// Additional plugin directories
    #[arg(long = "plugin-dir", num_args = 1..)]
    plugin_dir: Vec<PathBuf>,

    /// Plugin URLs to install for this session
    #[arg(long = "plugin-url", num_args = 1..)]
    plugin_url: Vec<String>,

    /// Set a display name for this session
    #[arg(short = 'n', long = "name")]
    name: Option<String>,

    /// Create a new git worktree for this session
    #[arg(short = 'w', long = "worktree", num_args = 0..=1, default_missing_value = "")]
    worktree: Option<String>,

    /// Run the session inside tmux
    #[arg(long = "tmux")]
    tmux: bool,

    /// Automatically connect to IDE on startup
    #[arg(long = "ide")]
    ide: bool,

    /// Enable Claude in Chrome integration
    #[arg(long = "chrome")]
    chrome: bool,

    /// Disable Claude in Chrome integration
    #[arg(long = "no-chrome")]
    no_chrome: bool,

    /// Create or attach to a cloud session
    #[arg(long = "cloud", alias = "remote", num_args = 0..=1, default_missing_value = "")]
    cloud: Option<String>,

    /// Start a remote-control session
    #[arg(long = "remote-control", alias = "rc", num_args = 0..=1, default_missing_value = "")]
    remote_control: Option<String>,

    /// Remote control session name prefix
    #[arg(long = "remote-control-session-name-prefix")]
    remote_control_session_name_prefix: Option<String>,

    /// Teleport a session
    #[arg(long = "teleport", num_args = 0..=1, default_missing_value = "", value_parser = cloud::teleport_argument)]
    teleport: Option<String>,

    /// Start the session in the background
    #[arg(long = "bg", visible_alias = "background")]
    background: bool,

    /// Enable the SendUserMessage tool for agent-to-user communication
    #[arg(long = "brief")]
    brief: bool,

    /// Auto-compact window size (auto, or 100k-1M tokens)
    #[arg(long = "autocompact")]
    autocompact: Option<String>,

    /// Effort level for the current session
    #[arg(long = "effort")]
    effort: Option<String>,

    /// File resources to download at startup
    #[arg(long = "file", num_args = 1..)]
    file: Vec<String>,

    /// Resume a session linked to a PR
    #[arg(long = "from-pr", num_args = 0..=1, default_missing_value = "")]
    from_pr: Option<String>,

    /// JSON Schema for structured output
    #[arg(long = "json-schema")]
    json_schema: Option<String>,

    /// Beta headers to include in API requests
    #[arg(long = "betas", num_args = 1..)]
    betas: Vec<String>,

    /// Include hook lifecycle events in the stream-json output
    #[arg(long = "include-hook-events")]
    include_hook_events: bool,

    /// Replay user messages in the stream-json output
    #[arg(long = "replay-user-messages")]
    replay_user_messages: bool,

    /// Forward subagent text as assistant/user messages
    #[arg(long = "forward-subagent-text")]
    forward_subagent_text: bool,

    /// How permission prompts are delivered (host or none)
    #[arg(long = "permission-prompts")]
    permission_prompts: Option<String>,

    /// Tool that handles permission prompts
    #[arg(long = "permission-prompt-tool")]
    permission_prompt_tool: Option<String>,

    /// WebSocket URL for an SDK-hosted session
    #[arg(long = "sdk-url")]
    sdk_url: Option<String>,

    /// Initialize the session and exit
    #[arg(long = "init-only")]
    init_only: bool,

    /// Run Setup hooks with init trigger, then continue
    #[arg(long = "init")]
    init: bool,

    /// Run Setup hooks with maintenance trigger, then continue
    #[arg(long = "maintenance")]
    maintenance: bool,

    /// Enable prompt suggestions
    #[arg(long = "prompt-suggestions", num_args = 0..=1, default_missing_value = "true")]
    prompt_suggestions: Option<String>,

    /// Disable all skills and slash commands
    #[arg(long = "disable-slash-commands")]
    disable_slash_commands: bool,

    /// Run in safe mode
    #[arg(long = "safe-mode")]
    safe_mode: bool,

    /// Run with restricted capabilities
    #[arg(long = "restricted")]
    restricted: bool,

    /// Render screen-reader friendly output
    #[arg(long = "ax-screen-reader")]
    ax_screen_reader: bool,

    /// Open in the Claude Desktop app
    #[arg(long = "desktop")]
    desktop: bool,

    /// Create a cloud session on a self-hosted environment
    #[arg(long = "environment")]
    environment: Option<String>,

    /// Honor no persisted workspace trust record in this process (set by an IDE host for a folder nobody trusted)
    #[arg(long = "ignore-persisted-trust", hide = true)]
    ignore_persisted_trust: bool,

    /// (deprecated) Enable debug mode (to stderr)
    #[arg(long = "debug-to-stderr", hide = true)]
    debug_to_stderr: bool,

    /// Proactivity level
    #[arg(long = "proactivity", value_name = "level", hide = true)]
    proactivity: Option<String>,

    /// Offer models your account can use that this version of Claude Code does not know
    #[arg(long = "include-unsupported-models", hide = true)]
    include_unsupported_models: bool,

    /// With --client-data-url: start on a model the document has no entry for
    #[arg(long = "allow-other-models", hide = true)]
    allow_other_models: bool,

    /// URL for a signed configuration document
    #[arg(long = "client-data-url", value_name = "url", hide = true)]
    client_data_url: Option<String>,

    /// The ANTHROPIC_AUTH_TOKEN this host manages is an organization sign-in
    #[arg(long = "host-auth-is-org-sign-in", hide = true)]
    host_auth_is_org_sign_in: bool,

    /// Watch a Claude artifact
    #[arg(long = "watch-artifact", value_name = "artifact", hide = true)]
    watch_artifact: Option<String>,

    #[arg(long = "watch-artifact-no-autoreact", value_name = "artifact", hide = true)]
    watch_artifact_no_autoreact: Option<String>,

    /// MCP servers whose channel notifications should register this session
    #[arg(long = "channels", num_args = 1.., value_name = "servers", hide = true)]
    channels: Vec<String>,

    #[arg(long = "dangerously-load-development-channels", num_args = 1.., value_name = "servers", hide = true)]
    dangerously_load_development_channels: Vec<String>,

    #[arg(long = "agent-id", value_name = "id", hide = true, allow_hyphen_values = true)]
    agent_id: Option<String>,

    #[arg(long = "agent-name", value_name = "name", hide = true)]
    agent_name: Option<String>,

    #[arg(long = "team-name", value_name = "name", hide = true)]
    team_name: Option<String>,

    #[arg(long = "agent-color", value_name = "color", hide = true)]
    agent_color: Option<String>,

    #[arg(long = "plan-mode-required", hide = true)]
    plan_mode_required: bool,

    #[arg(long = "parent-session-id", value_name = "id", hide = true)]
    parent_session_id: Option<String>,

    #[arg(long = "teammate-mode", value_name = "mode", hide = true)]
    teammate_mode: Option<String>,

    #[arg(long = "agent-type", value_name = "type", hide = true)]
    agent_type: Option<String>,

    /// (deprecated) Opt in to auto mode
    #[arg(long = "enable-auto-mode", hide = true)]
    enable_auto_mode: bool,

    /// Open the agents view when allowed (set by the relaunch path)
    #[arg(long = "agents-view-if-allowed", hide = true)]
    agents_view_if_allowed: bool,

    #[arg(long = "forward-home-settings", value_name = "true|false", hide = true)]
    forward_home_settings: Option<String>,

    #[arg(long = "attach-serve", value_name = "session_id", hide = true)]
    attach_serve: Option<String>,

    /// (deprecated) Alias of --environment
    #[arg(long = "pool", value_name = "pool_id", hide = true)]
    pool: Option<String>,

    #[arg(long = "correlation-id", value_name = "id", hide = true)]
    correlation_id: Option<String>,

    #[arg(long = "ref", value_name = "ref", hide = true)]
    git_ref: Option<String>,

    #[arg(long = "on-branch", value_name = "branch", hide = true)]
    on_branch: Option<String>,

    #[arg(long = "messaging-socket-path", value_name = "path", hide = true)]
    messaging_socket_path: Option<String>,

    #[arg(long = "runner-declares", value_name = "names", hide = true)]
    runner_declares: Option<String>,

    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Subcommand)]
#[allow(dead_code)]
enum Command {
    /// Let Claude Code run a moved or newly installed program
    #[command(name = "accept-program")]
    AcceptProgram {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Manage background agents
    Agents {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Attach to a background session
    Attach {
        #[arg(value_name = "session", trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Manage authentication
    Auth {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Configure auto mode
    #[command(name = "auto-mode")]
    AutoMode {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Check the health of the installation
    Doctor {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Manage the gateway
    Gateway {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Import conversations
    Import {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Install Claude Code
    Install {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Show logs for a background session
    Logs {
        #[arg(value_name = "session", trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Configure and manage MCP servers
    Mcp {
        #[command(subcommand)]
        action: McpCommand,
    },
    /// Manage plugins
    #[command(name = "plugin", alias = "plugins")]
    Plugin {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Delete old transcripts and caches
    Purge {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// The old spelling of `purge` (hidden)
    #[command(hide = true)]
    Project {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Run the Claude Design sign-in (hidden, for the VS Code extension)
    #[command(name = "design-login", hide = true)]
    DesignLogin {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Review settings changes for cloud sessions (hidden)
    #[command(name = "apply-project-settings", hide = true)]
    ApplyProjectSettings {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Import a claude.ai data export as sessions (hidden)
    #[command(name = "import-conversations", hide = true)]
    ImportConversations {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Respawn a background session
    Respawn {
        #[arg(value_name = "session", trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Remove a background session
    Rm {
        #[arg(value_name = "session", trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Create a long-lived authentication token
    #[command(name = "setup-token")]
    SetupToken {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Stop a background session
    #[command(name = "stop", alias = "kill")]
    Stop {
        #[arg(value_name = "session", trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Run an adversarial review
    Ultrareview {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Update Claude Code
    #[command(name = "update", alias = "upgrade")]
    Update {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
}

#[derive(Subcommand)]
enum McpCommand {
    /// Add an MCP server to Claude Code
    Add {
        #[arg(long)]
        web: bool,
        #[arg(value_name = "name")]
        name: String,
        #[arg(value_name = "commandOrUrl")]
        command_or_url: String,
        #[arg(value_name = "args", trailing_var_arg = true, allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long = "transport", short = 't')]
        transport: Option<String>,
        #[arg(short = 'e', long = "env", value_name = "KEY=VALUE", num_args = 1..)]
        env: Vec<String>,
        #[arg(short = 'H', long = "header", value_name = "HEADER", num_args = 1..)]
        header: Vec<String>,
        #[arg(short = 's', long = "scope")]
        scope: Option<String>,
        #[arg(long = "client-id", value_name = "clientId")]
        client_id: Option<String>,
        #[arg(long = "client-secret")]
        client_secret: bool,
        #[arg(long = "callback-port", value_name = "port", allow_hyphen_values = true)]
        callback_port: Option<String>,
        #[arg(long = "xaa")]
        xaa: bool,
    },
    /// Import MCP servers from Claude Desktop
    #[command(name = "add-from-claude-desktop")]
    AddFromClaudeDesktop {
        #[arg(short = 's', long = "scope")]
        scope: Option<String>,
    },
    /// Add an MCP server with a JSON string
    #[command(name = "add-json")]
    AddJson {
        #[arg(value_name = "name")]
        name: String,
        #[arg(value_name = "json")]
        json: String,
        #[arg(short = 's', long = "scope")]
        scope: Option<String>,
        /// Prompt for OAuth client secret (or set MCP_CLIENT_SECRET env var)
        #[arg(long = "client-secret")]
        client_secret: bool,
    },
    /// Get details about an MCP server
    Get {
        #[arg(value_name = "name")]
        name: String,
    },
    /// List configured MCP servers
    List {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Authenticate with an MCP server
    Login {
        #[arg(value_name = "name")]
        name: String,
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// Clear stored OAuth credentials for an MCP server
    Logout {
        #[arg(value_name = "name")]
        name: String,
    },
    /// Remove an MCP server
    #[command(name = "remove", alias = "rm")]
    Remove {
        #[arg(value_name = "name")]
        name: String,
        #[arg(short = 's', long = "scope")]
        scope: Option<String>,
    },
    /// Reset all approved and rejected project-scoped (.mcp.json) servers
    #[command(name = "reset-project-choices")]
    ResetProjectChoices,
    /// Run Claude Code as an MCP server
    Serve {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
    /// `mcp xaa`: registered under a name nobody types, and reached only
    /// when `CLAUDE_CODE_ENABLE_XAA` is set (see `mcp_xaa_argv`).
    #[command(name = "enabled-xaa", hide = true)]
    Xaa {
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        rest: Vec<String>,
    },
}

/// The clap name of `claude mcp xaa`. Without `CLAUDE_CODE_ENABLE_XAA` the
/// word `xaa` stays an unrecognized subcommand of `mcp`.
const MCP_XAA_COMMAND: &str = "enabled-xaa";

/// The command words handed to clap: `mcp xaa …` becomes the hidden
/// `McpCommand::Xaa` while the XAA gate is on.
fn mcp_xaa_argv(words: &[String], enabled: bool) -> Vec<&str> {
    let mut out: Vec<&str> = words.iter().map(String::as_str).collect();
    if enabled && out.first() == Some(&"mcp") && out.get(1) == Some(&"xaa") {
        out[1] = MCP_XAA_COMMAND;
    }
    out
}

fn subcommand_help(cmd: &str) -> Option<&'static str> {
    Some(match cmd {
        "accept-program" => include_str!("../assets/subhelp/accept-program.txt"),
        "agents" => include_str!("../assets/subhelp/agents.txt"),
        "attach" => include_str!("../assets/subhelp/attach.txt"),
        "auth" => include_str!("../assets/subhelp/auth.txt"),
        "auto-mode" => include_str!("../assets/subhelp/auto-mode.txt"),
        "doctor" => include_str!("../assets/subhelp/doctor.txt"),
        "gateway" => include_str!("../assets/subhelp/gateway.txt"),
        "import" => include_str!("../assets/subhelp/import.txt"),
        "install" => include_str!("../assets/subhelp/install.txt"),
        "logs" => include_str!("../assets/subhelp/logs.txt"),
        "mcp" if mcp_login::xaa::enabled() => include_str!("../assets/mcp_help_xaa.txt"),
        "mcp" => include_str!("../assets/mcp_help.txt"),
        "plugin" | "plugins" => include_str!("../assets/subhelp/plugin.txt"),
        "purge" => include_str!("../assets/subhelp/purge.txt"),
        "project" => include_str!("../assets/subhelp/project.txt"),
        "respawn" => include_str!("../assets/subhelp/respawn.txt"),
        "rm" => include_str!("../assets/subhelp/rm.txt"),
        "setup-token" => include_str!("../assets/subhelp/setup-token.txt"),
        "stop" | "kill" => include_str!("../assets/subhelp/stop.txt"),
        "ultrareview" => include_str!("../assets/subhelp/ultrareview.txt"),
        "design-login" => include_str!("../assets/subhelp/design-login.txt"),
        "apply-project-settings" => include_str!("../assets/subhelp/apply_project_settings.txt"),
        "import-conversations" => include_str!("../assets/subhelp/import_conversations.txt"),
        "update" | "upgrade" => include_str!("../assets/subhelp/update.txt"),
        "remote-control" => include_str!("../assets/subhelp/remote_control.txt"),
        "remote-control-only-plugins" => include_str!("../assets/subhelp/remote_control_only_plugins.txt"),
        "workspace-trust" => include_str!("../assets/subhelp/workspace_trust.txt"),
        "worktree-hook" => include_str!("../assets/subhelp/worktree_hook.txt"),
        _ => return None,
    })
}

fn nested_help(cmd: &str, sub: &str) -> Option<(&'static str, i32)> {
    let cmd = if cmd == "plugins" { "plugin" } else { cmd };
    let sub = match (cmd, sub) {
        ("plugin", "i") => "install",
        ("plugin", "remove") => "uninstall",
        ("plugin", "autoremove") => "prune",
        _ => sub,
    };
    let (text, code): (&'static str, i32) = match (cmd, sub) {
        ("auth", "login") => (include_str!("../assets/subhelp/auth_login.txt"), 0),
        ("auth", "logout") => (include_str!("../assets/subhelp/auth_logout.txt"), 0),
        ("auth", "status") => (include_str!("../assets/subhelp/auth_status.txt"), 0),
        ("auth" | "auto-mode" | "plugin", "help") => (subcommand_help(cmd)?, 1),
        ("auto-mode", "config") => (include_str!("../assets/subhelp/auto_mode_config.txt"), 0),
        ("auto-mode", "critique") => (include_str!("../assets/subhelp/auto_mode_critique.txt"), 0),
        ("auto-mode", "defaults") => (include_str!("../assets/subhelp/auto_mode_defaults.txt"), 0),
        ("auto-mode", "reset") => (include_str!("../assets/subhelp/auto_mode_reset.txt"), 0),
        ("plugin", "configure") => (include_str!("../assets/subhelp/plugin_configure.txt"), 0),
        ("plugin", "details") => (include_str!("../assets/subhelp/plugin_details.txt"), 0),
        ("plugin", "disable") => (include_str!("../assets/subhelp/plugin_disable.txt"), 0),
        ("plugin", "enable") => (include_str!("../assets/subhelp/plugin_enable.txt"), 0),
        ("plugin", "eval") => (include_str!("../assets/subhelp/plugin_eval.txt"), 0),
        ("plugin", "restore-set-aside") => (include_str!("../assets/subhelp/plugin_restore_set_aside.txt"), 0),
        ("plugin", "init") => (include_str!("../assets/subhelp/plugin_init.txt"), 0),
        ("plugin", "install") => (include_str!("../assets/subhelp/plugin_install.txt"), 0),
        ("plugin", "list") => (include_str!("../assets/subhelp/plugin_list.txt"), 0),
        ("plugin", "marketplace") => (include_str!("../assets/subhelp/plugin_marketplace.txt"), 0),
        ("plugin", "prune") => (include_str!("../assets/subhelp/plugin_prune.txt"), 0),
        ("plugin", "tag") => (include_str!("../assets/subhelp/plugin_tag.txt"), 0),
        ("plugin", "test") => (include_str!("../assets/subhelp/plugin_test.txt"), 0),
        ("plugin", "uninstall") => (include_str!("../assets/subhelp/plugin_uninstall.txt"), 0),
        ("plugin", "update") => (include_str!("../assets/subhelp/plugin_update.txt"), 0),
        ("plugin", "validate") => (include_str!("../assets/subhelp/plugin_validate.txt"), 0),
        ("mcp", "xaa") if mcp_login::xaa::enabled() => (mcp_login::xaa::group_help(), 0),
        ("mcp", "add") if mcp_login::xaa::enabled() => (include_str!("../assets/mcp_add_help_xaa.txt"), 0),
        ("mcp", "add") => (include_str!("../assets/mcp_add_help.txt"), 0),
        ("mcp", "list") => (include_str!("../assets/mcp_list_help.txt"), 0),
        ("mcp", "add-json") => (include_str!("../assets/subhelp/mcp_add_json.txt"), 0),
        ("mcp", "add-from-claude-desktop") => (
            include_str!("../assets/subhelp/mcp_add_from_claude_desktop.txt"),
            0,
        ),
        ("mcp", "get") => (include_str!("../assets/subhelp/mcp_get.txt"), 0),
        ("mcp", "remove") => (include_str!("../assets/subhelp/mcp_remove.txt"), 0),
        ("mcp", "reset-project-choices") => (
            include_str!("../assets/subhelp/mcp_reset_project_choices.txt"),
            0,
        ),
        ("mcp", "login") => (include_str!("../assets/subhelp/mcp_login.txt"), 0),
        ("mcp", "logout") => (include_str!("../assets/subhelp/mcp_logout.txt"), 0),
        ("mcp", "serve") => (include_str!("../assets/subhelp/mcp_serve.txt"), 0),
        ("project", "purge") => (include_str!("../assets/subhelp/project_purge.txt"), 0),
        _ => return None,
    };
    Some((text, code))
}

const SUBCOMMANDS: &[&str] = &[
    "accept-program", "agents", "attach", "auth", "auto-mode", "doctor", "gateway", "import", "install", "logs",
    "mcp", "plugin", "plugins", "purge", "respawn", "rm", "setup-token", "stop", "kill",
    "ultrareview", "update", "upgrade", "project", "design-login",
    "apply-project-settings", "import-conversations", "edit-hook", "edit-permission-rules",
    "edit-memory-settings", "edit-skill-overrides", "edit-sandbox-settings", "edit-chrome-settings",
    "sandbox", "workspace-trust", "worktree-hook",
];
const STRICT_COMMAND_POSITIONALS: &[(&str, usize)] = &[
    ("accept-program", 1),
    ("agents", 0),
    ("purge", 1),
    ("setup-token", 0),
    ("design-login", 0),
    ("apply-project-settings", 0),
];

const IMPORT_UNAVAILABLE: &str =
    "`claude import` is not yet available in this build. Run `claude` and use /mcp or edit ~/.claude/settings.json directly.";
const IMPORT_USAGE: &str =
    "Usage: claude import [codex|gemini|cursor] [--dry-run] [--yes[=<digest>]]\n\nStarts an interactive session and runs /import.";

fn import_available() -> bool {
    config::growthbook_feature("tengu_import") == Some(Value::Bool(true))
}

fn import_shortcut(args: &[String]) -> Option<(&[String], &[String])> {
    let at = args.iter().position(|arg| arg == "import")?;
    let (prefix, rest) = (&args[..at], &args[at + 1..]);
    if prefix.iter().any(|arg| matches!(arg.as_str(), "--" | "-h" | "--help" | "-v" | "-V" | "--version")) {
        return None;
    }
    if !prefix.is_empty() && rest.is_empty() {
        return None;
    }
    let options_only = prefix
        .iter()
        .enumerate()
        .all(|(index, arg)| arg.starts_with('-') || index > 0 && prefix[index - 1].starts_with('-'));
    let import_words = rest.iter().all(|arg| {
        matches!(arg.as_str(), "codex" | "gemini" | "cursor" | "--dry-run" | "--yes") || arg.starts_with("--yes=")
    });
    (options_only && import_words).then_some((prefix, rest))
}

fn updates_disabled() -> bool {
    crate::env_registry::env_bool("DISABLE_UPDATES")
}

const UPDATES_DISABLED: &str =
    "Updates are disabled by your administrator. Contact your IT team to get the latest version.";

const SESSION_VERBS: &[&str] = &["attach", "logs", "stop", "kill", "respawn", "rm"];
const PRESCAN_VALUE_OPTIONS: &[&str] = &[
    "--prefill", "--prefill-b64", "--deep-link-repo", "--deep-link-last-fetch",
    "--deep-link-cwd-b64", "--handle-uri", "--settings", "--managed-settings",
    "--setting-sources", "--client-data-url", "--watch-artifact",
    "--watch-artifact-no-autoreact", "--team-name", "--agent-id", "--agent-name",
    "--agent-color", "--parent-session-id", "--agent-type", "--model", "--agent", "--routine",
    "--effort", "--fast-mode", "--permission-mode", "--inherit-permission-mode",
    "--proactivity", "--debug-file", "--system-prompt", "--system-prompt-file",
    "--append-system-prompt", "--append-system-prompt-file", "--system-prompt-snapshot",
    "--append-subagent-system-prompt", "--append-subagent-system-prompt-file",
    "--plan-mode-instructions", "--permission-prompt-tool", "--permission-prompts",
    "--json-schema", "--fallback-model", "--advisor", "--agents", "--name", "-n",
    "--allowedTools", "--allowed-tools", "--disallowedTools", "--disallowed-tools", "--tools",
    "--add-dir", "--mcp-config", "--betas", "--file", "--channels",
    "--dangerously-load-development-channels", "--plugin-dir", "--plugin-dir-no-mcp",
    "--plugin-url", "--remote-control-session-name-prefix", "--exec", "-m", "--sdk-url",
    "--thinking", "--thinking-display", "--max-thinking-tokens", "--max-turns",
    "--max-budget-usd", "--task-budget", "--autocompact", "--rewind-files",
    "--resume-session-at", "--resume-drops-turn", "--workload", "--output-format",
    "--input-format", "--teammate-mode", "--messaging-socket-path", "--session-id",
    "--environment", "--pool", "--ref", "--on-branch", "--correlation-id",
    "--forward-home-settings", "--project-config-root", "--attach-serve", "--runner-declares",
    "--initialize-fields", "--lead-verify-key", "--launch-model-request", "--metadata",
    "--tree-ready-file", "--instruction-dirs", "--session-began-as-copy", "--checkout-stand-in",
];
const PRESCAN_VARIADIC_OPTIONS: &[&str] = &[
    "--checkout-stand-in",
    "--allowedTools", "--allowed-tools", "--disallowedTools", "--disallowed-tools", "--tools",
    "--add-dir", "--mcp-config", "--betas", "--file", "--channels",
    "--dangerously-load-development-channels",
];
const PRESCAN_OPTIONAL_VALUE_OPTIONS: &[&str] = &[
    "-d", "--debug", "-r", "--resume", "--from-pr", "-w", "--worktree", "--teleport", "--cloud",
    "--remote", "--project", "--remote-control", "--rc", "--prompt-suggestions",
];
const PRESCAN_FLAGS: &[&str] = &[
    "-d2e", "--debug-to-stderr", "--verbose", "-p", "--print", "--bare", "--safe-mode", "--init",
    "--init-only", "--maintenance", "--include-hook-events", "--include-partial-messages",
    "--forward-subagent-text", "--session-mirror", "--await-claim", "--await-initialize",
    "--managed-settings-in-initialize",
    "--dangerously-skip-permissions", "--allow-dangerously-skip-permissions",
    "--replay-user-messages", "--host-auth-is-org-sign-in", "--enable-auth-status",
    "--restricted", "--allow-other-models", "--exclude-dynamic-system-prompt-sections",
    "--include-unsupported-models", "-c", "--continue", "--fork-session", "--deep-link-origin",
    "--no-session-persistence", "--reply-on-resume", "--ide", "--desktop", "--strict-mcp-config",
    "--disable-slash-commands", "--chrome", "--no-chrome", "--tmux", "--enable-auto-mode", "--bg",
    "--background", "--brief", "--ax-screen-reader", "--plan-mode-required", "--hard-fail",
    "--ignore-persisted-trust", "--hold-repository-while-parked", "--allow-account-switch",
];

fn prescan_is_option(arg: &str) -> bool {
    arg.len() > 1 && arg.starts_with('-')
}

fn prescan_option_end(args: &[String], index: usize) -> usize {
    let arg = args[index].as_str();
    if PRESCAN_OPTIONAL_VALUE_OPTIONS.contains(&arg) {
        return if args.get(index + 1).is_some_and(|next| !prescan_is_option(next)) { index + 1 } else { index };
    }
    if !PRESCAN_VALUE_OPTIONS.contains(&arg) {
        return index;
    }
    let mut end = index + 1;
    if PRESCAN_VARIADIC_OPTIONS.contains(&arg) {
        while end + 1 < args.len() && !prescan_is_option(&args[end + 1]) {
            end += 1;
        }
    }
    end
}

fn prescan_allows(arg: &str) -> bool {
    let refused = matches!(
        arg,
        "-p" | "--print" | "--bg" | "--background" | "--routine" | "-h" | "--help" | "-v" | "-V" | "--version"
    ) || arg.starts_with("--routine=")
        || arg.len() > 2 && arg.starts_with('-') && arg[1..].bytes().all(|b| b.is_ascii_alphabetic());
    if refused {
        return false;
    }
    if PRESCAN_FLAGS.contains(&arg) {
        return true;
    }
    let name = arg.split_once('=').map_or(arg, |(name, _)| name);
    PRESCAN_VALUE_OPTIONS.contains(&name) && !matches!(name, "--exec" | "-m" | "--handle-uri")
        || PRESCAN_OPTIONAL_VALUE_OPTIONS.contains(&name)
}

fn session_verb_index(args: &[String]) -> Option<usize> {
    let mut index = 0;
    let verb = loop {
        let arg = args.get(index)?;
        if arg == "--" {
            break index + 1;
        }
        if !prescan_is_option(arg) {
            break index;
        }
        index = prescan_option_end(args, index) + 1;
    };
    let word = args.get(verb)?.as_str();
    if !SESSION_VERBS.contains(&word) {
        return None;
    }
    if verb == 0 {
        return Some(0);
    }
    if std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg") || args[verb - 1] == "--" {
        return None;
    }
    let target = args.get(verb + 1)?;
    let literal_id = target.len() == 8 && target.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
    if !(literal_id || word == "respawn" && target == "--all") {
        return None;
    }
    let mut index = 0;
    while index < verb {
        if !prescan_allows(&args[index]) {
            return None;
        }
        index = prescan_option_end(args, index) + 1;
    }
    Some(verb)
}

const HIDDEN_OPTIONS: &[(&str, &str)] = &[
    ("max-turns", "--max-turns <turns>"),
    ("permission-prompt-tool", "--permission-prompt-tool <tool>"),
    ("system-prompt-file", "--system-prompt-file <file>"),
    ("append-system-prompt-file", "--append-system-prompt-file <file>"),
    ("sdk-url", "--sdk-url <url>"),
    ("init-only", "--init-only"),
    ("init", "--init"),
    ("maintenance", "--maintenance"),
    ("reply-on-resume", "--reply-on-resume"),
    ("allow-account-switch", "--allow-account-switch"),
    ("rewind-files", "--rewind-files <user-message-id>"),
    ("prefill", "--prefill <text>"),
    ("remote", "--remote, --cloud [description|session_id|url]"),
    ("managed-settings", "--managed-settings <json>"),
    ("await-initialize", "--await-initialize"),
    ("managed-settings-in-initialize", "--managed-settings-in-initialize"),
    ("initialize-fields", "--initialize-fields <names>"),
    ("instruction-dirs", "--instruction-dirs <json>"),
    ("launch-model-request", "--launch-model-request <request>"),
    ("lead-verify-key", "--lead-verify-key <time.key>"),
    ("session-began-as-copy", "--session-began-as-copy <value>"),
    ("tree-ready-file", "--tree-ready-file <file>"),
    ("metadata", "--metadata <key=value>"),
    ("project-config-root", "--project-config-root <dir>"),
    ("checkout-stand-in", "--checkout-stand-in <checkout-and-folder...>"),
    ("stand-in-rules-from-checkout", "--stand-in-rules-from-checkout"),
    ("run-setup-script", "--run-setup-script"),
    ("debug-to-stderr", "-d2e, --debug-to-stderr"),
    ("session-mirror", "--session-mirror"),
    ("await-claim", "--await-claim"),
    ("thinking", "--thinking <mode>"),
    ("thinking-display", "--thinking-display <display>"),
    ("max-thinking-tokens", "--max-thinking-tokens <tokens>"),
    ("task-budget", "--task-budget <tokens>"),
    ("enable-auth-status", "--enable-auth-status"),
    ("append-subagent-system-prompt", "--append-subagent-system-prompt <prompt>"),
    ("append-subagent-system-prompt-file", "--append-subagent-system-prompt-file <file>"),
    ("plan-mode-instructions", "--plan-mode-instructions <instructions>"),
    ("inherit-permission-mode", "--inherit-permission-mode <mode>"),
    ("watch-artifact", "--watch-artifact <artifact>"),
    ("watch-artifact-no-autoreact", "--watch-artifact-no-autoreact <artifact>"),
    ("deep-link-origin", "--deep-link-origin"),
    ("deep-link-repo", "--deep-link-repo <slug>"),
    ("deep-link-last-fetch", "--deep-link-last-fetch <ms>"),
    ("prefill-b64", "--prefill-b64 <b64>"),
    ("deep-link-cwd-b64", "--deep-link-cwd-b64 <b64>"),
    ("resume-session-at", "--resume-session-at <message id>"),
    ("resume-drops-turn", "--resume-drops-turn <message id>"),
    ("include-unsupported-models", "--include-unsupported-models"),
    ("fast-mode", "--fast-mode <on|off>"),
    ("workload", "--workload <tag>"),
    ("client-data-url", "--client-data-url <url>"),
    ("allow-other-models", "--allow-other-models"),
    ("host-auth-is-org-sign-in", "--host-auth-is-org-sign-in"),
    ("ignore-persisted-trust", "--ignore-persisted-trust"),
    ("plugin-dir-no-mcp", "--plugin-dir-no-mcp <path>"),
    ("advisor", "--advisor <model>"),
    ("enable-auto-mode", "--enable-auto-mode"),
    ("proactivity", "--proactivity <level>"),
    ("prompt-suggestions", "--prompt-suggestions [value]"),
    ("agents-view-if-allowed", "--agents-view-if-allowed"),
    ("messaging-socket-path", "--messaging-socket-path <path>"),
    ("channels", "--channels <servers...>"),
    ("dangerously-load-development-channels", "--dangerously-load-development-channels <servers...>"),
    ("agent-id", "--agent-id <id>"),
    ("agent-name", "--agent-name <name>"),
    ("team-name", "--team-name <name>"),
    ("agent-color", "--agent-color <color>"),
    ("plan-mode-required", "--plan-mode-required"),
    ("parent-session-id", "--parent-session-id <id>"),
    ("teammate-mode", "--teammate-mode <mode>"),
    ("agent-type", "--agent-type <type>"),
    ("runner-declares", "--runner-declares <names>"),
    ("hold-repository-while-parked", "--hold-repository-while-parked"),
    ("forward-home-settings", "--forward-home-settings <true|false>"),
    ("attach-serve", "--attach-serve <session_id>"),
    ("pool", "--pool <pool_id>"),
    ("correlation-id", "--correlation-id <id>"),
    ("ref", "--ref <ref>"),
    ("on-branch", "--on-branch <branch>"),
    ("rc", "--rc [name]"),
];

const HIDDEN_SUBCOMMAND_OPTIONS: &[(&str, &str)] = &[
    ("mcp", "xaa"),
    ("add", "from-link"),
    ("add", "resolve-only"),
    ("list", "locked-off"),
    ("list", "cowork"),
];

fn hidden_subcommand_option(path: &[String], name: &str) -> bool {
    let marketplace_add = path.len() == 3
        && matches!(path[0].as_str(), "plugin" | "plugins")
        && path[1] == "marketplace";
    HIDDEN_SUBCOMMAND_OPTIONS.iter().any(|(tail, flag)| *flag == name && match *tail {
        "mcp" => path.first().map(String::as_str) == Some("mcp"),
        "list" => path.len() == 2 && matches!(path[0].as_str(), "plugin" | "plugins") && path[1] == "list",
        _ => marketplace_add && path.last().map(String::as_str) == Some(*tail),
    })
}

#[derive(Clone)]
struct OptSpec {
    flags: String,
    required: bool,
    optional: bool,
    variadic: bool,
}

struct OptionSurface {
    specs: HashMap<String, OptSpec>,
    shorts: HashMap<char, OptSpec>,
    candidates: Vec<String>,
    required_args: Vec<String>,
    subcommands: Vec<String>,
    /// The usage names an operand besides `[command]` (`plugin eval [target]`):
    /// commander hands a word that is not a subcommand to the action.
    operands: bool,
}

impl OptionSurface {
    fn parse(help: &str) -> Self {
        let mut surface = OptionSurface {
            specs: HashMap::new(),
            shorts: HashMap::new(),
            candidates: Vec::new(),
            required_args: Vec::new(),
            subcommands: Vec::new(),
            operands: false,
        };
        if let Some(usage) = help.lines().find(|line| line.starts_with("Usage:")) {
            // Only a `<value>` that is not an option's argument is a required
            // positional: `[--discard-unpushed <commit>@<worktree-id>]` names
            // an option value, not a missing argument.
            let mut previous_option = false;
            for token in usage.split_whitespace() {
                let bare = token.trim_start_matches('[').trim_end_matches(']');
                if bare.starts_with('-') {
                    previous_option = true;
                    continue;
                }
                let operand = token.trim_matches(['[', ']', '<', '>']).trim_end_matches("...");
                if token.starts_with(['[', '<']) && !previous_option && !matches!(operand, "options" | "command") {
                    surface.operands = true;
                }
                if bare.starts_with('<') && !previous_option {
                    surface.required_args.push(
                        bare.trim_start_matches('<')
                            .trim_end_matches('>')
                            .trim_end_matches("...")
                            .to_string(),
                    );
                }
                previous_option = false;
            }
        }
        let mut in_commands = false;
        for line in help.lines() {
            if line.starts_with("Commands:") {
                in_commands = true;
                continue;
            }
            if in_commands {
                if line.trim().is_empty() || !line.starts_with("  ") {
                    in_commands = false;
                    continue;
                }
                // A wrapped description continues on a deeper-indented line.
                if line.starts_with("   ") {
                    continue;
                }
                if let Some(name) = line.split_whitespace().next() {
                    for alias in name.split('|') {
                        surface.subcommands.push(alias.to_string());
                    }
                }
            }
        }
        for line in help.lines() {
            if !line.starts_with("  -") {
                continue;
            }
            // The flag spec ends at the first run of two spaces; the rest is prose.
            let trimmed = line[2..].trim_end();
            let spec_end = trimmed.find("  ").unwrap_or(trimmed.len());
            let spec = trimmed[..spec_end].trim_end().to_string();
            let required = spec.contains('<');
            let optional = !required && spec.contains('[');
            let variadic = spec.contains("...");
            let mut last_long: Option<String> = None;
            let mut rest = spec.as_str();
            while !rest.is_empty() {
                if let Some(tail) = rest.strip_prefix("--") {
                    let end = tail
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '-'))
                        .unwrap_or(tail.len());
                    let name = &tail[..end];
                    if name.is_empty() {
                        break;
                    }
                    surface.specs.insert(
                        name.to_string(),
                        OptSpec {
                            flags: spec.clone(),
                            required,
                            optional,
                            variadic,
                        },
                    );
                    last_long = Some(name.to_string());
                    rest = &tail[end..];
                } else if rest.starts_with('-')
                    && rest.chars().nth(1).is_some_and(|c| c.is_ascii_alphabetic())
                {
                    surface.shorts.insert(
                        rest.chars().nth(1).unwrap(),
                        OptSpec {
                            flags: spec.clone(),
                            required,
                            optional,
                            variadic,
                        },
                    );
                    rest = &rest[2..];
                } else {
                    rest = &rest[1..];
                }
            }
            if let Some(name) = last_long {
                surface.candidates.push(name);
            }
        }
        surface
    }

    fn main_surface() -> Self {
        let mut surface = OptionSurface::parse(crate::bundled_assets::HELP);
        for (name, flags) in HIDDEN_OPTIONS {
            surface.specs.insert(
                (*name).to_string(),
                OptSpec {
                    flags: (*flags).to_string(),
                    required: flags.contains('<'),
                    optional: !flags.contains('<') && flags.contains('['),
                    variadic: flags.contains("..."),
                },
            );
        }
        surface
    }
}

// Locate Commander's first positional after consuming root option values;
// `-p`/`--print` leaves the whole argv to the root command.
fn root_positional_index(args: &[String]) -> (Option<usize>, bool, bool) {
    let surface = OptionSurface::main_surface();
    let mut i = 0;
    let mut positional_only = false;
    let mut help = false;
    let mut version = false;
    while i < args.len() {
        let arg = &args[i];
        if !positional_only && arg == "--" {
            positional_only = true;
        } else if !positional_only && arg.starts_with("--") {
            let (name, inline) = arg[2..].split_once('=').map_or((&arg[2..], false), |(name, _)| (name, true));
            help |= name == "help" && !inline;
            version |= name == "version" && !inline;
            if name == "print" {
                return (None, help, version);
            }
            if let Some(spec) = surface.specs.get(name) {
                if !inline && (spec.required || spec.optional && args.get(i + 1).is_some_and(|v| !v.starts_with('-'))) {
                    i += 1;
                }
                if spec.variadic && !inline {
                    while args.get(i + 1).is_some_and(|v| !v.starts_with('-')) {
                        i += 1;
                    }
                }
            }
        } else if !positional_only && arg.starts_with('-') && arg != "-" {
            let chars: Vec<char> = arg.chars().skip(1).collect();
            for (index, ch) in chars.iter().enumerate() {
                help |= *ch == 'h' && index + 1 == chars.len();
                version |= *ch == 'v';
                if *ch == 'p' {
                    return (None, help, version);
                }
                if let Some(spec) = surface.shorts.get(ch) {
                    if spec.required || spec.optional {
                        if index + 1 == chars.len()
                            && (spec.required || args.get(i + 1).is_some_and(|v| !v.starts_with('-')))
                        {
                            i += 1;
                        }
                        if spec.variadic {
                            while args.get(i + 1).is_some_and(|v| !v.starts_with('-')) {
                                i += 1;
                            }
                        }
                        break;
                    }
                }
            }
        } else {
            return (Some(i), help, version);
        }
        i += 1;
    }
    (None, help, version)
}

fn root_subcommand_index(args: &[String]) -> (Option<usize>, bool, bool) {
    root_subcommand_index_for_session(args, std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg"))
}

fn root_subcommand_index_for_session(args: &[String], background: bool) -> (Option<usize>, bool, bool) {
    let (positional, help, version) = root_positional_index(args);
    let command = positional.filter(|&index| {
        !(background && index > 0 && args[index - 1] == "--") && is_root_subcommand(args, index)
    });
    (command, help, version)
}

fn is_root_subcommand(args: &[String], index: usize) -> bool {
    let arg = args[index].as_str();
    matches!(arg, "remote-control" | "rc") || SUBCOMMANDS.contains(&arg) && !session_verb_is_prompt(args, index)
}

fn session_verb_is_prompt(args: &[String], index: usize) -> bool {
    index > 0 && SESSION_VERBS.contains(&args[index].as_str()) && session_verb_index(args) != Some(index)
}

fn option_occurrences(args: &[String], surface: &OptionSurface) -> Vec<(String, Option<String>)> {
    let mut options = Vec::new();
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if arg == "--" {
            break;
        }
        if let Some(rest) = arg.strip_prefix("--") {
            let (name, inline) = rest.split_once('=').map_or((rest, None), |(name, value)| (name, Some(value)));
            if let Some(spec) = surface.specs.get(name) {
                let mut value = inline.map(str::to_owned);
                if value.is_none() && (spec.required || spec.optional)
                    && args.get(i + 1).is_some_and(|next| spec.required || !next.starts_with('-'))
                {
                    i += 1;
                    value = Some(args[i].clone());
                }
                options.push((name.to_string(), value));
                if spec.variadic && inline.is_none() {
                    while args.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                        i += 1;
                        options.push((name.to_string(), Some(args[i].clone())));
                    }
                }
            }
        } else if arg.starts_with('-') && arg != "-" {
            let chars: Vec<char> = arg.chars().skip(1).collect();
            for (index, ch) in chars.iter().enumerate() {
                if let Some(spec) = surface.shorts.get(ch) {
                    if spec.required || spec.optional {
                        if index + 1 == chars.len()
                            && args.get(i + 1).is_some_and(|next| spec.required || !next.starts_with('-'))
                        {
                            i += 1;
                        }
                        if spec.variadic {
                            while args.get(i + 1).is_some_and(|next| !next.starts_with('-')) {
                                i += 1;
                            }
                        }
                        break;
                    }
                }
            }
        }
        i += 1;
    }
    options
}

fn settings_option_error(value: &str) -> Option<String> {
    let trimmed = value.trim();
    if trimmed.starts_with('{') && trimmed.ends_with('}') {
        return serde_json::from_str::<Value>(value)
            .err()
            .map(|_| "Error: Invalid JSON provided to --settings".to_string());
    }
    let path = std::path::Path::new(value);
    let path = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().ok()?.join(path)
    };
    if !path.exists() {
        return Some(format!("Error: Settings file not found: {}", path.display()));
    }
    let recorded = std::env::var(bridge::settings_binding::VARIABLE).ok();
    bridge::settings_binding::refusal(value, recorded.as_deref())
}

fn json_kind(value: &Value) -> &'static str {
    match value {
        Value::Null => "null",
        Value::Bool(_) => "boolean",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    }
}

fn json_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(value) => *value,
        Value::Number(value) => value.as_f64().is_some_and(|number| number != 0.0),
        Value::String(value) => !value.is_empty(),
        _ => true,
    }
}

fn mcp_config_errors(configs: &[String], cwd: &std::path::Path) -> Vec<String> {
    let mut errors = Vec::new();
    for config in configs {
        let inline = serde_json::from_str::<Value>(config).ok().filter(json_truthy);
        let value = if let Some(value) = inline {
            value
        } else {
            let path = cwd.join(config);
            if !path.exists() {
                errors.push(format!("MCP config file not found: {}", path.display()));
                continue;
            }
            let value = std::fs::read_to_string(&path).ok()
                .and_then(|text| serde_json::from_str::<Value>(&text).ok())
                .filter(json_truthy);
            let Some(value) = value else {
                errors.push("MCP config is not a valid JSON".to_string());
                continue;
            };
            value
        };
        let Some(object) = value.as_object() else {
            errors.push(format!("Invalid input: expected object, received {}", json_kind(&value)));
            continue;
        };
        match object.get("mcpServers") {
            Some(Value::Object(_)) => {}
            Some(value) => errors.push(format!(
                "mcpServers: Invalid input: expected record, received {}",
                json_kind(value)
            )),
            None => errors.push("mcpServers: Invalid input: expected record, received undefined".to_string()),
        }
    }
    errors
}

fn suggest_similar(word: &str, candidates: &[String]) -> Vec<String> {
    let word: Vec<_> = word.chars().collect();
    let mut best_distance = suggestion::MAX_DISTANCE;
    let mut close: Vec<&String> = Vec::new();
    for candidate in candidates {
        let length = candidate.chars().count();
        if length <= 1 || word.len().abs_diff(length) > best_distance {
            continue;
        }
        let distance = suggestion::distance(&word, candidate.chars(), best_distance, true);
        let longest = word.len().max(length);
        let similarity = (longest as f64 - distance as f64) / longest as f64;
        if similarity > 0.4 {
            if distance < best_distance {
                best_distance = distance;
                close.clear();
                close.push(candidate);
            } else if distance == best_distance {
                close.push(candidate);
            }
        }
    }
    close.sort();
    close.dedup();
    close.into_iter().cloned().collect()
}

fn unknown_option(flag: &str, surface: &OptionSurface) -> String {
    let mut message = format!("error: unknown option '--{flag}'");
    let close = suggest_similar(flag, &surface.candidates);
    if close.len() > 1 {
        let list: Vec<String> = close.iter().map(|c| format!("--{c}")).collect();
        message.push_str(&format!("\n(Did you mean one of {}?)", list.join(", ")));
    } else if let Some(candidate) = close.first() {
        message.push_str(&format!("\n(Did you mean --{candidate}?)"));
    }
    message
}

fn invalid_choice(name: &str, flags: &str, value: &str) -> Option<String> {
    if matches!(name, "permission-mode" | "inherit-permission-mode") && value == "default" {
        return None;
    }
    let choices: &[&str] = match name {
        "output-format" => &["text", "json", "stream-json"],
        "thinking" => &["enabled", "adaptive", "disabled"],
        "thinking-display" => &["summarized", "omitted", "highlights"],
        "input-format" => &["text", "stream-json"],
        "permission-mode" | "inherit-permission-mode" => &[
            "acceptEdits",
            "auto",
            "bypassPermissions",
            "manual",
            "dontAsk",
            "plan",
        ],
        "permission-prompts" => &["host", "none"],
        "system-prompt-snapshot" => &["on", "off"],
        "teammate-mode" => &["auto", "tmux", "iterm2", "in-process"],
        "forward-home-settings" => &["true", "false", "1", "0"],
        "proactivity" => &["ask", "default", "proactive"],
        "prompt-suggestions" => &["true", "false", "1", "0", "yes", "no", "on", "off"],
        "initialize-fields" => {
            return startup_guards::initialize_fields_error(value)
                .map(|reason| format!("error: option '{flags}' argument '{value}' is invalid. {reason}"));
        }
        "instruction-dirs" => {
            return startup_guards::instruction_dirs_error(value)
                .map(|reason| format!("error: option '{flags}' argument '{value}' is invalid. {reason}"));
        }
        "autocompact" => {
            if compact::parse_window_flag(value).is_some() {
                return None;
            }
            return Some(format!(
                "error: option '{flags}' argument '{value}' is invalid. It must be 'auto', or at least 100k (e.g. 500k, 200000, or 200 as shorthand)"
            ));
        }
        _ => return None,
    };
    if choices.contains(&value) {
        return None;
    }
    Some(format!(
        "error: option '{flags}' argument '{value}' is invalid. Allowed choices are {}.",
        choices.join(", ")
    ))
}

/// The run's turn limit as the reference resolves it (2.1.337 `egc` at
/// 323278049 [337-flow]; 2.1.346 keeps its message at 79914328):
/// `--max-turns` as given, else `CLAUDE_CODE_MAX_TURNS` when it reads as a
/// positive integer, else none: without either a run has no turn limit.
fn resolved_max_turns(flag: Option<f64>, env: Option<&str>) -> Result<Option<f64>, String> {
    if flag.is_some() {
        return Ok(flag);
    }
    let Some(value) = env.map(str::trim).filter(|value| !value.is_empty()) else {
        return Ok(None);
    };
    // `Number`, then digits grouped by one separator (2.1.337 `Yye` at 323275090).
    let mut turns = daemon_client::js_number(value);
    if turns.is_nan() && value.encode_utf16().count() <= 32 && agents::digit_groups(value) {
        turns = daemon_client::js_number(&value.replace(['_', ',', '\u{A0}', '\u{202F}', ' '], ""));
    }
    if turns.is_finite() && turns.fract() == 0.0 && turns > 0.0 {
        Ok(Some(turns))
    } else {
        Err(format!("CLAUDE_CODE_MAX_TURNS must be a positive integer; got \"{value}\""))
    }
}

/// The rounds a limit allows. The reference checks the limit after a round
/// (`if (maxTurns && turnCount > maxTurns)`), so `0` sets none, every other
/// limit allows at least one round, and a fraction allows its whole part.
fn turn_limit(turns: Option<f64>) -> usize {
    match turns {
        Some(turns) if turns != 0.0 && !turns.is_nan() => turns.floor().max(1.0) as usize,
        _ => usize::MAX,
    }
}

#[cfg(test)]
mod turn_limit_tests {
    use super::{resolved_max_turns, turn_limit};

    #[test]
    fn a_print_run_has_no_turn_limit_unless_one_is_given() {
        assert_eq!(resolved_max_turns(None, None), Ok(None));
        assert_eq!(resolved_max_turns(None, Some("  ")), Ok(None));
        assert_eq!(turn_limit(None), usize::MAX);
        assert_eq!(turn_limit(Some(0.0)), usize::MAX);
        assert_eq!(turn_limit(Some(f64::INFINITY)), usize::MAX);
        assert_eq!((turn_limit(Some(2.0)), turn_limit(Some(2.5)), turn_limit(Some(0.5)), turn_limit(Some(-1.0))), (2, 2, 1, 1));
        assert_eq!(turn_limit(Some(1001.0)), 1001);
    }

    #[test]
    fn the_flag_wins_and_the_variable_reads_as_a_javascript_number() {
        assert_eq!(resolved_max_turns(Some(3.0), Some("abc")), Ok(Some(3.0)));
        assert_eq!(resolved_max_turns(Some(0.0), Some("2")), Ok(Some(0.0)));
        for (value, turns) in [(" 2 ", 2.0), ("2.0", 2.0), ("1e1", 10.0), ("0x10", 16.0), ("1,000", 1000.0), ("1_000", 1000.0)] {
            assert_eq!(resolved_max_turns(None, Some(value)), Ok(Some(turns)), "{value:?}");
        }
        for value in ["abc", "0", "-2", "2.5", "Infinity", "1,00"] {
            assert_eq!(
                resolved_max_turns(None, Some(value)),
                Err(format!("CLAUDE_CODE_MAX_TURNS must be a positive integer; got \"{}\"", value.trim())),
                "{value:?}"
            );
        }
    }
}

fn validate_numeric_root_options(argv: &[String]) {
    let mut i = 1;
    while i < argv.len() {
        let arg = argv[i].as_str();
        if arg == "--" {
            break;
        }
        let (opt, val, advance) = if let Some(v) = arg.strip_prefix("--max-turns=") {
            ("--max-turns", Some(v), 1)
        } else if arg == "--max-turns" {
            ("--max-turns", argv.get(i + 1).map(String::as_str), 2)
        } else if let Some(v) = arg.strip_prefix("--max-budget-usd=") {
            ("--max-budget-usd", Some(v), 1)
        } else if arg == "--max-budget-usd" {
            ("--max-budget-usd", argv.get(i + 1).map(String::as_str), 2)
        } else if let Some(v) = arg.strip_prefix("--max-thinking-tokens=") {
            ("--max-thinking-tokens", Some(v), 1)
        } else if arg == "--max-thinking-tokens" {
            ("--max-thinking-tokens", argv.get(i + 1).map(String::as_str), 2)
        } else if let Some(v) = arg.strip_prefix("--task-budget=") {
            ("--task-budget", Some(v), 1)
        } else if arg == "--task-budget" {
            ("--task-budget", argv.get(i + 1).map(String::as_str), 2)
        } else {
            i += 1;
            continue;
        };
        if let Some(raw) = val {
            match opt {
                "--max-turns" => {
                    if raw.trim().parse::<f64>().is_err() {
                        eprintln!("error: option '--max-turns <turns>' argument '{raw}' is invalid. must be a number");
                        std::process::exit(1);
                    }
                }
                "--max-thinking-tokens" => {
                    if crate::daemon_client::js_number(raw).is_nan() {
                        eprintln!("error: option '--max-thinking-tokens <tokens>' argument '{raw}' is invalid. must be a number");
                        std::process::exit(1);
                    }
                }
                "--task-budget" => {
                    if task_budget_tokens(raw).is_err() {
                        eprintln!("error: option '--task-budget <tokens>' argument '{raw}' is invalid. --task-budget must be a positive integer");
                        std::process::exit(1);
                    }
                }
                "--max-budget-usd" => {
                    let ok = raw.parse::<f64>().is_ok_and(|n| n.is_finite() && n > 0.0);
                    if !ok {
                        eprintln!("error: option '--max-budget-usd <amount>' argument '{raw}' is invalid. --max-budget-usd must be a number greater than 0");
                        std::process::exit(1);
                    }
                }
                _ => {}
            }
        }
        i += advance;
    }
}

fn task_budget_tokens(value: &str) -> Result<u64, String> {
    let number = crate::daemon_client::js_number(value);
    (number.is_finite() && number > 0.0 && number.fract() == 0.0 && number <= u64::MAX as f64)
        .then_some(number as u64)
        .ok_or_else(|| "--task-budget must be a positive integer".to_string())
}

fn marketplace_help(sub: &str) -> Option<&'static str> {
    match sub {
        "add" => Some(include_str!("../assets/subhelp/plugin_marketplace_add.txt")),
        "list" => Some(include_str!("../assets/subhelp/plugin_marketplace_list.txt")),
        "remove" | "rm" => Some(include_str!("../assets/subhelp/plugin_marketplace_remove.txt")),
        "update" => Some(include_str!("../assets/subhelp/plugin_marketplace_update.txt")),
        _ => None,
    }
}

// Help text for a subcommand path: `[cmd]` or `[cmd, sub]` reuse nested_help;
// deeper groups (+ the marketplace leaves) are listed here.
fn deeper_help(path: &[String], arg: &str) -> Option<&'static str> {
    match (path.first().map(String::as_str), path.get(1).map(String::as_str)) {
        (Some(cmd), None) => nested_help(cmd, arg).map(|(help, _)| help),
        (Some("plugin" | "plugins"), Some("marketplace")) => marketplace_help(arg),
        (Some("plugin" | "plugins"), Some("eval")) if arg == "init" => Some(include_str!("../assets/subhelp/plugin_eval_init.txt")),
        (Some("mcp"), Some("xaa")) if mcp_login::xaa::enabled() => mcp_login::xaa::help(arg),
        _ => None,
    }
}

fn check_unknown_options(args: &[String]) -> Option<String> {
    let mut surface = OptionSurface::main_surface();
    let command_index = root_subcommand_index(args).0;
    let mut stage = 0u8; // 0 = main command, 1 = subcommand, 2 = nested subcommand
    let mut path: Vec<String> = Vec::new();
    let mut positionals = 0usize;
    let mut options_ended = false;
    let mut i = 0;
    while i < args.len() {
        let arg = &args[i];
        if !options_ended && arg == "--" {
            options_ended = true;
            i += 1;
            continue;
        }
        if !options_ended && arg.starts_with("--") {
            let rest = &arg[2..];
            let (name, inline) = match rest.split_once('=') {
                Some((name, value)) => (name, Some(value)),
                None => (rest, None),
            };
            if name.is_empty() {
                i += 1;
                continue;
            }
            // Accepted, undocumented flags are invisible to the help surface.
            if hidden_subcommand_option(&path, name) {
                i += 1;
                continue;
            }
            let Some(spec) = surface.specs.get(name).cloned() else {
                return Some(unknown_option(rest, &surface));
            };
            if spec.required || spec.optional {
                let value = match inline {
                    Some(value) => Some(value.to_string()),
                    None if i + 1 < args.len() && (spec.required || !args[i + 1].starts_with('-')) => {
                        i += 1;
                        Some(args[i].clone())
                    }
                    None => None,
                };
                if value.is_none() && spec.required {
                    return Some(format!("error: option '{}' argument missing", spec.flags));
                }
                if spec.variadic && inline.is_none() {
                    // An inline value completes the option. Space-separated
                    // values keep consuming positionals until another option.
                    while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                        i += 1;
                    }
                }
                if let Some(value) = value {
                    if let Some(message) = invalid_choice(name, &spec.flags, &value) {
                        return Some(message);
                    }
                }
            } else if inline.is_some() {
                return Some(unknown_option(rest, &surface));
            }
        } else if !options_ended && arg.len() > 1 && arg.starts_with('-') {
            let chars: Vec<char> = arg.chars().skip(1).collect();
            let mut index = 0;
            while index < chars.len() {
                let ch = chars[index];
                let Some(spec) = surface.shorts.get(&ch).cloned() else {
                    let rest: String = chars[index..].iter().collect();
                    return Some(format!("error: unknown option '-{rest}'"));
                };
                if spec.required {
                    if index + 1 == chars.len() {
                        if i + 1 < args.len() {
                            i += 1;
                        } else {
                            return Some(format!("error: option '{}' argument missing", spec.flags));
                        }
                    }
                    if spec.variadic {
                        while i + 1 < args.len() && !args[i + 1].starts_with('-') {
                            i += 1;
                        }
                    }
                    break;
                }
                if spec.optional {
                    break;
                }
                index += 1;
            }
        } else if stage == 0 {
            if command_index == Some(i) {
                stage = 1;
                path.push(arg.clone());
                positionals = 0;
                surface = OptionSurface::parse(subcommand_help(arg).unwrap_or(""));
            }
        } else if !surface.subcommands.is_empty() {
            if arg == "test" && matches!(path.as_slice(), [first] if first == "plugin" || first == "plugins") {
                return None;
            }
            if let Some(help) = deeper_help(&path, arg) {
                stage = stage.saturating_add(1);
                path.push(arg.clone());
                positionals = 0;
                surface = OptionSurface::parse(help);
            } else if surface.subcommands.iter().any(|name| name == arg) {
                // A registered subcommand whose help was not captured; its option
                // surface is unknown, so stop validating rather than guess.
                return None;
            } else if surface.operands {
                positionals += 1;
            } else {
                let mut message = format!("error: unknown command '{arg}'");
                let close = suggest_similar(arg, &surface.subcommands);
                if close.len() > 1 {
                    message.push_str(&format!(
                        "\n(Did you mean one of {}?)",
                        close.join(", ")
                    ));
                } else if let Some(candidate) = close.first() {
                    message.push_str(&format!("\n(Did you mean {candidate}?)"));
                }
                return Some(message);
            }
        } else {
            positionals += 1;
        }
        i += 1;
    }
    if stage > 0 {
        if let Some((name, maximum)) = STRICT_COMMAND_POSITIONALS.iter()
            .find(|(name, _)| Some(*name) == path.first().map(String::as_str))
        {
            if positionals > *maximum {
                let argument = if *maximum == 1 { "argument" } else { "arguments" };
                return Some(format!(
                    "error: too many arguments for '{name}'. Expected {maximum} {argument} but got {positionals}."
                ));
            }
        }
        if let Some(missing) = surface.required_args.get(positionals) {
            return Some(format!("error: missing required argument '{missing}'"));
        }
    }
    None
}

fn main() {
    if let Err(error) = security_settings::initialize() {
        eprintln!("Cannot load security.json ({}). Check the absolute profile path, file permissions and settings format.", error.kind());
        std::process::exit(1);
    }
    execution_policy::initialize();
    privacy::initialize();
    argv::take_claimed();
    // OSC 7577: the terminal's resume token leaves the environment while
    // the process has one thread, so nothing it starts in any mode (shells,
    // hooks, MCP servers, subagents, editors) inherits it.
    terminal_io::program_resume::capture_token();
    runner::reply_gate::capture();
    if security_settings::current().offline() {
        let args: Vec<_> = std::env::args_os().skip(1)
            .map(|arg| arg.into_string().unwrap_or_default()).collect();
        std::process::exit(security_settings::offline_command(&args));
    }
    #[cfg(target_os = "linux")]
    if std::env::var_os("ARGV0").as_deref() == Some(std::ffi::OsStr::new(sandbox::seccomp::ARGV0)) {
        sandbox::seccomp::main(crate::argv::args_os().collect());
    }
    embedded_search::dispatch();
    review_md::note_process_start();
    bash_ast::bare_git::set_linked_worktree_gate(|| config::growthbook_feature("tengu_atomic_garden") != Some(serde_json::Value::Bool(false)));
    if crate::argv::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__code-mode-realm-check")) {
        std::process::exit(code_mode::realm_child::self_check_main());
    }
    if crate::argv::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("__code-mode-realm")) {
        std::process::exit(code_mode::realm_child::child_main(code_mode::precheck::check));
    }
    if crate::argv::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--workflow-js-sandbox-helper")) {
        std::process::exit(workflow_js::helper_main());
    }
    // A background session's terminal host takes its own arguments verbatim.
    if crate::argv::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--bg-pty-host")) {
        if let Some(refusal) = argv_fast::bg_pty_host_refusal() {
            eprintln!("{refusal}");
            std::process::exit(1);
        }
        let args: Vec<String> = crate::argv::args().skip(2).collect();
        std::process::exit(bg_host::run(&args));
    }
    // A warm spare waits for its claim, then becomes the session it names.
    if crate::argv::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--bg-spare")) {
        let args: Vec<String> = crate::argv::args().skip(2).collect();
        std::process::exit(bg_spare::run(&args));
    }
    startup_guards::profile_checkpoint("cli_entry");
    let args = argv_fast::effective_args();
    if let Some(code) = privacy::command(args) {
        std::process::exit(code);
    }
    // A lone version request, the gh shim and the computer-use helper are
    // answered before the working directory is looked at.
    if let Some(code) = argv_fast::entry_early(args) {
        std::process::exit(code);
    }
    // The working directory must exist and be readable before anything else runs.
    if let Some(problem) = startup_guards::cwd_problem() {
        console::error(&problem);
        startup_guards::write_failure_result(&problem, "cwd_unavailable");
        std::process::exit(1);
    }
    if let Some(code) = argv_fast::entry(args) {
        std::process::exit(code);
    }
    if let Some(rest) = daemon_cli::fast_path(args) {
        std::process::exit(daemon_cli::main(rest));
    }
    if args.len() >= 2 && args[0] == "plugin" && args[1] == "test" {
        std::process::exit(plugin_validate::test(&args[2..]).unwrap_or_else(|error| {
            eprintln!("{error}");
            1
        }));
    }
    if matches!(args, [plugin, validate, module, ..] if plugin == "plugin" && validate == "validate" && module == "--module") {
        std::process::exit(plugin_module_check::run(&args[3..]));
    }
    std::env::set_var("NoDefaultCurrentDirectoryInExePath", "1");
    if args.iter().take_while(|arg| arg.as_str() != "--").any(|arg| arg == "--bare") {
        std::env::set_var("CLAUDE_CODE_SIMPLE", "1");
    }
    std::env::set_var("COREPACK_ENABLE_AUTO_PIN", "0");
    let agent = std::env::var("AI_AGENT").unwrap_or_default();
    if agent.is_empty() || agent.starts_with("claude-code_") || agent.starts_with("claude-code/") {
        std::env::set_var("AI_AGENT", format!("claude-code_{}_harness", config::VERSION.replace('.', "-")));
    }
    // `claude --handle-uri <uri>` and the URL-handler app bundle open a
    // deep link's session in a terminal and exit.
    let argv: Vec<String> = crate::argv::args().collect();
    if let Some(code) = deep_link::process_entry(&argv) {
        std::process::exit(code);
    }
    drop(argv);
    // Taken before any thread exists, so nothing the session starts inherits it.
    bg_rv::take_env();
    let worktree_nonce = worktree_hook_cmd::take_nonce(args);
    bg_rv::start();
    // The runtime `#[tokio::main]` builds, and one hook: a worker going idle
    // wakes the screen's loop, which rests while nothing happens and then
    // reads what the tasks that just ran left for it.
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .on_thread_park(crate::tui::wake)
        .build()
        .expect("Failed building the Runtime")
        .block_on(main_async(worktree_nonce));
}

fn run_rewind_files(cwd: &std::path::Path, add_dirs: &[PathBuf], resume: &str, message_id: &str) -> i32 {
    let loaded = match crate::session::load_session(cwd, resume) {
        Ok(loaded) => loaded,
        Err(error) => {
            eprintln!("Error: {error}");
            return 1;
        }
    };
    let is_user = loaded.records.iter().any(|row| {
        row.get("type").and_then(Value::as_str) == Some("user")
            && row.get("uuid").and_then(Value::as_str) == Some(message_id)
    });
    if !is_user {
        eprintln!("Error: --rewind-files requires a user message UUID, but {message_id} is not a user message in this session");
        return 1;
    }
    // The resumed session's working directories: this one and `--add-dir`'s.
    let roots: Vec<std::path::PathBuf> = std::iter::once(cwd.to_path_buf()).chain(add_dirs.iter().map(|dir| config::normalize_lexically(&cwd.join(dir)))).collect();
    let result = crate::checkpoints::rewind_files_at(&loaded.path, cwd, &roots, &loaded.id, message_id, false);
    if !result.can_rewind {
        eprintln!("Error: {}", result.error.unwrap_or_else(|| "Unexpected error".into()));
        return 1;
    }
    if let Some(skipped) = result.skipped_links.filter(|count| *count > 0) {
        eprintln!(
            "Warning: {skipped} tracked {} skipped: {}. Run with --debug for the paths.",
            if skipped == 1 { "path was" } else { "paths were" },
            crate::checkpoints::SKIPPED_LINKS
        );
    }
    println!("Files rewound to state at message {message_id}");
    0
}

async fn main_async(worktree_nonce: Option<String>) {
    crate::tui::mark_process_start();
    // Claude in Chrome's own processes: the MCP server the session starts
    // and the native messaging host Chrome starts (`process.argv[2]`).
    match crate::argv::args().nth(1).as_deref() {
        Some(chrome::MCP_FLAG) => {
            if let Ok(cwd) = std::env::current_dir() {
                config::load_settings(&cwd, None, None, false);
            }
            std::process::exit(chrome::server::run().await);
        }
        Some(chrome::NATIVE_HOST_FLAG) => std::process::exit(chrome::native_host::run().await),
        // `self-hosted-runner` and `self-hosted-agent-proxy` are argv fast
        // paths: nothing else is read first.
        Some("self-hosted-runner") => {
            std::process::exit(runner::runner_command(&argv_fast::effective_args()[1..]).await);
        }
        Some("--args-from-env") if argv_fast::effective_args().first().is_some_and(|arg| arg == "self-hosted-runner") => {
            std::process::exit(runner::runner_command(&argv_fast::effective_args()[1..]).await);
        }
        Some("self-hosted-agent-proxy") => {
            let rest: Vec<String> = crate::argv::args().skip(2).collect();
            std::process::exit(runner::agent_proxy_command(&rest).await);
        }
        _ => {}
    }
    let mut argv: Vec<String> = argv_fast::full_argv();
    // Commander reads `-d2e` as the flag of that name, not as `-d 2e`.
    for arg in argv.iter_mut().skip(1) {
        if arg == "--" {
            break;
        }
        if arg == "-d2e" {
            *arg = "--debug-to-stderr".to_string();
        }
    }
    // `claude import …` becomes the `/import` prompt before commander runs,
    // or is refused while the command is unavailable.
    if let Some((prefix, rest)) = import_shortcut(&argv[1..]) {
        if !import_available() {
            console::cli_error!("{IMPORT_UNAVAILABLE}");
            std::process::exit(1);
        }
        let prompt = std::iter::once("/import").chain(rest.iter().map(String::as_str)).collect::<Vec<_>>().join(" ");
        let rewritten: Vec<String> = std::iter::once(argv[0].clone())
            .chain(prefix.iter().cloned())
            .chain(["--".to_string(), prompt])
            .collect();
        argv = rewritten;
    }
    let tail_owned: Vec<String> = argv.iter().skip(1).cloned().collect();
    let (command_index, root_help, root_version) = root_subcommand_index(&tail_owned);
    let background_launch = command_index.is_some_and(|index| SESSION_VERBS.contains(&tail_owned[index].as_str()))
        || tail_owned
            .iter()
            .take_while(|arg| *arg != "--")
            .any(|arg| matches!(arg.as_str(), "--bg" | "--background" | "--routine") || arg.starts_with("--routine="))
        || worktree_launch::wants_tmux(&tail_owned);
    if background_launch {
        startup_guards::refuse_initialize_beside_background(&tail_owned);
    }
    if early_input::wanted(&tail_owned) {
        early_input::start();
        if command_index.is_some() {
            early_input::stop();
        }
    }
    if let Some(index) = command_index.filter(|index| matches!(tail_owned[*index].as_str(), "remote-control" | "rc")) {
        if let Some(message) = remote_control_prefix_refusal(&tail_owned[..index]) {
            console::cli_error!("{message}");
            std::process::exit(1);
        }
        oauth::populate_account_info().await;
        std::process::exit(cloud::remote_control_command(&tail_owned[index + 1..]).await);
    }
    // `claude remote`, `sync` and `bridge` are Remote Control's other names
    // when first on the line.
    if matches!(tail_owned.first().map(String::as_str), Some("remote" | "sync" | "bridge")) {
        oauth::populate_account_info().await;
        std::process::exit(cloud::remote_control_command(&tail_owned[1..]).await);
    }
    // The VS Code extension's exact argv for the trust record is answered
    // before anything starts.
    if let Some(code) = workspace_trust::fast_path(&tail_owned) {
        std::process::exit(code);
    }
    if code_review_eval::is_invocation(&tail_owned) {
        if let (Some(index), help, version) = root_positional_index(&tail_owned) {
            if tail_owned[index] == "code-review" {
                early_input::stop();
                let prefix = &tail_owned[..index];
                if version {
                    println!("{VERSION} (Claude Code)");
                    std::process::exit(0);
                }
                if help {
                    console::print_help(crate::bundled_assets::HELP);
                    std::process::exit(0);
                }
                if let Some(message) = check_unknown_options(prefix) {
                    if message.starts_with("error: unknown option ") && tail_owned[index..].iter().any(|arg| arg == "--help" || arg == "-h") {
                        console::print_help(crate::bundled_assets::HELP);
                        std::process::exit(0);
                    }
                    eprintln!("{message}");
                    std::process::exit(1);
                }
                let options = option_occurrences(prefix, &OptionSurface::main_surface());
                let value = |key: &str| options.iter().rev().find_map(|(name, value)| (name == key).then_some(value.as_deref()).flatten());
                let settings = value("settings");
                if let Some(message) = settings.and_then(settings_option_error) {
                    console::cli_error!("{message}");
                    std::process::exit(1);
                }
                let bare = options.iter().any(|(name, _)| name == "bare");
                std::process::exit(code_review_eval::main(&tail_owned[index + 1..], settings, value("setting-sources"), bare).await);
            }
        }
    }
    let root_surface = OptionSurface::main_surface();
    let root_end = command_index.unwrap_or(tail_owned.len());
    let root_options = option_occurrences(&tail_owned[..root_end], &root_surface);
    if root_options.iter().any(|(name, _)| name == "run-setup-script") {
        startup_guards::refuse("--run-setup-script is only for starting a cloud session.");
    }
    let agents_command = command_index.is_some_and(|index| tail_owned[index] == "agents");
    if !agents_command && worktree_launch::wants_tmux(&tail_owned) {
        std::process::exit(worktree_launch::tmux_launch(&tail_owned));
    }
    let agent_surface = OptionSurface::parse(subcommand_help("agents").unwrap_or(""));
    let mut settings = root_options.iter().rev()
        .find_map(|(name, value)| (name == "settings").then_some(value.as_deref()).flatten());
    #[cfg(unix)]
    let probe = if command_index.is_none() && !root_help && !root_version && !background_launch {
        code_mode::startup::EarlyProbe::start(settings, &tail_owned, &root_options)
    } else {
        None
    };
    if let Some(index) = command_index {
        if tail_owned[index] == "agents" && (index == 0 || tail_owned[index - 1] != "--") {
            let child_options = option_occurrences(&tail_owned[index + 1..], &agent_surface);
            if let Some(value) = child_options.iter().rev()
                .find_map(|(name, value)| (name == "settings").then_some(value.as_deref()).flatten())
            {
                if let Some(message) = settings_option_error(value) {
                    console::cli_error!("{message}");
                    std::process::exit(1);
                }
                settings = None;
            }
        }
    }
    if let Some(message) = settings.and_then(settings_option_error) {
        console::cli_error!("{message}");
        std::process::exit(1);
    }
    if let Some(index) = command_index {
        let prefix = &tail_owned[..index];
        if root_version {
            println!("{VERSION} (Claude Code)");
            std::process::exit(0);
        }
        if root_help {
            console::print_help(crate::bundled_assets::HELP);
            std::process::exit(0);
        }
        if let Some(message) = check_unknown_options(prefix) {
            if message.starts_with("error: unknown option ")
                && tail_owned[index..].iter().any(|arg| arg == "--help" || arg == "-h") {
                console::print_help(crate::bundled_assets::HELP);
                std::process::exit(0);
            }
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
    // The VS Code settings editors and `claude sandbox` read their own argv:
    // commander reports a missing `--json` before an unknown option, and the
    // root `--settings` / `--setting-sources` still shape the tiers they see.
    if let Some(index) = command_index {
        let word = tail_owned[index].as_str();
        if word == "workspace-trust" {
            std::process::exit(workspace_trust::run(&tail_owned[index + 1..], index > 0 && tail_owned[index - 1] == "--"));
        }
        if editor_edits::is_edit_command(word) || matches!(word, "sandbox" | "worktree-hook") {
            let positional_only = index > 0 && tail_owned[index - 1] == "--";
            let sources = root_options
                .iter()
                .rev()
                .find_map(|(name, value)| (name == "setting-sources").then_some(value.as_deref()).flatten());
            let rest = &tail_owned[index + 1..];
            if word == "worktree-hook" {
                let config_root = root_options.iter().any(|(name, _)| name == "project-config-root");
                let bare = root_options.iter().any(|(name, _)| name == "bare");
                oauth::hold_exit_until_deadline(true, None);
                let code = worktree_hook_cmd::run(
                    rest, positional_only, settings, sources, config_root, bare, worktree_nonce.as_deref(),
                ).await;
                settle_held_refresh().await;
                std::process::exit(code);
            }
            std::process::exit(if word == "sandbox" {
                sandbox_cmd::run(rest, positional_only, settings, sources)
            } else {
                editor_edits::run(word, rest, positional_only, settings, sources)
            });
        }
    }
    // The agent-view gate answers before usage, help or job lookup.
    if let Some(cmd @ ("logs" | "attach")) = command_index.map(|index| tail_owned[index].as_str()) {
        let sources = root_options
            .iter()
            .rev()
            .find_map(|(name, value)| (name == "setting-sources").then_some(value.as_deref()).flatten());
        if let Some(message) = agentview::disabled_by(cmd, settings, sources) {
            eprintln!("{message}");
            std::process::exit(1);
        }
    }
    let command_tail = command_index.map_or(tail_owned.as_slice(), |index| &tail_owned[index..]);
    let tail: Vec<&str> = command_tail.iter().map(String::as_str).collect();
    let embedded: Option<(&'static str, i32, bool)> = if command_index.is_some_and(|index| {
        index > 0 && tail_owned[index - 1] == "--" && index + 1 < tail_owned.len()
    }) {
        None
    } else {
        match tail.as_slice() {
        // Bare subcommands print their help to stderr and fail, like commander.
        [cmd @ ("auth" | "auto-mode" | "plugin" | "plugins" | "mcp" | "project")] => {
            subcommand_help(cmd).map(|text| (text, 1, true))
        }
        [plugin @ ("plugin" | "plugins"), "marketplace"] => {
            let _ = plugin;
            Some((include_str!("../assets/subhelp/plugin_marketplace.txt"), 1, true))
        }
        [plugin @ ("plugin" | "plugins"), "marketplace", "help"] => {
            let _ = plugin;
            Some((include_str!("../assets/subhelp/plugin_marketplace.txt"), 0, false))
        }
        [plugin @ ("plugin" | "plugins"), "marketplace", "help", sub, ..] => {
            let _ = plugin;
            Some(match marketplace_help(sub) {
                Some(text) => (text, 0, false),
                None => (include_str!("../assets/subhelp/plugin_marketplace.txt"), 1, true),
            })
        }
        [plugin @ ("plugin" | "plugins"), "marketplace", sub, "--help" | "-h"] => {
            let _ = plugin;
            marketplace_help(sub).map(|text| (text, 0, false))
        }
        // A piped stdout is refused; a terminal falls through to the agent
        // view, which the subcommand arm opens.
        ["agents"] if !std::io::stdout().is_terminal() => Some((
            "'claude agents' requires an interactive terminal (output is piped or redirected) — use 'claude agents --json' for a machine-readable list.\n",
            1,
            true,
        )),
        ["attach"] => Some(("Usage: claude attach <id|name>\n", 1, true)),
        ["logs"] => Some(("Usage: claude logs <id|name>\n", 1, true)),
        ["respawn"] => Some(("usage: claude respawn <id>|--all\n", 1, true)),
        ["rm"] => Some((
            "Usage: claude rm <id> [--discard-unpushed <commit>@<worktree-id>] [--force-remove-worktree <worktree-id>]\n",
            1,
            true,
        )),
        ["stop"] | ["kill"] => Some(("Usage: claude stop <id>\n", 1, true)),
        ["gateway"] => Some((
            "error: required option '--config <path>' not specified\n",
            1,
            true,
        )),
        [cmd, "--help"] | [cmd, "-h"] => subcommand_help(cmd).map(|text| (text, 0, false)),
        [cmd @ ("auth" | "auto-mode" | "mcp" | "plugin" | "plugins" | "project"), "help"] => {
            subcommand_help(cmd).map(|text| (text, 0, false))
        }
        [cmd @ ("auth" | "auto-mode" | "mcp" | "plugin" | "plugins" | "project"), "help", sub, ..] => {
            match nested_help(cmd, sub) {
                Some((text, 0)) => Some((text, 0, false)),
                _ => subcommand_help(cmd).map(|text| (text, 1, true)),
            }
        }
        [cmd, sub, "--help"] | [cmd, sub, "-h"] => {
            nested_help(cmd, sub).map(|(text, code)| (text, code, code != 0))
        }
        _ => None,
        }
    };
    if let Some((text, code, to_stderr)) = embedded {
        if to_stderr {
            eprint!("{text}");
        } else {
            console::print_help(text);
        }
        std::process::exit(code);
    }
    let help_index = command_index.or_else(|| {
        root_positional_index(&tail_owned).0.filter(|&i| tail_owned[i] == "remote-control-only-plugins")
    });
    if let Some(index) = help_index {
        if index == 0 || tail_owned[index - 1] != "--" {
            let mut path = vec![tail_owned[index].clone()];
            let mut selected = subcommand_help(&path[0]);
            let mut next = index + 1;
            while let (Some(_), Some(arg)) = (selected, tail_owned.get(next)) {
                let Some(help) = deeper_help(&path, arg) else { break };
                path.push(arg.clone());
                selected = Some(help);
                next += 1;
            }
            if let Some(help) = selected {
                let surface = OptionSurface::parse(help);
                if has_command_help(&tail_owned[next..], &surface) {
                    if SESSION_VERBS.contains(&path[0].as_str()) {
                        bg::warn_extra_arguments();
                    }
                    console::print_help(help);
                    std::process::exit(0);
                }
            }
        }
    }

    // Commander's help and version options act before unknown-option reporting,
    // so `claude --nope --version` still reports the version.
    let leading: Vec<&str> = tail_owned
        .iter()
        .take_while(|arg| arg.as_str() != "--")
        .map(String::as_str)
        .collect();
    if command_index.is_none() {
        // Commander acts on -v/--version before -h/--help, and both before
        // unknown options. Combined shorts are walked left to right: an
        // argument-taking short swallows the rest, `v` reports the version,
        // `h` only counts as help as the last character, and anything else is
        // reported as unknown with the remaining characters attached.
        let mut version = false;
        let mut help = false;
        let mut unknown: Option<String> = None;
        for token in &leading {
            if *token == "--version" {
                version = true;
            } else if *token == "--help" {
                help = true;
            } else if token.len() > 2 && token.starts_with('-') && !token.starts_with("--") {
                let chars: Vec<char> = token.chars().skip(1).collect();
                for (index, ch) in chars.iter().enumerate() {
                    let rest: String = format!("-{}", chars[index..].iter().collect::<String>());
                    match ch {
                        'v' => {
                            version = true;
                            break;
                        }
                        'h' => {
                            if index + 1 == chars.len() {
                                help = true;
                            } else if unknown.is_none() {
                                unknown = Some(rest);
                            }
                            break;
                        }
                        'c' | 'p' => continue,
                        'd' | 'n' | 'r' | 'w' => break,
                        _ => {
                            if unknown.is_none() {
                                unknown = Some(rest);
                            }
                            break;
                        }
                    }
                }
            }
        }
        if version {
            println!("{VERSION} (Claude Code)");
            std::process::exit(0);
        }
        if help {
            console::print_help(crate::bundled_assets::HELP);
            std::process::exit(0);
        }
        if let Some(rest) = unknown {
            eprintln!("error: unknown option '{rest}'");
            std::process::exit(1);
        }
    }
    // `logs`, `attach`, `respawn` and `stop` read only their first argument;
    // the handler reports an option there (`respawn` accepts `--all`) after
    // warning about the rest. `stop` still has the root options in front of
    // it checked, and a `stop` with no target behind them (nothing, or only
    // `--`) its missing id.
    let checked = match command_index {
        Some(index) if matches!(tail_owned[index].as_str(), "logs" | "attach" | "respawn") => None,
        Some(index)
            if matches!(tail_owned[index].as_str(), "stop" | "kill")
                && match &tail_owned[index + 1..] {
                    [] => false,
                    [only] => only != "--",
                    _ => true,
                } =>
        {
            Some(&tail_owned[..index])
        }
        _ => Some(&tail_owned[..]),
    };
    if let Some(message) = checked.and_then(check_unknown_options) {
        // The session commands report an unknown option bare, followed by
        // their usage line; the other commander surfaces say `error: …`.
        let command = command_index.map(|index| tail_owned[index].as_str());
        let session_command = matches!(
            command,
            Some("stop" | "kill" | "attach" | "logs" | "respawn" | "rm")
        );
        if let (true, Some(option)) = (session_command, message.strip_prefix("error: ")) {
            eprintln!("{option}");
            if let Some(usage) = command
                .and_then(subcommand_help)
                .and_then(|text| text.lines().next())
            {
                eprintln!("{usage}");
            }
        } else {
            eprintln!("{message}");
        }
        std::process::exit(1);
    }

    let mut cli = if let Some(index) = command_index {
        let positional_only = index > 0 && tail_owned[index - 1] == "--";
        if positional_only && tail_owned[index] == "gateway" {
            eprintln!("error: required option '--config <path>' not specified");
            std::process::exit(1);
        }
        let nested = positional_only && tail_owned[index] == "mcp" && index + 1 < tail_owned.len();
        let insertion = if nested { index + 2 } else { index + 1 };
        let words = mcp_xaa_argv(&tail_owned[index..], mcp_login::xaa::enabled());
        let split = insertion - index;
        Cli::parse_from(
            std::iter::once(argv[0].as_str())
                .chain(words[..split].iter().copied())
                .chain(positional_only.then_some("--"))
                .chain(words[split..].iter().copied()),
        )
    } else {
        validate_numeric_root_options(&argv);
        Cli::parse_from(argv.iter())
    };
    if command_index.is_some() {
        cli.settings = root_options.iter().rev()
            .find_map(|(name, value)| (name == "settings").then_some(value.clone()).flatten());
        cli.setting_sources = root_options.iter().rev()
            .find_map(|(name, value)| (name == "setting-sources").then_some(value.clone()).flatten());
        cli.bare = root_options.iter().any(|(name, _)| name == "bare");
        cli.managed_settings = root_options.iter().rev()
            .find_map(|(name, value)| (name == "managed-settings").then_some(value.clone()).flatten());
    }
    // `CLAUDE_CODE_SIMPLE` is what `--bare` sets for the whole process.
    cli.bare |= env_registry::env_bool("CLAUDE_CODE_SIMPLE");
    startup_guards::profile_checkpoint("run_after_parse");
    managed_settings::set_parent(cli.managed_settings.as_deref());
    compact::set_session_window(cli.autocompact.as_deref());
    // Commander's `preAction` hook: the launch-line guards, the config read
    // and the organisation's version window, then the root action's own
    // refusals.
    {
        if let Some(index) = command_index {
            // `--desktop` beside a subcommand is refused by name (`preAction`).
            if root_options.iter().any(|(name, _)| name == "desktop") && !(index > 0 && tail_owned[index - 1] == "--") {
                let mut path = vec![match tail_owned[index].as_str() {
                    "plugins" => "plugin",
                    "upgrade" => "update",
                    other => other,
                }
                .to_string()];
                let mut next = index + 1;
                while let Some(arg) = tail_owned.get(next) {
                    if deeper_help(&path, arg).is_none() {
                        break;
                    }
                    path.push(arg.clone());
                    next += 1;
                }
                eprintln!("--desktop can't be combined with `claude {}`.", path.join(" "));
                std::process::exit(1);
            }
        }
        let root_run = command_index.is_none();
        let cwd = std::env::current_dir().unwrap_or_default();
        let fields: Vec<String> = cli.initialize_fields.iter().flat_map(|names| names.split(',').map(str::to_string)).collect();
        let initialize = startup_guards::InitializeLaunch {
            root_command: root_run,
            await_initialize: cli.await_initialize,
            managed_settings_in_initialize: cli.managed_settings_in_initialize,
            fields: &fields,
            input_stream_json: cli.input_format.as_deref() == Some("stream-json"),
            sdk_url: cli.sdk_url.is_some(),
            sdk_url_rejection: cli.sdk_url.as_deref().and_then(bridge::worker::sdk_url_rejection),
            managed_settings: cli.managed_settings.is_some(),
            settings: cli.settings.is_some(),
            disallowed_tools: !cli.disallowed_tools.is_empty(),
            add_dir: !cli.add_dir.is_empty(),
        };
        if root_run {
            startup_guards::launch_guards(&startup_guards::Launch {
                tail: &tail_owned,
                args: &cli.prompt,
                resume: cli.resume.is_some(),
                resume_bare: cli.resume.as_deref() == Some(""),
                continue_session: cli.continue_session,
                cwd: &cwd,
            });
        }
        if cli.managed_settings_in_initialize || !fields.is_empty() {
            if let Some(message) = startup_guards::initialize_refusal(&initialize) {
                startup_guards::refuse(&message);
            }
        }
        if root_run
            && cli.await_initialize
            && cli.input_format.as_deref() == Some("stream-json")
            && cli.sdk_url.is_none()
            && !std::io::stdin().is_terminal()
        {
            apply_launch_initialize(&mut cli, &fields).await;
        }
        if let Some(message) = startup_guards::project_root_refusal(
            cli.project_config_root.as_deref(),
            cli.tree_ready_file.as_deref().filter(|_| root_run),
            &cwd,
        ) {
            startup_guards::refuse(&message);
        }
        if !cli.checkout_stand_in.is_empty() || cli.stand_in_rules_from_checkout {
            if let Err(message) = config::set_checkout_stand_ins(
                &cli.checkout_stand_in, cli.stand_in_rules_from_checkout, &cwd,
                cli.project_config_root.as_deref().map(Path::new),
            ) {
                startup_guards::refuse(message);
            }
        }
        if let Some(root) = cli.project_config_root.as_deref() {
            config::set_project_config_root(crate::platform::canonicalize(root).unwrap_or_else(|_| root.into()));
        }
        // `showInvalidConfigDialog` is only given to the interactive session.
        config_guard::report_at_init(cli.command.is_none() && !cli.print && std::io::stdin().is_terminal() && std::io::stdout().is_terminal());
        let top_level = command_index.map(|index| match tail_owned[index].as_str() {
            "upgrade" => "update",
            "plugins" => "plugin",
            other => other,
        });
        if let Some(message) = startup_guards::version_policy_refusal(top_level) {
            eprintln!("{message}");
            startup_guards::write_failure_result(&message, "version_below_minimum");
            std::process::exit(1);
        }
        if root_run {
            if let Some(message) = startup_guards::stdin_not_terminal_refusal(&tail_owned) {
                startup_guards::refuse(&message);
            }
            if let Some(message) = startup_guards::initialize_refusal(&initialize) {
                startup_guards::refuse(&message);
            }
            let stream_input = cli.input_format.as_deref() == Some("stream-json");
            let background = std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg");
            if !stream_input && !background {
                if let Some(message) = startup_guards::tool_list_swallowed_prompt(&tail_owned) {
                    startup_guards::refuse(&message);
                }
            }
        }
    }
    if command_index.is_none() && !cli.print && !cli.continue_session && cli.resume.is_none() {
        if let Some(word) = cli.prompt.first() {
            if word.eq_ignore_ascii_case("login") || word.eq_ignore_ascii_case("logout") {
                let command = word.to_ascii_lowercase();
                console::cli_error!(
                    "\u{2718} unknown command \"{word}\"\n  \u{2514} Did you mean claude auth {command}?\n\nRun claude --help to list commands, or claude -p \"{word}\" to send as a prompt."
                );
                std::process::exit(1);
            }
        }
    }
    // The root action drops a first word `code` and says how to start.
    if command_index.is_none() && cli.prompt.first().map(String::as_str) == Some("code") {
        eprintln!("Tip: you can start Claude Code with just `claude`");
        cli.prompt.clear();
    }
    if let Some(Command::Agents { rest }) = &mut cli.command {
        let mut inherited = Vec::new();
        for (name, value) in &root_options {
            if agent_surface.specs.contains_key(name) {
                inherited.push(format!("--{name}"));
                if let Some(value) = value {
                    inherited.push(value.clone());
                }
            }
        }
        if let Some(index) = command_index {
            if index > 0 && tail_owned[index - 1] == "--" {
                inherited.push("--".to_string());
            }
        }
        inherited.append(rest);
        *rest = inherited;
    }
    let result = tokio::select! {
        biased;
        _ = SHUTDOWN_REQUESTED.notified() => None,
        result = real_main(cli, #[cfg(unix)] probe) => Some(result),
    };
    SESSION_WORK_STOPPED.notify_one();
    let code = match result {
        None => shutdown(0, "other", std::future::ready(())).await,
        Some(Ok(code)) => code,
        #[cfg(unix)]
        Some(Err(e)) if e.is::<tui::TerminalHangup>() => shutdown_on_signal(129).await,
        Some(Err(e)) if e.is::<onboarding::TerminalDisconnected>() => 1,
        Some(Err(e)) => {
            eprintln!("{e}");
            if e.is::<session::MissingConversation>() {
                console::exit_cause("resume_target_not_found");
            }
            1
        }
    };
    let reason = if SESSION_END_PROMPT_INPUT.load(Ordering::SeqCst) {
        "prompt_input_exit"
    } else {
        "other"
    };
    shutdown(code, reason, std::future::ready(())).await;
}

static SHUTDOWN_REQUESTED: tokio::sync::Notify = tokio::sync::Notify::const_new();
static SESSION_WORK_STOPPED: tokio::sync::Notify = tokio::sync::Notify::const_new();

async fn shutdown(code: i32, reason: &'static str, before: impl Future<Output = ()>) -> ! {
    static SHUTDOWN: tokio::sync::OnceCell<i32> = tokio::sync::OnceCell::const_new();
    static SHUTDOWN_BEGAN: AtomicBool = AtomicBool::new(false);
    // A shutdown asked for while one runs cuts a held refresh's wait short.
    if SHUTDOWN_BEGAN.swap(true, Ordering::SeqCst) {
        oauth::shorten_exit_wait();
    }
    // Cancel and drop session work before any terminal or process cleanup.
    let code = SHUTDOWN
        .get_or_init(|| async {
            let bound = SESSION_END_CONTEXT.get().map_or(std::time::Duration::from_millis(1500), |context| context.hooks.session_end_bound());
            shutdown_failsafe::arm(shutdown_failsafe::budget(bound), code);
            SHUTDOWN_REQUESTED.notify_one();
            SESSION_WORK_STOPPED.notified().await;
            before.await;
            tools::bashdiff::cleanup();
            tools::bash::remove_shell_snapshot();
            // While the transcript lock is still held: messages that arrive
            // as the session ends are queued in its transcript.
            peer::end_messaging(SESSION_END_CONTEXT.get().map(|context| &*context.session)).await;
            if let Some(context) = SESSION_END_CONTEXT.get() {
                if let Ok(mut guard) = context.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        if !session.is_closed() {
                            session.record_cost_state(0.0);
                        }
                    }
                }
            }
            session::release_session_locks();
            run_session_end_hooks(reason).await;
            peer::unpublish_session();
            mcp::stdio_exit::stop_all().await;
            if let Some(context) = SESSION_END_CONTEXT.get() {
                chrome::tab_group::close_at_exit(&context.session_id).await;
            }
            teams::panes::cleanup_session_panes().await;
            lsp::shutdown().await;
            plugin_usage::flush();
            oauth::note_exit_began(false);
            oauth::wait_for_held_refresh_at_exit(code).await;
            code
        })
        .await;
    // A shutdown that finds the session screen still up (an exit from
    // another task) leaves the terminal the way the screen's own exit does.
    tui::teardown_if_screen_up();
    if let Some(notice) = crate::daemon_client::take_exit_notice() {
        println!("{notice}");
    }
    tools::bash::exit_sweep();
    std::process::exit(*code);
}

struct SessionEndContext {
    hooks: Arc<HookRunner>,
    session_id: String,
    session: Arc<Mutex<Option<session::Session>>>,
}

static SESSION_END_CONTEXT: std::sync::OnceLock<SessionEndContext> = std::sync::OnceLock::new();
static SESSION_END_PROMPT_INPUT: AtomicBool = AtomicBool::new(false);

static PLUGIN_AGENT_NOTICE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) fn plugin_agent_launch_notice() -> Option<&'static str> {
    PLUGIN_AGENT_NOTICE.get().map(String::as_str)
}

static AGENT_HELD_BACK_NOTICE: std::sync::OnceLock<String> = std::sync::OnceLock::new();

pub(crate) fn agent_held_back_notice() -> Option<&'static str> {
    AGENT_HELD_BACK_NOTICE.get().map(String::as_str)
}

static AGENT_INITIAL_PROMPT_HELD: AtomicBool = AtomicBool::new(false);

fn agent_launch_prompt(prompt: Option<String>) -> Option<String> {
    if AGENT_INITIAL_PROMPT_HELD.load(Ordering::Relaxed) {
        return prompt;
    }
    main_agent::launch_prompt(prompt)
}

const RELAUNCH_SESSION_ADD_DIRS: &str = "CLAUDE_RELAUNCH_SESSION_ADD_DIRS";

fn take_relaunch_session_add_dirs(non_interactive: bool) -> Vec<String> {
    let Some(raw) = std::env::var_os(RELAUNCH_SESSION_ADD_DIRS) else {
        return Vec::new();
    };
    std::env::remove_var(RELAUNCH_SESSION_ADD_DIRS);
    if non_interactive {
        return Vec::new();
    }
    match serde_json::from_str::<Value>(&raw.to_string_lossy()) {
        Ok(Value::Array(items)) => items.into_iter().filter_map(|item| match item {
            Value::String(dir) => Some(dir),
            _ => None,
        }).collect(),
        _ => Vec::new(),
    }
}

pub(crate) fn relaunch_session_add_dirs_env(policy: &PermissionPolicy, cwd: &Path) -> Option<(&'static str, String)> {
    let configured: Vec<PathBuf> = config::settings_sources().iter()
        .flat_map(|(_, settings)| {
            settings.pointer("/permissions/additionalDirectories").and_then(Value::as_array).into_iter().flatten()
                .filter_map(Value::as_str)
                .map(|dir| config::normalize_lexically(&cwd.join(dir)))
                .collect::<Vec<_>>()
        })
        .collect();
    let dirs: Vec<&str> = policy.additional_dirs.iter()
        .filter(|dir| match policy.host_directory_sources.get(*dir) {
            Some(source) => *source == "session",
            None => !configured.contains(dir),
        })
        .filter_map(|dir| dir.to_str())
        .collect();
    (!dirs.is_empty()).then(|| (RELAUNCH_SESSION_ADD_DIRS, Value::from(dirs).to_string()))
}

fn session_fields(session: &Mutex<Option<session::Session>>, fallback_id: &str, transcripts: &Path) -> hooks::SessionFields {
    let current = session.lock().ok().and_then(|guard| {
        guard.as_ref().map(|s| (s.id.clone(), s.path.to_string_lossy().into_owned(), s.record.prompt_id.clone()))
    });
    let (session_id, transcript_path, prompt_id) = current.unwrap_or_else(|| {
        (fallback_id.to_string(), transcripts.join(format!("{fallback_id}.jsonl")).to_string_lossy().into_owned(), None)
    });
    hooks::SessionFields { session_id, transcript_path, prompt_id }
}

fn resumed_model(records: &[Value]) -> Option<String> {
    let custom_endpoint = !crate::cloud::first_party_base_url();
    records.iter().rev().find_map(|record| model_switch::reply_model(record, custom_endpoint)).map(str::to_string)
}

fn mark_prompt_input_exit() {
    SESSION_END_PROMPT_INPUT.store(true, Ordering::SeqCst);
}

async fn run_session_end_hooks(reason: &str) {
    let Some(context) = SESSION_END_CONTEXT.get() else {
        return;
    };
    let (session_id, transcript, prompt_id) = context
        .session
        .lock()
        .ok()
        .and_then(|guard| guard.as_ref().map(|s| (s.id.clone(), s.path.to_string_lossy().into_owned(), s.record.prompt_id.clone())))
        .unwrap_or_else(|| (context.session_id.clone(), String::new(), None));
    let mut payload = serde_json::Map::new();
    payload.insert("session_id".into(), json!(session_id));
    payload.insert("transcript_path".into(), json!(transcript));
    payload.insert("cwd".into(), json!(context.hooks.cwd()));
    if let Some(dir) = scratchpad::field_for(&session_id) {
        payload.insert("scratchpad_dir".into(), json!(dir));
    }
    if let Some(prompt_id) = prompt_id {
        payload.insert("prompt_id".into(), json!(prompt_id));
    }
    payload.insert("hook_event_name".into(), json!("SessionEnd"));
    payload.insert("reason".into(), json!(reason));
    let run = context.hooks.run_event(HookEvent::SessionEnd, Some(reason), "", &Value::Object(payload)).await;
    context.hooks.stream_progress(&run.records, &session_id);
    let started = run.records.iter().filter(|record| record.kind == hooks::HookRecordKind::Started);
    let commands: HashMap<&str, &str> = started.zip(&run.infos).map(|(record, info)| (record.hook_id.as_str(), info.command.as_str())).collect();
    for record in run.records.iter().filter(|record| record.kind == hooks::HookRecordKind::Response) {
        let output = match record.outcome.as_str() {
            "success" => continue,
            "cancelled" => "Hook cancelled",
            _ => record.stderr.strip_prefix("Failed to run: ").unwrap_or(&record.stderr),
        };
        if !output.is_empty() {
            let command = commands.get(record.hook_id.as_str()).copied().unwrap_or_default();
            eprintln!("SessionEnd hook [{command}] failed: {output}");
        }
    }
    crate::mods::session_end(reason, &session_id, context.hooks.session_end_bound()).await;
}

static SESSION_START_MODEL: std::sync::OnceLock<String> = std::sync::OnceLock::new();
static SESSION_START_SOURCE: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

pub(crate) fn note_resumed_session_start() {
    let _ = SESSION_START_SOURCE.set("resume");
}

fn resume_hook_fields(
    source: &str,
    hooks: &HookRunner,
    load: impl FnOnce() -> serde_json::Map<String, Value>,
) -> serde_json::Map<String, Value> {
    if matches!(source, "resume" | "fork") && hooks.has(HookEvent::SessionStart) {
        load()
    } else {
        serde_json::Map::new()
    }
}

#[test]
fn restart_without_start_hooks_does_not_reparse_the_transcript() {
    let hooks = HookRunner::new(Default::default(), Default::default(), true);
    let fields = resume_hook_fields("resume", &hooks, || panic!("unexpected transcript read"));
    assert!(fields.is_empty());
}

pub(crate) async fn run_session_start(hooks: &HookRunner, session_id: &str, cwd: &Path, stream_json: bool) -> bool {
    let mut session_hooks: Vec<hooks::HookRecord> = Vec::new();
    let mut payload = serde_json::Map::new();
    payload.insert("session_id".into(), json!(session_id));
    payload.insert("transcript_path".into(), json!(config::project_dir(cwd).join(format!("{session_id}.jsonl"))));
    payload.insert("cwd".into(), json!(hooks.cwd()));
    if let Some(dir) = scratchpad::field_for(session_id) {
        payload.insert("scratchpad_dir".into(), json!(dir));
    }
    if let Some(agent) = main_agent::current() {
        payload.insert("agent_type".into(), json!(agent.agent_type));
    }
    payload.insert("hook_event_name".into(), json!("SessionStart"));
    let source = SESSION_START_SOURCE.get().copied().unwrap_or("startup");
    payload.insert("source".into(), json!(source));
    if let Some(model) = SESSION_START_MODEL.get() {
        payload.insert("model".into(), json!(model));
    }
    payload.extend(resume_hook_fields(source, hooks, || {
        let transcript = config::project_dir(cwd).join(format!("{session_id}.jsonl"));
        crate::session::resume_start_fields_at(&transcript, SESSION_START_MODEL.get().map(String::as_str))
    }));
    let session_start = hooks
        .run_streamed(
            HookEvent::SessionStart,
            None,
            &Value::Object(payload),
            &mut |record| session_hooks.push(record),
        )
        .await;
    if std::env::var("CLAUDE_DEBUG_HOOKS").is_ok() {
        eprintln!("[hooks] records={}", session_hooks.len());
    }
    if stream_json {
        for record in &session_hooks {
            let _ = output::emit(&record.stream_event(session_id));
        }
    }
    prompt::set_session_start_notes(session_start.notes);
    hooks::hold_session_start_records(session_start.attachments);
    hook_fields::hold_start(session_start.initial_user_message, session_start.session_title);
    if session_start.reload_skills {
        listing_watch::invalidate();
    }
    if !session_start.watch_paths.is_empty() {
        file_watch::update_watch_paths(session_start.watch_paths);
    }
    !session_hooks.is_empty()
}

async fn run_setup(hooks: &HookRunner, session_id: &str, cwd: &Path, trigger: &str, stream_json: bool) {
    let mut payload = serde_json::Map::new();
    payload.insert("session_id".into(), json!(session_id));
    payload.insert("transcript_path".into(), json!(config::project_dir(cwd).join(format!("{session_id}.jsonl"))));
    payload.insert("cwd".into(), json!(hooks.cwd()));
    if let Some(dir) = scratchpad::field_for(session_id) {
        payload.insert("scratchpad_dir".into(), json!(dir));
    }
    if let Some(agent) = main_agent::current() {
        payload.insert("agent_type".into(), json!(agent.agent_type));
    }
    payload.insert("hook_event_name".into(), json!("Setup"));
    payload.insert("trigger".into(), json!(trigger));
    let mut records: Vec<hooks::HookRecord> = Vec::new();
    hooks.run_streamed(HookEvent::Setup, Some(trigger), &Value::Object(payload), &mut |record| records.push(record)).await;
    if stream_json {
        for record in &records {
            let _ = output::emit(&record.stream_event(session_id));
        }
    }
}

#[cfg(unix)]
async fn shutdown_on_signal(code: i32) -> ! {
    crate::daemon_client::commit_exit();
    oauth::shorten_exit_wait();
    shutdown(code, "other", async {
        if let Some(child) = bridge::worker::active() {
            child.transport.close_disconnected().await;
        }
        tui::signal_cleanup().await;
    }).await
}

fn install_session_signal_handlers() -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut interrupt = signal(SignalKind::interrupt())?;
        let mut hangup = signal(SignalKind::hangup())?;
        let mut terminate = signal(SignalKind::terminate())?;
        tokio::spawn(async move {
            let code = tokio::select! {
                Some(()) = interrupt.recv() => 0,
                Some(()) = hangup.recv() => 129,
                Some(()) = terminate.recv() => 143,
            };
            // Ctrl-C during a print turn stops the turn and gives it a moment
            // to write its closing `result` before the process exits; another
            // Ctrl-C cuts that wait short.
            if code == 0 && print_interrupt::stop_turn() {
                tokio::select! {
                    () = print_interrupt::wait_for_turn_end() => {}
                    () = async {
                        while interrupt.recv().await.is_some() {
                            print_interrupt::shorten();
                        }
                        std::future::pending::<()>().await
                    } => {}
                }
            }
            shutdown_on_signal(code).await;
        });
    }
    Ok(())
}

/// Flags an interactive session refuses: they only make sense when the
/// session prints its output.
fn print_only_refusal(stream_json_input: bool, no_session_persistence: bool, is_print: bool) -> Option<&'static str> {
    if is_print {
        return None;
    }
    if stream_json_input {
        return Some("Error: --input-format=stream-json requires --print.");
    }
    no_session_persistence.then_some("Error: --no-session-persistence only works with --print.")
}

/// A `--system-prompt-file` or `--append-system-prompt-file`, read as UTF-8
/// with any invalid bytes replaced.
fn read_prompt_file(path: &Path) -> std::io::Result<String> {
    std::fs::read(path).map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
}

fn file_first(from_file: Option<String>, inline: Option<String>) -> Option<String> {
    match (from_file, inline) {
        (Some(mut file), Some(inline)) if !file.is_empty() && !inline.is_empty() => {
            if file.ends_with('\n') {
                file.pop();
                if file.ends_with('\r') { file.pop(); }
            }
            file.push_str("\n\n");
            file.push_str(&inline);
            Some(file)
        }
        (Some(file), inline) if inline.as_deref().is_none_or(str::is_empty) => Some(file),
        (_, inline) => inline,
    }
}

/// The launch error for a prompt file that could not be read: a missing file
/// is "not found", any other failure carries the reason the read gave.
fn prompt_file_error(title: &str, lower: &str, resolved: &Path, error: &std::io::Error) -> String {
    if error.kind() == std::io::ErrorKind::NotFound {
        return format!("Error: {title} file not found: {}", resolved.display());
    }
    let reason = if error.kind() == std::io::ErrorKind::IsADirectory
        || crate::platform::errno(error) == Some(libc::EISDIR)
        || (cfg!(windows) && error.kind() == std::io::ErrorKind::PermissionDenied && resolved.is_dir())
    {
        "EISDIR: illegal operation on a directory, read".to_string()
    } else {
        crate::node_path::node_error(error, "open", &resolved.display().to_string())
    };
    format!("Error reading {lower} file: {reason}")
}

#[cfg(test)]
mod launch_refusal_tests {
    use super::*;

    #[test]
    fn print_only_flags_are_refused_by_an_interactive_session() {
        assert_eq!(print_only_refusal(true, false, false), Some("Error: --input-format=stream-json requires --print."));
        assert_eq!(print_only_refusal(false, true, false), Some("Error: --no-session-persistence only works with --print."));
        assert_eq!(print_only_refusal(true, true, false), Some("Error: --input-format=stream-json requires --print."));
        assert_eq!(print_only_refusal(true, true, true), None);
        assert_eq!(print_only_refusal(false, false, false), None);
    }

    #[test]
    fn runner_prompt_files_precede_inline_wrapper_text() {
        assert_eq!(super::file_first(Some("SERVER_TOKEN".into()), Some("WRAPPER_TOKEN".into())).as_deref(), Some("SERVER_TOKEN\n\nWRAPPER_TOKEN"));
    }

    #[test]
    fn a_prompt_file_that_exists_but_cannot_be_read_says_why() {
        let dir = std::env::temp_dir().join(format!("prompt-file-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let missing = dir.join("missing.md");
        let error = read_prompt_file(&missing).unwrap_err();
        assert_eq!(
            prompt_file_error("System prompt", "system prompt", &missing, &error),
            format!("Error: System prompt file not found: {}", missing.display())
        );
        let error = read_prompt_file(&dir).unwrap_err();
        assert_eq!(
            prompt_file_error("Append system prompt", "append system prompt", &dir, &error),
            "Error reading append system prompt file: EISDIR: illegal operation on a directory, read"
        );
        let denied = crate::platform::errno_error(libc::EACCES);
        let locked = dir.join("locked.md");
        assert_eq!(
            prompt_file_error("System prompt", "system prompt", &locked, &denied),
            format!("Error reading system prompt file: EACCES: permission denied, open '{}'", locked.display())
        );
        let invalid = dir.join("latin1.md");
        std::fs::write(&invalid, b"caf\xe9").unwrap();
        assert_eq!(read_prompt_file(&invalid).unwrap(), "caf\u{fffd}");
        let _ = std::fs::remove_dir_all(&dir);
    }
}

/// The print turn under way, which Ctrl-C stops before the session exits.
mod print_interrupt {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::time::Instant;

    use crate::tools::Runtime;

    /// How long the exit waits for a stopped turn's `result`.
    pub(crate) const RESULT_WAIT: Duration = Duration::from_millis(2000);
    /// A second Ctrl-C ends the wait this long after the first.
    pub(crate) const SHORTENED_WAIT: Duration = Duration::from_millis(500);

    struct Running {
        rt: Arc<Runtime>,
        session: crate::sdk_control::SessionHandle,
    }

    static TURN: Mutex<Option<Running>> = Mutex::new(None);
    static HELD_AT: Mutex<Option<Instant>> = Mutex::new(None);
    static SHORTENED: AtomicBool = AtomicBool::new(false);

    fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
        mutex.lock().unwrap_or_else(|error| error.into_inner())
    }

    /// Marks a print turn as under way until the returned guard drops.
    pub(crate) fn begin(rt: &Arc<Runtime>) -> Turn {
        let mut turn = lock(&TURN);
        if turn.is_some() {
            return Turn { owner: false };
        }
        let session = crate::sdk_control::SessionHandle::default();
        session.set_turn_running(true);
        *turn = Some(Running { rt: rt.clone(), session });
        Turn { owner: true }
    }

    pub(crate) struct Turn {
        owner: bool,
    }

    impl Drop for Turn {
        fn drop(&mut self) {
            if !self.owner {
                return;
            }
            if let Some(running) = lock(&TURN).take() {
                running.session.set_turn_running(false);
            }
        }
    }

    /// Stops the print turn under way as the person's stop; false when no
    /// turn is running.
    pub(crate) fn stop_turn() -> bool {
        let turn = lock(&TURN);
        let Some(running) = turn.as_ref() else {
            return false;
        };
        *lock(&HELD_AT) = Some(Instant::now());
        crate::sdk_control::session::interrupt::stop_running_turn(
            &running.rt,
            &running.session,
            Some(crate::interrupt_hook::Label::terminal()),
        )
    }

    pub(crate) fn shorten() {
        SHORTENED.store(true, Ordering::SeqCst);
    }

    fn deadline() -> Option<Instant> {
        let held_at = (*lock(&HELD_AT))?;
        Some(held_at + if SHORTENED.load(Ordering::SeqCst) { SHORTENED_WAIT } else { RESULT_WAIT })
    }

    /// Resolves once the stopped turn has written its output and ended, or
    /// when the wait runs out.
    pub(crate) async fn wait_for_turn_end() {
        while lock(&TURN).is_some() && deadline().is_some_and(|deadline| Instant::now() < deadline) {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    #[cfg(test)]
    pub(crate) fn reset() {
        *lock(&TURN) = None;
        *lock(&HELD_AT) = None;
        SHORTENED.store(false, Ordering::SeqCst);
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[tokio::test(start_paused = true)]
        async fn a_stopped_print_turn_holds_the_exit_until_it_ends_or_the_wait_runs_out() {
            reset();
            assert!(!stop_turn(), "no turn under way: nothing to hold");
            let rt = Arc::new(Runtime::for_test(&std::env::temp_dir()));

            let turn = begin(&rt);
            assert!(!begin(&rt).owner, "a nested turn leaves the outer one registered");
            assert!(stop_turn());
            assert!(rt.abort.load(Ordering::SeqCst), "the turn is told to stop");
            drop(turn);
            let started = Instant::now();
            wait_for_turn_end().await;
            assert!(started.elapsed() < Duration::from_millis(20), "an ended turn releases the exit at once");

            reset();
            let turn = begin(&rt);
            let started = Instant::now();
            assert!(stop_turn());
            wait_for_turn_end().await;
            let waited = started.elapsed();
            assert!(waited >= RESULT_WAIT && waited < RESULT_WAIT + Duration::from_millis(50), "{waited:?}");
            drop(turn);

            reset();
            let turn = begin(&rt);
            let started = Instant::now();
            assert!(stop_turn());
            shorten();
            wait_for_turn_end().await;
            let waited = started.elapsed();
            assert!(waited >= SHORTENED_WAIT && waited < SHORTENED_WAIT + Duration::from_millis(50), "{waited:?}");
            drop(turn);
            reset();
        }
    }
}

async fn settle_held_refresh() {
    oauth::note_exit_began(false);
    oauth::exit_refresh_wait().await;
}

fn requested_model_id(requested: &str) -> String {
    let trimmed = requested.trim();
    let (base, one_m) = match trimmed.strip_suffix("[1m]") {
        Some(base) => (base, true),
        None => (trimmed, false),
    };
    let resolved = match agent::family_default(base) {
        Some(value) => value,
        None => agent::resolve_model_alias(base),
    };
    if one_m
        && !resolved.contains('[')
        && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_1M_CONTEXT")
    {
        format!("{resolved}[1m]")
    } else {
        resolved
    }
}

fn requested_model_display(requested: &str) -> String {
    let trimmed = requested.trim();
    let (base, one_m) = match trimmed.strip_suffix("[1m]") {
        Some(base) => (base, true),
        None => (trimmed, false),
    };
    let resolved = match agent::family_default(base) {
        Some(value) => value,
        None => agent::resolve_model_display_alias(base),
    };
    if one_m
        && !resolved.contains('[')
        && !crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_1M_CONTEXT")
    {
        format!("{resolved}[1m]")
    } else {
        resolved
    }
}

fn resolved_fallback_models(raw: Option<&str>) -> Option<String> {
    raw.map(|raw| {
        raw.split(',')
            .map(|entry| {
                let entry = entry.trim();
                if entry.is_empty() || entry.eq_ignore_ascii_case("default") {
                    entry.to_string()
                } else {
                    requested_model_id(entry)
                }
            })
            .collect::<Vec<_>>()
            .join(",")
    })
}

async fn apply_launch_initialize(cli: &mut Cli, fields: &[String]) {
    use sdk_control::launch::{self, Cause, Verdict};
    fn fail(message: &str, reason: Option<&str>) -> ! {
        console::cli_failure(message);
        if let Some(reason) = reason {
            startup_guards::write_failure_result(message, reason);
        } else {
            console::exit_cause("unnamed_cli_error");
        }
        std::process::exit(1)
    }
    let managed = cli.managed_settings_in_initialize;
    let wanted = fields.to_vec();
    let verdict = match tokio::task::spawn_blocking(move || launch::read(managed, &wanted)).await {
        Ok(verdict) => verdict,
        Err(_) => return,
    };
    // Naming a field makes the launch rely on the line; without any, a line that
    // is not an initialize request is the only thing it refuses.
    let default_reason = if managed {
        Some("managed_settings_not_delivered")
    } else if !fields.is_empty() {
        Some("initialize_fields_not_delivered")
    } else {
        None
    };
    let taken = match verdict {
        Verdict::Absent => match default_reason {
            Some(reason) => {
                let option = if managed { "--managed-settings-in-initialize" } else { "--initialize-fields" };
                fail(&launch::absent_message(option), Some(reason))
            }
            None => return,
        },
        Verdict::Violation { cause, message } => {
            let reason = match default_reason {
                Some(default) => cause.reason().or(Some(default)),
                None => (*cause == Cause::FirstLine).then_some("initialize_not_first"),
            };
            fail(message, reason)
        }
        Verdict::Applied(taken) => taken,
    };
    if let Some(settings) = &taken.managed_settings {
        cli.managed_settings = Some(serde_json::Value::Object(settings.clone()).to_string());
        managed_settings::set_parent(cli.managed_settings.as_deref());
    }
    if let Some(settings) = &taken.settings {
        cli.settings = Some(serde_json::Value::Object(settings.clone()).to_string());
    }
    if let Some(tools) = &taken.disallowed_tools {
        cli.disallowed_tools = vec![tools.join(",")];
    }
    if let Some(dirs) = &taken.additional_directories {
        cli.add_dir = dirs.iter().map(PathBuf::from).collect();
    }
    if let Some(item) = &taken.mcp_config_item {
        cli.mcp_config.insert(0, item.clone());
    }
    for dir in taken.plugin_dirs.iter().chain(&taken.plugin_dirs_no_mcp) {
        let dir = PathBuf::from(dir);
        if !cli.plugin_dir.contains(&dir) {
            cli.plugin_dir.push(dir);
        }
    }
}

async fn real_main(mut cli: Cli, #[cfg(unix)] probe: Option<code_mode::startup::EarlyProbe>) -> Result<i32> {
    if cli.debug_to_stderr {
        skills::set_debug_to_stderr();
        cli.debug.get_or_insert_with(|| "true".to_string());
    }
    if cli.help {
        console::print_help(crate::bundled_assets::HELP);
        return Ok(0);
    }
    if cli.version {
        println!("{VERSION} (Claude Code)");
        return Ok(0);
    }
    if let Some(Command::Ultrareview { rest }) = &cli.command {
        if let Some(code) = ultrareview::reject_args(rest) {
            return Ok(code);
        }
    }
    if cli.background && cli.agents.last().is_some_and(|input| !agents::cli_definitions_are_inline(input)) {
        eprintln!("--bg can't read --agents from a file: a background session is interactive, and the file form works only with --print. Pass the agents as inline JSON.");
        return Ok(1);
    }
    if argv_fast::ignoring_persisted_trust() && (cli.print || cli.sdk_url.is_some() || cli.init_only || !std::io::stdout().is_terminal()) {
        let kept: Vec<&str> = cli
            .setting_sources
            .as_deref()
            .unwrap_or("user,project,local")
            .split(',')
            .map(str::trim)
            .filter(|source| !matches!(*source, "project" | "local"))
            .collect();
        cli.setting_sources = Some(kept.join(","));
    }
    if config::restricted() {
        cli.setting_sources = Some(String::new());
    }
    config::set_setting_sources(cli.setting_sources.as_deref(), cli.bare);
    // `--setting-sources` names the tiers a session may read, so an unknown
    // name is refused before any of them loads.
    if let Some(sources) = cli.setting_sources.as_deref() {
        if let Some(unknown) = sources
            .split(',')
            .map(str::trim)
            .filter(|source| !source.is_empty())
            .find(|source| !SETTING_SOURCES.contains(source))
        {
            eprintln!("Error processing --setting-sources: Invalid setting source: {unknown}. Valid options are: user, project, local");
            return Ok(1);
        }
    }
    // `--betas` carries only the betas this build supports; every other value
    // says so once and never reaches the header.
    let mut forwarded_betas: Vec<String> = Vec::new();
    for beta in &cli.betas {
        if !ALLOWED_BETAS.contains(&beta.as_str()) {
            eprintln!(
                "Warning: Beta header '{beta}' is not allowed. Only the following betas are supported: {}",
                ALLOWED_BETAS.join(", ")
            );
        } else if !forwarded_betas.contains(beta) {
            forwarded_betas.push(beta.clone());
        }
    }
    let launch_betas = forwarded_betas.clone();
    api::set_user_betas(forwarded_betas);
    // `--strict-mcp-config` keeps the config files out of the load, so the
    // servers this session runs are its `--mcp-config` ones.
    mcp::set_strict_config(cli.strict_mcp_config);
    let (stdin_tty, stdout_tty, is_print) = if cli.command.is_none() {
        let stdin_tty = std::io::stdin().is_terminal();
        let stdout_tty = std::io::stdout().is_terminal();
        (stdin_tty, stdout_tty, cli.print || cli.init_only || cli.sdk_url.is_some() || !stdout_tty)
    } else {
        (false, false, false)
    };
    if is_print {
        early_input::stop();
    } else if cli.command.is_none() {
        // An interactive session logs the rules an untrusted folder's settings
        // lose instead of printing them over the trust dialog.
        config::quiet_trust_notices();
    }
    let link_flags = deep_link::LaunchFlags {
        origin: cli.deep_link_origin,
        prefill_b64: cli.prefill_b64.as_deref(),
        cwd_b64: cli.deep_link_cwd_b64.as_deref(),
        repo: cli.deep_link_repo.as_deref(),
        last_fetch: cli.deep_link_last_fetch.as_deref(),
    };
    deep_link::apply_launch_flags(&mut cli.prefill, &link_flags);
    if let Some(text) = cli.prefill.as_deref().filter(|text| !text.is_empty()) {
        early_input::seed(text);
    }
    if cli.command.is_none() && !is_print {
        deep_link::note_launch(cli.prefill.as_deref(), &link_flags);
    }
    if cli.command.is_none()
        && !is_print
        && cli.agents.last().is_some_and(|input| !agents::cli_definitions_are_inline(input))
    {
        console::cli_error!("Error: --agents takes a JSON object, or a file path only with --print (-p). Pass the agents as inline JSON, or run with -p to read them from a file.");
        return Ok(1);
    }
    let cli_agents = agents::parse_cli_definitions(&cli.agents)?;
    agents::init_cli_definitions(cli_agents)?;
    tokio::spawn(oauth::populate_account_info());
    if let Err(message) = crate::gateway_signin::restore::at_startup(cli.command.is_none() && !is_print).await {
        console::cli_failure(&message);
        return Ok(1);
    }
    if crate::gateway_signin::held().is_some() {
        managed_settings::forget_eligibility();
    }
    if let Some(command) = cli.command {
        helper_trust::mark_runs_subcommand();
        let plugin = matches!(command, Command::Plugin { .. });
        let starts_session = !matches!(command, Command::Install { .. } | Command::Update { .. });
        if let Some(message) = policy_helpers::startup_pass(starts_session, false).await {
            policy_helpers::refuse_and_exit(&message);
        }
        if matches!(command, Command::Mcp { .. }) {
            managed_settings::load_remote(false).await;
            if let Some(message) = managed_settings::required_refresh_refusal() {
                policy_helpers::refuse_and_exit(&message);
            }
            if let Some(exit) = managed_settings::gateway_load_failure() {
                policy_helpers::refuse_and_exit(&exit.message);
            }
            policy_limits::start(false).await;
        }
        if plugin {
            init_session_plugins(&mut cli.plugin_dir, &cli.plugin_dir_no_mcp, &cli.plugin_url, &std::env::current_dir()?).await?;
        }
        let code = run_command(command, cli.settings.as_deref(), cli.setting_sources.as_deref(), cli.bare).await;
        if plugin {
            oauth::populate_account_info().await;
        }
        return code;
    }

    if let Some(message) = cli.cloud.as_deref().and_then(|detail| cloud_value_refusal(detail, cli.print, is_print)) {
        for line in message.lines() {
            eprintln!("{line}");
        }
        return Ok(1);
    }
    managed_settings::load_remote(!is_print).await;
    if let Some(message) = managed_settings::required_refresh_refusal() {
        policy_helpers::refuse_and_exit(&message);
    }
    if let Some(exit) = managed_settings::gateway_load_failure() {
        if !exit.ended_session || is_print || crate::bg_rv::background_session() {
            policy_helpers::refuse_and_exit(&exit.message);
        }
        crate::gateway_signin::logout::forget();
        eprintln!("{}", crate::gateway_signin::SESSION_EXPIRED);
    }
    if let Some(message) = policy_helpers::startup_pass(true, !is_print).await {
        policy_helpers::refuse_and_exit(&message);
    }
    let cwd = std::env::current_dir().map_err(|e| {
        if e.kind() == std::io::ErrorKind::NotFound {
            anyhow::anyhow!("error: The current working directory was deleted, so that command didn't work. Please cd into a different directory and try again.")
        } else {
            anyhow::Error::from(e)
        }
    })?;
    if cli.await_claim {
        spare::SPARE.park(cli.permission_mode.is_some() || cli.dangerously_skip_permissions, &cwd);
    }
    config::note_launch_settings(cli.settings.clone(), cli.setting_sources.clone(), cli.bare);
    init_session_plugins(&mut cli.plugin_dir, &cli.plugin_dir_no_mcp, &cli.plugin_url, &cwd).await?;
    #[cfg(not(unix))]
    let code_mode_probe = code_mode::startup::early_probe(
        cli.settings.as_deref(), cli.print && cli.command.is_none() && !cli.agents_view_if_allowed,
    );
    let loaded = config::load_settings(
        &cwd,
        cli.settings.as_deref(),
        cli.setting_sources.as_deref(),
        cli.bare,
    );
    if !cli.bare && cli.command.is_none() {
        crate::gateway_signin::idp::restore();
    }
    let summaries_setting = (cli.command.is_none() && !is_print)
        .then(|| config::setting_by_source("showThinkingSummaries").last().map(|(_, value)| value.clone()))
        .flatten()
        == Some(Value::Bool(true));
    thinking::set_from_cli(
        cli.thinking.as_deref(),
        cli.max_thinking_tokens.as_deref().map(daemon_client::js_number).filter(|tokens| !tokens.is_nan()),
        cli.thinking_display.as_deref().or(summaries_setting.then_some("summarized")),
    );
    if is_print && !matches!(cli.output_format.as_deref(), Some("json" | "stream-json")) {
        settings_errors::report_for_print();
    }
    if is_print {
        skills::set_print_output_format(cli.output_format.as_deref().unwrap_or("text"));
        startup_guards::profile_report();
    }
    // `--settings` that configure the sandbox but failed validation.
    if is_print {
        startup_guards::sandbox_flag_guard(cli.settings.as_deref(), cli.output_format.as_deref() == Some("stream-json"));
    }
    state_dirs::close_to_others();
    if let Err(message) = sandbox::scrub::start(&cwd) {
        #[cfg(not(unix))]
        if let Some(mut child) = code_mode_probe { let _ = child.kill().await; }
        eprintln!("Claude Code could not start: {message}");
        return Ok(1);
    }
    // `/terminal-setup` keeps the screen-reader mode of this load: later
    // reloads drop `--settings` and `--setting-sources`.
    terminal_setup::settle_screen_reader(cli.ax_screen_reader);
    prompt::set_git_instructions_setting(
        config::settings_sources()
            .iter()
            .rev()
            .find_map(|(_, source)| {
                source.get("includeGitInstructions").and_then(Value::as_bool)
            }),
    );
    let mut settings = loaded.merged.clone();
    if settings.model.is_some() && crate::model::access::use_org_instead_of_saved(&loaded.per_source) {
        settings.model = None;
    }
    if cli.agents_view_if_allowed
        && !env_registry::env_bool("CLAUDE_CODE_DISABLE_AGENT_VIEW")
        && config::settings_value(&cwd, "disableAgentView").and_then(|value| value.as_bool()) != Some(true)
    {
        if !std::io::stdout().is_terminal() {
            eprintln!("'claude agents' requires an interactive terminal (output is piped or redirected) — use 'claude agents --json' for a machine-readable list.");
            return Ok(1);
        }
        let args = agentview::parse_args(&[]).map_err(anyhow::Error::msg)?;
        onboarding::ensure_agents_workspace_trust().await?;
        crate::daemon_client::exit_on_signals();
        return Ok(fleetview::run(&args));
    }
    let code_mode_model = cli.model.clone().or_else(|| std::env::var("ANTHROPIC_MODEL").ok()).or_else(|| settings.model.clone());
    let code_mode_session_model = match code_mode_model.as_deref() {
        Some(requested) if !requested.trim().eq_ignore_ascii_case("default") => requested_model_id(requested),
        _ => agent::default_model(),
    };
    let code_mode_args: Vec<String> = crate::argv::args().skip(1).collect();
    #[cfg(unix)]
    let code_mode_probe = probe.and_then(code_mode::startup::EarlyProbe::take);
    let code_mode_decision = code_mode::settle(code_mode::Launch {
        headless: is_print,
        restricted: cli.restricted,
        disallowed_tools: &cli.disallowed_tools,
        base_tools: &cli.tools,
        sources: &loaded.per_source,
        cli_model: cli.model.as_deref(),
        session_model: &code_mode_session_model,
        default_model: &agent::default_model(),
        resolve_model: &requested_model_id,
        thin_client: cli.cloud.is_some(),
        teammate: last_option_value(&code_mode_args, "--agent-id").is_some(),
        resuming: cli.resume.is_some() || cli.continue_session,
        worker_or_spare: cli.sdk_url.is_some() || code_mode_args.iter().any(|arg| arg == "--await-claim"),
    }, code_mode_probe)
    .await;
    let fallback_models = resolved_fallback_models(
        cli.fallback_model
            .clone()
            .or_else(|| config::fallback_model_setting(&cwd))
            .as_deref(),
    );
    turn_reminders::start_watchdog(&cwd);
    let initial_verbose = tui::initial_runtime_verbose(cli.verbose, &settings, &config::read_global_root());
    let plugin_base = crate::skills::plugin_base_settings(&cwd);
    let own_agent_setting = agent_hooks::agent_setting(&cwd);
    let own_agent = own_agent_setting.as_deref();
    let plugin_agent = own_agent.is_none().then(|| plugin_base.settings.get("agent").and_then(Value::as_str)).flatten();
    if let Err(message) = main_agent::seat_at_launch(&cwd, main_agent::Launch {
        flag: cli.agent.as_deref(),
        setting: own_agent.or(plugin_agent),
        stream_json_input: cli.input_format.as_deref() == Some("stream-json"),
        resuming: cli.resume.is_some() || cli.continue_session,
        interactive: !is_print,
        strict_mcp_config: cli.strict_mcp_config,
    }) {
        let refusal = cli.agent.as_deref()
            .filter(|name| message.starts_with(&format!("--agent '{name}' not found.")))
            .and_then(|name| {
                agents::registered_definitions(&cwd).into_iter()
                    .find(|agent| agent.agent_type == name && agent_hooks::held_back(agent))
            })
            .map(|agent| agent_hooks::not_started_refusal(&agent));
        console::cli_error!("{}", refusal.unwrap_or(message));
        return Ok(1);
    }
    // What a parked spare's claim must know of the agent just seated.
    spare::note_launch_agent(&cwd, cli.agent.as_deref(), own_agent.or(plugin_agent));
    let plugin_agent_notice = match (cli.agent.as_deref(), plugin_agent, plugin_base.agent_provider.as_deref()) {
        (None, Some(_), Some(provider)) if !(cli.resume.is_some() || cli.continue_session) && main_agent::current().is_some() => {
            Some(crate::skills::plugin_agent_notice(provider))
        }
        _ => None,
    };
    if let Some(text) = plugin_agent_notice.as_deref().filter(|_| !is_print) {
        let _ = PLUGIN_AGENT_NOTICE.set(text.to_string());
    }
    let agent_hold = agents::launch_hold(&cwd, cli.agent.as_deref().or(own_agent).or(plugin_agent), main_agent::current().as_deref());
    AGENT_INITIAL_PROMPT_HELD.store(agent_hold.initial_prompt_held, Ordering::Relaxed);
    let agent_held_notice = agent_hold.notice;
    if let Some(text) = agent_held_notice.as_deref().filter(|_| !is_print) {
        let _ = AGENT_HELD_BACK_NOTICE.set(text.to_string());
    }
    if !matches!(cli.output_format.as_deref(), Some("json" | "stream-json"))
        && (is_print || config::project_trusted(&cwd))
        && config::trust_asked_again(&cwd)
    {
        console::yellow_warning("An earlier Yes doesn't cover this folder, so its allow rules, project plugins and agent hooks are off. If you trust it, run claude here once and accept the trust prompt.");
    }
    if is_print && !matches!(cli.output_format.as_deref(), Some("json" | "stream-json")) {
        oauth::warn_sign_in_ending(settings.api_key_helper.is_some());
        oauth::warn_ant_profile_billing(settings.api_key_helper.is_some());
    }
    crate::model_catalog::published::decide(is_print);
    crate::model_catalog::published::refresh_in_background(!is_print);

    // `--model`, then the main-thread agent's own model, then the
    // environment and the settings.
    let requested_model = cli
        .model
        .clone()
        .or_else(main_agent::model)
        .or_else(|| std::env::var("ANTHROPIC_MODEL").ok())
        .or_else(|| settings.model.clone());
    crate::plan_model::set_setting(
        cli.model.clone().or_else(|| std::env::var("ANTHROPIC_MODEL").ok()).or_else(|| settings.model.clone()).as_deref(),
    );
    let resolve_start = |requested_model: Option<String>| match requested_model {
        Some(requested) if requested.trim().eq_ignore_ascii_case("default") => (None, None),
        Some(requested) if !crate::model::access::allowed(&requested) => match crate::model::access::step_down(&requested) {
            Some(stepped) => (Some(stepped), Some(requested)),
            None => {
                let names_default = !crate::model::access::denied(&requested)
                    && crate::model::same_model(&requested_model_id(&requested), &agent::default_model());
                (None, (!names_default).then_some(requested))
            }
        },
        other => (other, None),
    };
    let (mut resolved_start, mut restricted_model) = resolve_start(requested_model.clone());
    if let Some(restricted) = restricted_model.clone().filter(|restricted| crate::model::access::entitlement_refused(restricted)) {
        if let Ok(client) = ApiClient::from_settings(&settings, None, !is_print) {
            if crate::model::access::reprobe_entitlement(&client, &restricted).await == crate::model::access::Reprobe::Overturned {
                (resolved_start, restricted_model) = resolve_start(requested_model);
            }
        }
    }
    let requested_model = resolved_start;
    let model = match &requested_model {
        Some(requested) => requested_model_id(requested),
        None => agent::default_model(),
    };
    if let Some(message) = crate::model::access::default_refusal(&model, crate::model::access::Moment::Start) {
        console::cli_error!("{message}");
        return Ok(1);
    }
    if let Some(requested) = &restricted_model {
        crate::model::access::note_restricted_start(requested, &model);
    }
    // The banner and the deprecation notices name the id the user asked for,
    // which for a legacy id is not the one requests go to.
    let display_model = match &requested_model {
        Some(requested) => requested_model_display(requested),
        None => model.clone(),
    };
    let small_model = std::env::var("ANTHROPIC_SMALL_FAST_MODEL")
        .ok()
        .or_else(|| settings.small_fast_model.clone())
        .unwrap_or_else(|| DEFAULT_SMALL_MODEL.to_string());

    let output_is_text = cli
        .output_format
        .as_deref()
        .map(|format| format.eq_ignore_ascii_case("text"))
        .unwrap_or(true);
    let resumes_own_model = (cli.continue_session || cli.resume.is_some() || cli.from_pr.is_some()) && !crate::model_switch::model_pinned();
    if is_print && output_is_text && !resumes_own_model {
        if let Some(dep) = crate::model::deprecation(&display_model) {
            if dep.remapped_to.is_some() {
                let target = crate::prompt::model_display_name(&model);
                let family = target.split(' ').next().unwrap_or("model").to_string();
                eprintln!(
                    "\u{26a0} {display_model} is automatically remapped to {target} (the latest {family}). Set CLAUDE_CODE_DISABLE_LEGACY_MODEL_REMAP=1 to keep the requested model."
                );
            } else if let Some(date) = dep.date {
                let verb = if dep.past {
                    "was retired on"
                } else {
                    "will be retired on"
                };
                eprintln!(
                    "\u{26a0} {} {verb} {date}. Consider switching to a newer model.",
                    dep.name
                );
            }
        }
    }
    if let Some(choice) = cli.advisor.as_deref().filter(|choice| !choice.is_empty() && config::advisor_tool_enabled()) {
        let bg = std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg");
        crate::skills::debug_log_line(&format!("[AdvisorTool] --advisor {choice}"));
        if !advisor::supports(&model) {
            if !bg {
                console::cli_error!("Error: The model \"{model}\" does not support the advisor tool.");
                return Ok(1);
            }
            crate::skills::debug_log_at("WARN", &format!("[AdvisorTool] The model \"{model}\" does not support the advisor tool."));
        }
        let chosen = advisor::model_id(choice);
        if !advisor::valid(&chosen) {
            let text = if advisor::consent_pending(&chosen) {
                advisor::launch_consent_text(&chosen, is_print)
            } else {
                format!("Error: The model \"{choice}\" cannot be used as an advisor.")
            };
            if !bg {
                console::cli_error!("{text}");
                return Ok(1);
            }
            crate::skills::debug_log_at("WARN", &format!("[AdvisorTool] {text}"));
        }
        if !advisor::capable(&model, &chosen) {
            let text = format!("\"{choice}\" cannot advise \"{model}\" (the advisor must be at least as capable as the main model). The advisor will not be used for the main model.");
            if is_print && !bg {
                eprintln!("{text}");
            } else if !is_print {
                crate::skills::debug_log_at("WARN", &text);
            } else {
                crate::skills::debug_log_at("WARN", &format!("[AdvisorTool] {text}"));
            }
        }
        config::set_session_advisor_model(choice);
        crate::skills::debug_log_line(&format!("[AdvisorTool] Advisor model: {choice}"));
    }
    let unknown_model_notice = if model.is_empty() { None } else { crate::model::unknown::notice(&model) };
    let context_cap_warning = if unknown_model_notice.is_none() && !model.is_empty() {
        config::context_cap_warning(&model, if is_print { &launch_betas } else { &[] })
    } else {
        None
    };
    let model_window_notice = unknown_model_notice.as_ref().map(|notice| notice.text.clone()).or_else(|| context_cap_warning.clone());
    let warn_unknown_model = || {
        if let Some(notice) = &unknown_model_notice {
            crate::skills::debug_log_at("WARN", &format!("[autocompact] {}", notice.detail));
        }
        let Some(text) = model_window_notice.as_deref() else { return };
        if !is_print {
            if context_cap_warning.is_some() {
                crate::skills::debug_log_at("WARN", text);
            }
            return;
        }
        if output_is_text && std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() != Ok("bg") {
            eprintln!("{text}");
        } else if context_cap_warning.is_some() {
            crate::skills::debug_log_at("WARN", &format!("[autocompact] {text}"));
        } else {
            crate::skills::debug_log_at("WARN", text);
        }
    };

    if !cli.print && stdin_tty && !stdout_tty {
        return Ok(1);
    }
    let interactive = !is_print;
    hooks::set_attended(
        interactive && !matches!(std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref(), Ok("bg" | "daemon" | "daemon-worker")),
    );
    // The tmux launch itself runs before parsing (`worktree_launch`); a
    // `--tmux` that reaches here came without `--worktree`.
    if cli.tmux {
        worktree_launch::print_error("Error: --tmux requires --worktree");
        return Ok(1);
    }
    if cli.desktop {
        return Ok(desktop_launch::run(&desktop_launch::Request {
            continue_session: cli.continue_session,
            resume: cli.resume.as_deref(),
            non_interactive: !interactive,
            prompt: &cli.prompt.join(" "),
            piped_stdin: !stdin_tty,
            cwd: &cwd,
        }));
    }
    if let Some(message) = hidden_flags::teammate_refusal(cli.agent_id.is_some(), cli.agent_name.is_some(), cli.team_name.is_some()) {
        console::cli_error!("{message}");
        return Ok(1);
    }
    if let Some(message) = hidden_flags::cloud_refusal(&hidden_flags::CloudFlags {
        cloud: cli.cloud.as_deref(),
        attach_serve: cli.attach_serve.as_deref(),
        environment: cli.environment.as_deref(),
        pool: cli.pool.as_deref(),
        git_ref: cli.git_ref.as_deref(),
        on_branch: cli.on_branch.as_deref(),
        correlation_id: cli.correlation_id.as_deref(),
        metadata: &cli.metadata,
        forward_home_settings: cli.forward_home_settings.as_deref(),
        resume_or_continue: cli.resume.is_some() || cli.continue_session,
        teleport: cli.teleport.is_some(),
        init_only: cli.init_only,
        session_id: cli.session_id.is_some(),
        print: cli.print,
        stream_json_output: cli.output_format.as_deref() == Some("stream-json"),
        interactive,
        stdin_tty,
    }) {
        console::cli_error!("{message}");
        return Ok(1);
    }
    if cli.watch_artifact.is_some() || cli.watch_artifact_no_autoreact.is_some() {
        if let Some(message) = hidden_flags::watch_artifact_refusal(cli.cloud.is_some(), interactive) {
            console::cli_error!("{message}");
            return Ok(1);
        }
    }
    if let Some(message) = hidden_flags::client_data_url_refusal(cli.client_data_url.as_deref()).await {
        console::cli_error!("{message}");
        return Ok(1);
    }
    if let Some(path) = cli.messaging_socket_path.as_deref() {
        match hidden_flags::messaging_socket_path(path) {
            Ok(checked) => peer::set_socket_override(checked),
            Err(message) => {
                eprintln!("{message}");
                return Ok(1);
            }
        }
    }
    if cli.cloud.is_some() && !interactive && cli.print {
        if let Some(id) = cli.cloud.as_deref().and_then(cloud::parse_session_ref) {
            let mut prompt = cli.prompt.join(" ");
            if prompt.trim().is_empty() && !stdin_tty {
                use std::io::Read;
                let _ = std::io::stdin().read_to_string(&mut prompt);
            }
            let format = cli.output_format.as_deref().unwrap_or("text");
            // `policy_limits::start` runs further down for a session; this
            // path ends before it, and the refusal below needs the verdict.
            policy_limits::start(false).await;
            return Ok(cloud::print_attach(&id, Some(prompt.as_str()), format).await);
        }
    }
    let mcp_errors = mcp_config_errors(&cli.mcp_config, &cwd);
    if !mcp_errors.is_empty() {
        console::cli_error!("Error: Invalid MCP configuration:\n{}", mcp_errors.join("\n"));
        return Ok(1);
    }
    if let Some(refusal) = mcp::enterprise_refusal(&cli.mcp_config, cli.strict_mcp_config) {
        console::cli_error!("{refusal}");
        return Ok(1);
    }
    if let Err(message) = channels::parse_launch(&cli.channels, &cli.dangerously_load_development_channels, !is_print) {
        console::cli_error!("{message}");
        return Ok(1);
    }
    // `--init-only`: the Setup hooks (`init`) and then the SessionStart
    // hooks (`startup`) run, and the process exits 0 without a session.
    if cli.init_only {
        warn_unknown_model();
        #[cfg(windows)]
        if !cli.bare {
            if let Some(bash) = crate::platform::shell::git_bash() {
                std::env::set_var("SHELL", bash);
            }
            peer::spawn_listener();
        }
        let session_id = cli.session_id.clone().unwrap_or_else(|| Uuid::new_v4().to_string());
        std::env::set_var("CLAUDE_SESSION_ID", &session_id);
        let hooks = HookRunner::new(config::session_hooks(&cwd, &loaded), cwd.clone(), !cli.bare).gated_by_trust(false, &cwd);
        run_setup(&hooks, &session_id, &cwd, "init", false).await;
        if crate::mods::declared() {
            let model = cli.model.clone().unwrap_or_else(crate::agent::default_model);
            crate::mods::start(&crate::mods::Session { cwd: cwd.clone(), session_id: session_id.clone(), interactive: false, model, runtime: std::sync::Weak::new() }).await;
        }
        run_session_start(&hooks, &session_id, &cwd, false).await;
        return Ok(0);
    }
    // A fresh session's id is chosen now, so a WorktreeCreate hook sees the
    // id the session then runs under.
    let fresh_session_id = Uuid::new_v4().to_string();
    let launched_worktree = match cli.worktree.as_deref().filter(|_| !cli.background) {
        Some(requested) => match worktree_launch::enter(requested, &cwd, cli.session_id.as_deref().unwrap_or(&fresh_session_id)) {
            Ok(launched) => Some(launched.state),
            Err(message) => {
                worktree_launch::print_setup_error(&message);
                return Ok(1);
            }
        },
        None => None,
    };
    let launch_add_dirs: Vec<String> = cli.add_dir.iter().map(|dir| dir.to_string_lossy().into_owned()).collect();
    let launch_cwd = cwd.clone();
    if interactive && !cli.background {
        onboarding::added_folders::set_launch(launch_add_dirs.clone(), cwd.clone(), !cli.prompt.is_empty() || cli.reply_on_resume);
    }
    if let Some(state) = &launched_worktree {
        for dir in &mut cli.add_dir {
            *dir = sandbox::worktree_add_dir(dir, &cwd, &state.worktree_path);
        }
    }
    let cwd = launched_worktree
        .as_ref()
        .map(|state| state.worktree_path.clone())
        .unwrap_or(cwd);
    if cli.background {
        if let Some(message) = agentview::disabled_by("--bg", cli.settings.as_deref(), cli.setting_sources.as_deref()) {
            eprintln!("{message}");
            return Ok(1);
        }
        if cli.print {
            eprintln!(
                "--bg and --print conflict: --print never starts the interactive session that \
                 `claude agents` attaches to, so the job would be unattachable. The prompt is \
                 the positional \u{2014} drop --print: `claude --bg '<task>'`."
            );
            return Ok(1);
        }
        let typed: Vec<String> = crate::argv::args().skip(1).collect();
        let rewritten = bg_argv::rewrite(&typed, crate::env_registry::env_bool("CLAUDE_CODE_RESTRICTED"));
        if let Some(message) = startup_guards::tool_list_swallowed_prompt(&rewritten.line) {
            eprintln!("{message}");
            return Ok(1);
        }
        let line = bg_argv::joined(&rewritten.line, &bg_argv::read_piped_input());
        if config::project_trusted(&cwd) {
            if let Some(refusal) = onboarding::added_folders::bg_refusal(&bg_argv::add_dirs(&line), &launch_cwd) {
                eprintln!("{refusal}");
                return Ok(1);
            }
        }
        // `On(b)`: path flags absolute, `--add-dir` kept in a `-w` worktree.
        let line = bg_argv::absolute_paths(&line, &cwd);
        let code = if (cli.resume.is_some() || cli.continue_session) && !cli.fork_session {
            let target = cli.resume.as_deref().filter(|_| !cli.continue_session);
            // The conversation a copy forks: the id itself, else the one a
            // plain `--resume <title>` / `--continue` here would open.
            // `load_resume` names a session for `--resume`/`--continue`, or
            // fails with the error a plain resume prints.
            let source = match target.filter(|id| uuid::Uuid::parse_str(id).is_ok()) {
                Some(id) => id.to_string(),
                None => load_resume(&cli, &cwd)?.1.unwrap_or_default(),
            };
            let own_options = background_resume_own_options(&typed, &cli.prompt);
            bg::start_resumed(&line, &cwd, target, &source, own_options).await?
        } else {
            bg::start(&line, &cwd).await?
        };
        if code == 0 && rewritten.moved_worktree {
            eprintln!("note: no pull request was checked out, because its number or link wasn't typed right after -w. To check one out: claude -w '#7' --bg");
        }
        return Ok(code);
    }
    if let Some(prefix) = cli.remote_control_session_name_prefix.as_deref().filter(|prefix| !prefix.is_empty()) {
        std::env::set_var("CLAUDE_REMOTE_CONTROL_SESSION_NAME_PREFIX", prefix);
    }
    if let Some(name) = &cli.remote_control {
        if cloud::remote_control_refusal().await.is_none() {
            bridge::repl::request_at_startup(name.clone());
        }
    }
    if let Some(id) = &cli.session_id {
        if cli.sdk_url.is_none() && id.parse::<Uuid>().is_err() {
            console::cli_error!("Error: Invalid session ID. Must be a valid UUID.");
            return Ok(1);
        }
    }
    let downloads = if cli.file.is_empty() {
        None
    } else {
        let Some(token) = file_download::session_token() else {
            console::cli_error!("Error: Session token required for file downloads. CLAUDE_CODE_SESSION_ACCESS_TOKEN must be set.");
            return Ok(1);
        };
        skills::init_debug_log(&fresh_session_id, cli.debug.as_deref(), cli.debug_file.as_deref());
        file_download::start(&cli.file, token, &cwd, &fresh_session_id, is_print)
    };
    let resolved = |path: &Path| if path.is_absolute() { path.to_path_buf() } else { cwd.join(path) };
    if let Some(path) = &cli.system_prompt_file {
        if let Err(error) = read_prompt_file(path) {
            console::cli_error!("{}", prompt_file_error("System prompt", "system prompt", &resolved(path), &error));
            return Ok(1);
        }
    }
    if let Some(path) = &cli.append_system_prompt_file {
        if let Err(error) = read_prompt_file(path) {
            console::cli_error!("{}", prompt_file_error("Append system prompt", "append system prompt", &resolved(path), &error));
            return Ok(1);
        }
    }
    if cli.append_subagent_system_prompt.is_some() && cli.append_subagent_system_prompt_file.is_some() {
        console::cli_error!("Error: Cannot use both --append-subagent-system-prompt and --append-subagent-system-prompt-file. Please use only one.");
        return Ok(1);
    }
    let subagent_prompt = if let Some(path) = &cli.append_subagent_system_prompt_file {
        match std::fs::read_to_string(path) {
            Ok(prompt) => Some(prompt),
            Err(error) => {
                let path = if path.is_absolute() { path.clone() } else { cwd.join(path) };
                if error.kind() == std::io::ErrorKind::NotFound {
                    console::cli_error!("Error: Append subagent system prompt file not found: {}", path.display());
                } else {
                    console::cli_error!("Error reading append subagent system prompt file: {error}");
                }
                return Ok(1);
            }
        }
    } else {
        cli.append_subagent_system_prompt.clone()
    };
    if let Some(prompt) = subagent_prompt.filter(|prompt| !prompt.is_empty()) {
        std::env::set_var("CLAUDE_CODE_ENABLE_APPEND_SUBAGENT_PROMPT", "1");
        if is_print {
            agent::set_append_subagent_prompt(prompt);
        }
    }
    // A `--sdk-url` worker's host answers permission prompts, which
    // registers the tools that need an answer.
    tools::set_sdk_host(cli.sdk_url.is_some());
    // `permissions.denyInsteadOfPrompting` is what `--permission-prompts none`
    // is, in every kind of session.
    prompt_tool::set_at_launch(
        cli.permission_prompt_tool.as_deref(),
        if config::deny_instead_of_prompting() { Some("none") } else { cli.permission_prompts.as_deref() },
        cli.sdk_url.is_some(),
    );
    let default_view = config::skills_settings(&std::env::current_dir().unwrap_or_default())
        .get("defaultView")
        .and_then(|value| value.as_str().map(str::to_string));
    tools::brief::opt_in_at_launch(cli.brief, Some(cli.tools.join(" ").as_str()).filter(|arg| !arg.is_empty()), !cli.print, default_view.as_deref());
    if let Some(url) = &cli.sdk_url {
        if let Some(reason) = bridge::worker::sdk_url_rejection(url) {
            console::cli_error!(
                "Error: --sdk-url rejected: {reason}. This flag is reserved for Remote Control worker processes connecting to Anthropic's backend."
            );
            return Ok(1);
        }
        if cli.input_format.as_deref() != Some("stream-json") || cli.output_format.as_deref() != Some("stream-json") {
            console::cli_error!("Error: --sdk-url requires both --input-format=stream-json and --output-format=stream-json.");
            return Ok(1);
        }
    }
    // A Remote Control worker's `--resume=<sdk url>` reads its history from
    // the session; the transcript is named by the UUID hashed from that URL
    // (its `--session-id` is the session's `cse_` id, which names no
    // transcript). A transcript already on disk (the worker of an earlier
    // epoch) is continued.
    let mut cli = if cli.sdk_url.is_some() {
        let mut cli = cli;
        cli.session_id = None;
        if let Some(id) = cli.resume.as_deref().and_then(bridge::worker::resume_session_uuid) {
            cli.resume = None;
            if session::session_id_exists(&cwd, &id).unwrap_or(false) {
                cli.resume = Some(id);
            } else {
                cli.session_id = Some(id);
            }
        }
        cli
    } else {
        cli
    };

    if let Err(message) = crate::platform::shell::startup_check() {
        eprintln!("{message}");
        return Ok(1);
    }
    if let Some(message) = crate::api::allowed_providers::route_refusal() {
        crate::console::cli_failure(&message);
        return Ok(1);
    }
    crate::api::lane::refresh::prefetch();
    let mut api = ApiClient::from_settings(&settings, Some(&model), !is_print)?;
    api.set_entrypoint(is_print);
    api.preconnect();
    crate::model::gateway_discovery::refresh_in_background(&api);
    if crate::env_registry::js_truthy("CLAUDE_CODE_REMOTE") {
        crate::agent_proxy::init().await;
    }
    api.settle_bedrock_profiles().await;
    api.check_bedrock_defaults(cli.session_id.as_deref().unwrap_or(&fresh_session_id)).await;
    api.check_vertex_defaults().await;
    if interactive {
        api.find_upgrade_candidates().await;
    }
    // limits an eligible session waits up to 5 s for its verdict, otherwise
    // the load runs beside the start-up.
    policy_limits::start(interactive).await;
    // `-p --environment <id>` is a headless cloud session: its refusals come
    // before any local run.
    if let (true, Some(environment)) = (cli.print && !interactive, cli.environment.as_deref()) {
        if let Some(message) = cloud::environment_print_refusal(environment, &cli.prompt.join(" "), &cwd).await {
            for line in message.lines() {
                eprintln!("{line}");
            }
            return Ok(1);
        }
    }
    // A Remote Control worker outside a cloud container stops when the
    // organization's policy turns Remote Control off.
    if cli.sdk_url.is_some() && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE") {
        policy_limits::wait_for_load().await;
        if let Some(refusal) = policy_limits::denied("allow_remote_control") {
            console::cli_error!("{refusal}");
            return Ok(1);
        }
        if config::remote_control_off_in_settings() {
            console::cli_error!("Error: {}", cloud::RC_SETTINGS_DISABLED);
            return Ok(1);
        }
    }
    if interactive {
        transcript::set_interactive();
    }
    let mut cloud_attach = None;
    let mut early_piped: Option<String> = None;
    if let (Some(value), true) = (cli.cloud.as_deref(), interactive) {
        match cloud::parse_session_ref(value) {
            None => {
                if !stdin_tty && cli.input_format.as_deref() != Some("stream-json") {
                    let Some(text) = read_stdin_with_grace(std::time::Duration::from_secs(3)) else {
                        return Ok(1);
                    };
                    early_piped = Some(text);
                }
                let piped = early_piped.as_deref().filter(|text| !text.is_empty());
                let (launch_prompt, piped_launch) = launch_prompts(cli.prompt.first().map(String::as_str), piped);
                let description = cloud::launch_description(value, launch_prompt.as_deref(), piped_launch.as_ref());
                // The title query already belongs to this session.
                api.replace_session_id(&Uuid::new_v4().to_string())?;
                let attach = cloud_viewer::gate_on().await;
                match cloud::create(&api, &description, &cwd, attach).await {
                    cloud::Created::Exit(code) => return Ok(code),
                    cloud::Created::Attach(attached) => cloud_attach = Some(attached),
                }
            }
            Some(id) => {
                if let Some(refusal) = cloud::cloud_policy_refusal().await {
                    cloud::print_wrapped(&format!("Error: {refusal}"));
                    return Ok(1);
                }
                if !cloud_viewer::gate_on().await {
                    return Ok(cloud::attach_unavailable());
                }
                cloud_attach = Some(cloud_viewer::open(&id).await);
            }
        }
    }

    let output_format = OutputFormat::parse(cli.output_format.as_deref().unwrap_or("text"))?;
    let input_format = InputFormat::parse(cli.input_format.as_deref().unwrap_or("text"))?;
    if input_format == InputFormat::StreamJson && output_format != OutputFormat::StreamJson {
        console::cli_error!("Error: --input-format=stream-json requires output-format=stream-json.");
        return Ok(1);
    }
    if let Some(refusal) = print_only_refusal(input_format == InputFormat::StreamJson, cli.no_session_persistence, is_print) {
        console::cli_error!("{refusal}");
        return Ok(1);
    }
    if cli.resume_session_at.is_some() && cli.resume.is_none() {
        console::cli_error!(cause: "invalid_flags", "Error: --resume-session-at requires --resume");
        return Ok(1);
    }
    if cli.resume_drops_turn.is_some() && cli.resume_session_at.is_none() {
        console::cli_error!(cause: "invalid_flags", "Error: --resume-drops-turn requires --resume-session-at");
        return Ok(1);
    }
    if cli.await_claim {
        if !(cli.print && input_format == InputFormat::StreamJson && output_format == OutputFormat::StreamJson) {
            console::cli_error!("Error: --await-claim requires --print with --input-format=stream-json and --output-format=stream-json.");
            return Ok(1);
        }
        if cli.continue_session || cli.resume.is_some() || cli.fork_session {
            console::cli_error!("Error: --await-claim cannot be combined with --continue, --resume or --fork-session.");
            return Ok(1);
        }
        if cli.sdk_url.is_some() {
            console::cli_error!("Error: --await-claim cannot be used with --sdk-url.");
            return Ok(1);
        }
        if crate::env_registry::env_tri_in(&|name| std::env::var(name).ok(), "CLAUDE_CODE_SUBPROCESS_ENV_SCRUB") == Some(true) {
            console::cli_error!("Error: --await-claim cannot be used with CLAUDE_CODE_SUBPROCESS_ENV_SCRUB: the subprocess sandbox pins its protected paths to the launch directory at start-up.");
            return Ok(1);
        }
        if spare::settings_flag_blocks_file_reads(cli.settings.as_deref()) {
            console::cli_error!("Error: --await-claim cannot be used with permissions.blockFileToolReadsOutsideWorkingDirectories: that setting admits only the folders given at the launch, and a spare is launched before its project is known. Start the session in its project's folder instead.");
            return Ok(1);
        }
    }
    if cli.hold_repository_while_parked && !cli.await_claim {
        console::cli_error!("Error: --hold-repository-while-parked requires --await-claim.");
        return Ok(1);
    }
    if cli.replay_user_messages
        && (input_format != InputFormat::StreamJson || output_format != OutputFormat::StreamJson)
    {
        console::cli_error!("Error: --replay-user-messages requires both --input-format=stream-json and --output-format=stream-json.");
        return Ok(1);
    }
    match hidden_flags::stream_options(&hidden_flags::StreamOptions {
        prompt_suggestions: cli.prompt_suggestions.as_deref().is_some_and(|value| matches!(value, "true" | "1" | "yes" | "on")),
        include_partial_messages: cli.include_partial_messages,
        forward_subagent_text: cli.forward_subagent_text,
        forward_subagent_text_env: env_registry::env_bool("CLAUDE_CODE_FORWARD_SUBAGENT_TEXT"),
        non_interactive: is_print,
        stream_json_output: output_format == OutputFormat::StreamJson,
    }) {
        Ok(forward) => sdk_control::initialize::note_launch_forward_subagent_text(forward),
        Err(message) => {
            console::cli_error!("{message}");
            return Ok(1);
        }
    }
    sdk_control::initialize::note_launch_system_prompt_snapshot(cli.system_prompt_snapshot.as_deref());
    if cli.plan_mode_instructions.as_deref().is_some_and(|text| !text.is_empty()) && !is_print {
        console::cli_error!("Error: --plan-mode-instructions only works with --print.");
        return Ok(1);
    }
    sdk_control::initialize::note_launch_plan_mode_instructions(cli.plan_mode_instructions.as_deref());
    if cli.session_mirror && output_format == OutputFormat::StreamJson {
        session_mirror::enable();
    }
    if let Some(tag) = cli.workload.as_deref().filter(|tag| is_print && !tag.is_empty()) {
        prompt::note_launch_workload(tag);
    }
    warn_unknown_model();
    if let Some(message_id) = cli.rewind_files.clone() {
        if cli.resume.as_deref().is_none_or(str::is_empty) {
            eprintln!("Error: --rewind-files requires --resume");
            console::exit_cause("invalid_flags");
            return Ok(1);
        }
        if !cli.prompt.is_empty() {
            eprintln!("Error: --rewind-files is a standalone operation and cannot be used with a prompt");
            console::exit_cause("invalid_flags");
            return Ok(1);
        }
        let resume = cli.resume.clone().unwrap_or_default();
        return Ok(run_rewind_files(&cwd, &cli.add_dir, &resume, &message_id));
    }
    if is_print {
        if let Some(id) = &cli.resume {
            let valid_id = id.len() == 36
                && id.chars().enumerate().all(|(index, ch)| match index {
                    8 | 13 | 18 | 23 => ch == '-',
                    _ => ch.is_ascii_hexdigit(),
                });
            if !valid_id {
                if id.is_empty() {
                    eprintln!("Error: --resume requires a valid session ID or session title when used with --print. Usage: claude -p --resume <session-id|title>");
                } else {
                    eprintln!("Error: --resume requires a valid session ID or session title when used with --print. Usage: claude -p --resume <session-id|title>. Provided value \"{id}\" is not a UUID and does not match any session title.");
                }
                console::exit_cause("resume_target_not_found");
                return Ok(1);
            }
        }
    }

    #[cfg(windows)]
    if input_format == InputFormat::StreamJson && cli.sdk_url.is_none() && !stdin_tty {
        if let Some(Err(message)) = platform::disconnected_stdin(true) {
            eprintln!("{message}");
            return Ok(1);
        }
    }
    let mut stdin_prompt: Option<String> = None;
    let mut needs_marker = false;
    if is_print && input_format != InputFormat::StreamJson {
        // Piped input joins the prompt argument; on its own it is the prompt.
        let text = if stdin_tty {
            String::new()
        } else {
            let Some(text) = read_stdin_with_grace(std::time::Duration::from_secs(3)) else {
                return Ok(1);
            };
            text
        };
        if cli.prompt.is_empty() && text.is_empty()
            && (cli.continue_session || cli.resume.is_some()) && agent::deferred_resume_enabled()
        {
            needs_marker = true;
        } else if cli.prompt.iter().all(|word| word.trim().is_empty()) && text.trim().is_empty() {
            if text.is_empty() && (cli.prompt.is_empty() || cli.prompt.len() == 1 && cli.prompt[0].is_empty()) {
                eprintln!("Error: Input must be provided either through stdin or as a prompt argument when using --print");
            } else {
                eprintln!("Error: Input contained only whitespace. Provide a prompt with text through stdin or as a prompt argument when using --print");
            }
            console::exit_cause("no_input");
            return Ok(1);
        }
        if !text.is_empty() {
            stdin_prompt = Some(text);
        }
    } else if !is_print && !stdin_tty {
        if input_format != InputFormat::StreamJson {
            let text = match early_piped.take() {
                Some(text) => text,
                None => {
                    let Some(text) = read_stdin_with_grace(std::time::Duration::from_secs(3)) else {
                        return Ok(1);
                    };
                    text
                }
            };
            if !text.is_empty() {
                stdin_prompt = Some(text);
            }
        }
        attach_terminal_stdin();
    }
    if is_print && output_format == OutputFormat::StreamJson && !cli.verbose && cli.sdk_url.is_none() {
        eprintln!("Error: When using --print, --output-format=stream-json requires --verbose");
        console::exit_cause("invalid_flags");
        return Ok(1);
    }
    let json_schema = match cli.json_schema.as_deref()
        .filter(|_| is_print || std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg"))
    {
        None => None,
        Some(text) => match serde_json::from_str::<Value>(text) {
            Err(_) => {
                // The refusal carries `JSON.parse`'s own wording, not the
                // parser's line and column.
                let message = crate::chrome::jsc_json::parse_error(text)
                    .unwrap_or_else(|| "JSON Parse error: Unexpected EOF".to_string());
                eprintln!("Error: --json-schema is not valid JSON: {message}");
                return Ok(1);
            }
            Ok(schema) if !schema.is_object() => {
                eprintln!("Error: --json-schema must be a JSON object");
                return Ok(1);
            }
            Ok(schema) => Some(schema),
        },
    };
    let has_auth = api.has_auth();

    let command_line_dirs: Vec<_> = cli.add_dir.iter().map(|dir| config::normalize_lexically(&cwd.join(dir))).collect();
    let mut additional_dirs = command_line_dirs.clone();
    for dir in &settings.permissions.additional_directories {
        additional_dirs.push(config::normalize_lexically(&cwd.join(dir)));
    }
    let relaunch_dirs: Vec<PathBuf> = take_relaunch_session_add_dirs(is_print)
        .into_iter()
        .map(|dir| config::normalize_lexically(&cwd.join(dir)))
        .filter(|dir| dir.is_dir() && !dir.starts_with(&cwd) && !additional_dirs.iter().any(|added| dir.starts_with(added)))
        .collect();
    additional_dirs.extend(relaunch_dirs.iter().cloned());
    additional_dirs.sort();
    additional_dirs.dedup();
    mcp::set_workspace_roots(additional_dirs.clone());
    config::add_dir_plugins::set_launch_dirs(command_line_dirs.iter().chain(&relaunch_dirs).cloned().collect());

    let launch = classifier_rules::launch_mode_at_start(
        cli.permission_mode.as_deref(),
        cli.inherit_permission_mode.as_deref(),
        cli.dangerously_skip_permissions,
        main_agent::permission_mode().as_deref(),
    );
    let (mut mode, auto_refused) = agent::mode_from_settings(&launch, !is_print, &model);
    prompt::set_proactivity(startup_proactivity_level(&cli));
    let mut proactivity_auto = false;
    if matches!(cli.proactivity.as_deref(), Some("ask" | "proactive"))
        && !launch.scrubbed
        && cli.permission_mode.is_none()
        && !cli.dangerously_skip_permissions
        && main_agent::permission_mode().is_none()
    {
        let disabled = config::settings_sources().iter().any(|(_, source)| {
            source.get("disableAutoMode").and_then(Value::as_str) == Some("disable")
                || source.pointer("/permissions/disableAutoMode").and_then(Value::as_str) == Some("disable")
        });
        if !cli.bare && !env_registry::env_bool("CLAUDE_CODE_DISABLE_ATTACHMENTS") {
            if !auto_refused && !disabled {
                mode = Mode::Auto;
                proactivity_auto = true;
            }
        } else if cli.proactivity.as_deref() == Some("ask") {
            mode = Mode::Default;
        }
    }
    if config::restricted() && (mode == Mode::BypassPermissions || cli.allow_dangerously_skip_permissions) {
        eprintln!("Error: bypassPermissions not supported in restricted mode");
        return Ok(1);
    }
    // Root may not run with permission checks off, outside a deliberate sandbox.
    startup_guards::refuse_bypass_as_root(
        mode == Mode::BypassPermissions || cli.allow_dangerously_skip_permissions,
    );
    // No mode was asked for: the auto default is the one the model gate may
    // still take back once a resume names the session's model.
    let auto_by_default = cli.permission_mode.is_none()
        && main_agent::permission_mode().is_none()
        && settings.permissions.default_mode.is_none()
        && !cli.dangerously_skip_permissions;
    let auto_from_fallback = auto_by_default && mode == Mode::Auto && !proactivity_auto;
    if cli.enable_auto_mode
        || cli.permission_mode.as_deref() == Some("auto")
        || main_agent::permission_mode().as_deref() == Some("auto")
        || (mode == Mode::Auto && !auto_from_fallback)
        || (cli.permission_mode.is_none() && settings.permissions.default_mode.as_deref() == Some("auto"))
    {
        tui::auto_gate::set_flag_cli();
    }
    let denied: Vec<String> = cli.disallowed_tools.iter().cloned().chain(main_agent::deny_rules()).collect();
    let mut policy = PermissionPolicy::new(
        mode,
        &cli.allowed_tools,
        &denied,
        &[],
        cwd.clone(),
        additional_dirs.clone(),
        !is_print && !config::deny_instead_of_prompting(),
    );
    policy.bypass_available = mode == Mode::BypassPermissions || cli.allow_dangerously_skip_permissions;
    policy.host_directory_sources.extend(command_line_dirs.iter().cloned().map(|dir| (dir, "cliArg")));
    policy.host_directory_sources.extend(relaunch_dirs.into_iter().map(|dir| (dir, "session")));
    policy.label_allow_sources(|_| "cliArg");
    policy.label_deny_ask_sources(|_| "cliArg", |_| "cliArg");
    policy.replace_settings_rules(&loaded.per_source);
    let tool_selection = cli.tools.join(",");
    let toolsearch_selected = cli.tools.is_empty()
        || tool_selection.trim() == "default"
        || tool_selection.split([',', ' ']).any(|name| name.trim() == "ToolSearch");
    tools::set_inline_deferred(cli.bare || policy.denies_entire_tool("ToolSearch") || !toolsearch_selected);
    tools::tasks::set_opt_in(&cli.tools, &cli.allowed_tools);
    embedded_search::set_opt_in(&cli.tools, &cli.allowed_tools);
    let rule_advisories = tool_list_lint::rule_advisories(&loaded.per_source, &cli.allowed_tools, &cli.disallowed_tools);
    if is_print && !matches!(cli.output_format.as_deref(), Some("json" | "stream-json")) {
        for warning in rule_advisories
            .into_iter()
            .map(|advisory| advisory.line)
            .chain(tool_list_lint::warnings(&cli.allowed_tools, &cli.disallowed_tools, &cli.tools))
        {
            eprintln!("{warning}");
        }
    } else if !is_print {
        tool_list_lint::hold_security_notices(rule_advisories);
    }
    // The classifier names the model it could not reach; the plan path is
    // computed per prompt further below.
    policy.model = model.clone();

    // The explicit id and the resume flags only compose under `--fork-session`.
    if cli.session_id.is_some()
        && !cli.fork_session
        && (cli.resume.is_some() || cli.continue_session)
    {
        return Err(anyhow!(
            "Error: --session-id can only be used with --continue or --resume if --fork-session is also specified."
        ));
    }
    let teleported = match cli.teleport.as_deref() {
        Some(id) if interactive => {
            let theme_name = settings.theme.clone().or_else(config::global_theme).unwrap_or_else(|| "dark".into());
            let theme = tui::markdown::Theme::for_name(&theme_name);
            let outcome = if id.trim().is_empty() {
                bridge::teleport::pick(&cwd, &theme).await
            } else {
                bridge::teleport::direct(id.trim(), &cwd, &theme).await
            };
            match outcome {
                Ok(Some(teleported)) => Some(teleported),
                Ok(None) => return Ok(0),
                Err(message) => {
                    cloud::print_wrapped(&message);
                    return Ok(1);
                }
            }
        }
        Some(id) => match cloud::print_teleport(id, &cwd).await {
            Ok(teleported) => Some(teleported),
            Err(message) => {
                eprintln!("{message}");
                return Ok(1);
            }
        },
        None => None,
    };
    if teleported.is_none() && cli.continue_session && cli.resume.is_none() && !cli.fork_session {
        if let Some(id) = background_continuation(&cwd) {
            eprintln!(
                "Your most recent conversation is running in the background (session {id}). Use `claude agents` to find and attach to it, or `claude --resume` to pick another session."
            );
            console::exit_cause("session_held_by_background");
            return Ok(1);
        }
    }
    let mode_pinned = cli.permission_mode.is_some() || proactivity_auto;
    let launch_picker = if interactive && teleported.is_none() && !cli.continue_session && !cli.fork_session {
        launch_picker(&mut cli, &cwd, mode_pinned)
    } else {
        None
    };
    let resumed_copy = teleported.is_none()
        && launch_picker.is_none()
        && (cli.continue_session && cli.resume.is_none() || cli.resume.as_deref() == Some(""))
        && session::latest_lands_on_copy(&cwd, &session::ContinueLaunch {
            fork: cli.fork_session,
            interactive,
            teammate: cli.agent_id.is_some() && cli.team_name.is_some(),
            persistence_disabled: cli.no_session_persistence,
        });
    if resumed_copy {
        cli.fork_session = true;
    }
    // A session a background job holds opens there instead (`resume_held`).
    if teleported.is_none() && !cli.fork_session {
        let held_id = cli.resume.as_deref()
            .map(|value| value.strip_suffix(".jsonl").unwrap_or(value))
            .filter(|id| uuid::Uuid::parse_str(id).is_ok());
        if let Some(held) = held_id.and_then(|id| bg::resume_held(id, None, cli.prompt.first().map(String::as_str))) {
            return Ok(match held {
                bg::HeldResume::Opened(code) => code,
                bg::HeldResume::Refused(message) => {
                    eprintln!("{message}");
                    console::exit_cause("session_held_by_background");
                    1
                }
            });
        }
    }
    // 2.1.346 makes its Ink root before the setup screens and the resume
    // load, so its first bytes come before the history is read: the root's
    // constructor resets the scroll region and shows the cursor when stdout
    // is the terminal (2.1.337 `Rs` constructor at 349859920, `"\x1B7"+Ewn+
    // "\x1B8"+$te`; the root made first thing in `aa` at 342730168 [337-flow];
    // 2.1.346 writes the same 13 bytes ahead of its first frame).
    if interactive && !cli.background && std::io::stdout().is_terminal() {
        use std::io::Write;
        let mut out = std::io::stdout().lock();
        let _ = out.write_all(b"\x1b7\x1b[r\x1b8\x1b[?25h");
        let _ = out.flush();
    }
    config::local_grants::note_local_settings_tracked(&cwd);
    let (mut messages, resumed_id, resumed_name, mut resumed_records, resumed_has_request, resume_lock, prior_cwd, source_request_usage, snapshot_seed, source_snapshot_partial, fork_source_text) = match &teleported {
        Some(teleported) => (teleported.messages.clone(), None, None, Arc::new(teleported.records.clone()), false, None, None, None, session::SnapshotSeed::default(), false, None),
        None if launch_picker.is_some() => (Vec::new(), None, None, Arc::default(), false, None, None, None, session::SnapshotSeed::default(), false, None),
        None => load_resume(&cli, &cwd)?,
    };
    if let Some(id) = resumed_id.as_deref().filter(|_| is_print && teleported.is_none() && cli.sdk_url.is_none()) {
        if let Some(text) = fork_source_text.as_deref() {
            session_owner::restore_text(id, text);
        }
        let transcript = config::project_dir(&cwd).join(format!("{id}.jsonl"));
        if let Some(refused) = session_owner::ask::print_refusal(id, &transcript, cli.fork_session, cli.allow_account_switch) {
            let startup_id = api.session_id().unwrap_or_else(|| fresh_session_id.clone());
            return fail_account_resume(&refused, output_format, &startup_id);
        }
    }
    let deferred_call = resumed_id.as_deref().filter(|_| is_print && !cli.fork_session && !cli.no_session_persistence && resume_lock.is_some())
        .and_then(|id| agent::deferred_resume(&config::project_dir(&cwd).join(format!("{id}.jsonl")), id, &resumed_records, &messages));
    if needs_marker && deferred_call.is_none() {
        eprintln!("Error: No deferred tool marker found in the resumed session. Either the session was not deferred, the marker is stale (tool already ran), it exceeds the tail-scan window, or the conversation was copied in from elsewhere. Provide a prompt to continue the conversation.");
        return Ok(1);
    }
    if let Some(id) = resumed_id.as_deref() {
        let rows = session::shared_rows(&config::project_dir(&cwd).join(format!("{id}.jsonl")));
        let launch = resume_mode::Launch {
            interactive,
            mode_flag: cli.permission_mode.is_some(),
            skip_permissions_flag: cli.dangerously_skip_permissions,
            fork: cli.fork_session,
            auto_from_fallback,
            model: &model,
            permission_prompt_tool: cli.permission_prompt_tool.as_deref(),
            sdk_url: cli.sdk_url.is_some(),
        };
        resume_mode::restore_at_launch(&mut policy, &*rows, id, &launch);
        mode = policy.mode;
    let gate_model = if cli.model.is_none() {
        resumed_model(&resumed_records).unwrap_or_else(|| model.clone())
    } else {
        model.clone()
    };
    if auto_by_default && mode == Mode::Auto && !crate::model::supports_auto_mode(&gate_model) {
        mode = Mode::Manual;
        policy.mode = Mode::Manual;
    }
    }
    let (startup_notice, startup_history_warning, startup_warning, startup_context_note) = match teleported {
        Some(teleported) => (Some(teleported.notice), teleported.history_warning, teleported.warning, Some(teleported.context_note)),
        None => (None, None, None, None),
    };
    if !interactive {
        if let Some(note) = &startup_context_note {
            messages.push(crate::api::Message::user(format!("{note}\n")));
        }
    }
    // A resumed session that ran an agent seats it again (when nothing else
    // is seated) and keeps re-stating it.
    let resumed_agent = if resumed_id.is_some() {
        main_agent::restore(&resumed_records, &cwd, input_format == InputFormat::StreamJson, cli.agent.is_some())
    } else {
        main_agent::Resumed::default()
    };
    if let Some(refusal) = &resumed_agent.refusal {
        eprintln!("{refusal}");
        return Ok(1);
    }
    let startup_warning = match resumed_agent.warning.clone() {
        Some(warning) if is_print => {
            eprintln!("{warning}");
            startup_warning
        }
        Some(warning) => startup_warning.or(Some(warning)),
        None => startup_warning,
    };
    let resumed_agent_model = resumed_agent.model.as_deref().filter(|_| cli.model.is_none());
    if cli.model.is_some() || main_agent::model().is_some() || resumed_agent_model.is_some() {
        crate::model_switch::pin_model();
    }
    let (model, display_model) = match resumed_agent_model {
        Some(requested) => (requested_model_id(requested), requested_model_display(requested)),
        None => (model, display_model),
    };
    crate::model_switch::note_initial_model(requested_model.as_deref());
    let mut restored_choice = None;
    let mut startup_warning = startup_warning;
    // Print sessions let downloads run alongside the turn. Only the interactive
    // launcher waits for the batch and displays a failure count.
    if let (true, Some(downloads)) = (interactive, downloads) {
        match downloads.await {
            Ok(Some(warning)) => match &mut startup_warning {
                Some(previous) => previous.push_str(&format!("\n{warning}")),
                None => startup_warning = Some(warning),
            },
            Ok(None) => {}
            Err(error) => {
                console::cli_error!("Couldn't download files: {error}");
                return Ok(1);
            }
        }
    }
    let before_restore = crate::model_switch::mode_model(requested_model.as_deref(), &model, mode);
    let (model, display_model) = match resumed_id.as_deref() {
        Some(_) => match ApiClient::from_settings(&settings, None, !is_print) {
            Ok(client) => {
                let (restored, warning) =
                    crate::model_switch::restore_on_resume(&client, &resumed_records, requested_model.as_deref(), cli.fork_session).await;
                match warning {
                    Some(warning) if is_print => crate::model_switch::note_resume_warning(warning),
                    warning => startup_warning = startup_warning.or(warning),
                }
                match restored {
                    Some(restored) => {
                        crate::plan_model::set_setting(Some(&restored));
                        restored_choice = Some(restored.clone());
                        (requested_model_id(&restored), requested_model_display(&restored))
                    }
                    None => (model, display_model),
                }
            }
            Err(_) => (model, display_model),
        },
        None => (model, display_model),
    };
    policy.model = model.clone();
    let fork_copy = if cli.fork_session {
        if let Some(source_id) = resumed_id.as_deref() {
            let transcript = config::project_dir(&cwd).join(format!("{source_id}.jsonl"));
            let copied = match fork_source_text.as_deref() {
                Some(text) => session::fork_rows_from_text(text, cli.reply_on_resume),
                None => session::fork_rows(&transcript, cli.reply_on_resume),
            }.map_err(|error| anyhow!("Could not copy fork source: {error}"))?;
            resumed_records = Arc::new(session::selected_fork_records(&resumed_records, &copied.rows, copied.dropped_unanswered.as_deref())
                .map_err(|error| anyhow!("Could not select fork safety history: {error}"))?);
            if cli.reply_on_resume {
                drop_unanswered_tool_use(&mut messages, &mut Arc::default());
            }
            if !resumed_has_request {
                messages = session::messages_from_rows(&copied.rows)?;
            }
            let mut rows = copied.rows;
            for row in rows.iter_mut().filter(|row| row["type"] == "system" && row["subtype"] == "model_refusal_fallback") {
                if let Some(fields) = row.as_object_mut() {
                    fields.insert("neutralizedByFork".into(), Value::Bool(true));
                }
            }
            Some(rows)
        } else {
            None
        }
    } else {
        None
    };
    let fork_ai_title = if cli.fork_session {
        fork_source_text.as_deref().and_then(|text| session::transcript_titles_from_text(text).ai)
    } else {
        None
    };
    drop(fork_source_text);
    let restored_classifier_journal = classifier_replay::restore(&resumed_records);
    let requestless_replay = if resumed_id.is_some() && !resumed_has_request {
        instruction_refresh::restore_requestless(&resumed_records, &mut messages, &model)
    } else {
        instruction_refresh::RequestlessReplay::default()
    };
    let mut session_id = if let Some(id) = cli.session_id.clone() {
        let id = id.parse::<Uuid>().map_err(|_| anyhow!("Invalid session ID: {id}"))?.to_string();
        if cli.fork_session && resumed_id.as_deref().is_some_and(|source| {
            source.parse::<Uuid>().ok() == Some(id.parse::<Uuid>().expect("validated UUID"))
        }) {
            return Err(anyhow!("A fork must use a different session ID from its source"));
        }
        id
    } else if let Some(id) = resumed_id.clone() {
        if cli.fork_session {
            Uuid::new_v4().to_string()
        } else {
            id
        }
    } else if (!crate::env_registry::env_bool("CLAUDE_CODE_CHILD_SESSION")
        || crate::env_registry::env_bool("CLAUDE_CODE_DISABLE_NESTED_SESSION_ID")
        || cli.sdk_url.as_deref().is_some_and(|url| !url.is_empty()))
        && std::env::var("CLAUDE_CODE_REMOTE_SESSION_ID").is_ok_and(|id| !id.trim().is_empty())
    {
        bridge::worker::resume_session_uuid("https://localhost/").unwrap_or_else(|| fresh_session_id.clone())
    } else {
        api.session_id().unwrap_or_else(|| fresh_session_id.clone())
    };
    if is_print {
        let launch_notices = [
            ("plugin-agent-setting-deprecated", plugin_agent_notice.as_deref()),
            ("agent-file-held-back", agent_held_notice.as_deref()),
            ("model-context-window", model_window_notice.as_deref().filter(|_| output_format == OutputFormat::StreamJson)),
        ];
        for (key, text) in launch_notices {
            let Some(text) = text else { continue };
            match output_format {
                OutputFormat::StreamJson => output::emit(&serde_json::json!({
                    "type": "system",
                    "subtype": "notification",
                    "key": key,
                    "text": text,
                    "priority": "high",
                    "color": "warning",
                    "uuid": Uuid::new_v4().to_string(),
                    "session_id": session_id,
                }))?,
                OutputFormat::Json => skills::debug_log_line(text),
                _ => eprintln!("{text}"),
            }
        }
        if let Some(reason) = code_mode_decision.reason.as_deref() {
            emit_code_mode_refusal(reason, code_mode_decision.asked_in_flag, output_format, &session_id)?;
        }
        if let Some(reason) = code_mode::confirm_headless().await {
            emit_code_mode_refusal(&reason, code_mode::asked_in_flag(), output_format, &session_id)?;
        }
        if let Some(reason) = code_mode::withdraw_once_model_known(&model) {
            emit_code_mode_refusal(&reason, code_mode::asked_in_flag(), output_format, &session_id)?;
        }
    } else {
        code_mode::note_model(&model);
    }
    if let Some(id) = resumed_id.as_deref() {
        let transcript_rows = session::shared_rows(&config::project_dir(&cwd).join(format!("{id}.jsonl")));
        let session = code_mode::resume::Session {
            repl_mode: code_mode::resume::recorded_mode(&*transcript_rows),
            records: &*transcript_rows,
        };
        let mut notices = Vec::new();
        let plan = code_mode::resume::plan(&session, &mut |text| notices.push(text.to_string()));
        for text in notices {
            announce_code_mode_resume(&text, output_format, is_print, &session_id)?;
        }
        code_mode::resume::apply(&plan);
        code_mode::resume::adopt(&*transcript_rows);
    }
    code_mode::resume::record(&session_id, false);

    if cli.session_id.is_some() && resumed_id.is_none() {
        if session::session_id_exists(&cwd, &session_id)? {
            return Err(anyhow!("Error: Session ID {session_id} is already in use."));
        }
    }
    // The configuration folder and the auto-memory folder come before any
    // transcript folder, as in the reference: its startup config save makes
    // the configuration folder for its backups (2.1.337 @326986524), and the
    // memory folder's `mkdir -p` the project folder, both with the default
    // mode (0775 under a umask of 002), where a transcript's own makes 0700.
    let _ = std::fs::create_dir_all(config::config_dir());
    config::ensure_memory_dir(&cwd, cli.bare);
    let persist = !cli.no_session_persistence;
    let fork_lock = if persist && cli.fork_session && resumed_id.is_some() {
        let dir = config::project_dir(&cwd);
        std::fs::create_dir_all(&dir)?;
        let path = dir.join(format!("{session_id}.jsonl"));
        let lock = session::lock_session(&path)
            .map_err(|error| anyhow!("Could not lock fork destination: {error}"))?;
        if session::session_id_exists(&cwd, &session_id)? {
            return Err(anyhow!("Error: Session ID {session_id} is already in use."));
        }
        Some(lock)
    } else {
        None
    };
    let fork_guard = if fork_lock.is_some() {
        let path = config::project_dir(&cwd).join(format!("{session_id}.jsonl"));
        Some(session::SafetyGuard::begin(&path)
            .map_err(|error| anyhow!("Could not guard fork initialization: {error}"))?)
    } else {
        None
    };
    let mut session = if persist {
        Some(session::Session::create_with_lock(
            &cwd,
            &model,
            Some(&session_id),
            cli.name.as_deref().or(resumed_name.as_deref()),
            fork_guard.as_ref(),
            if cli.fork_session { fork_lock.as_ref() } else { resume_lock.as_ref() },
            resumed_id.is_none() || cli.fork_session,
        ).map_err(|error| anyhow!("Could not open required session transcript: {error}"))?)
    } else {
        None
    };
    if cli.print && input_format != InputFormat::StreamJson && cli.sdk_url.is_none()
        && cli.resume.is_none() && !cli.continue_session && !cli.fork_session && startup_context_note.is_none()
        && cli.agent_id.is_none() && launched_worktree.is_none()
        && cli.prompt.first().map(String::as_str).or(stdin_prompt.as_deref()).is_some_and(|text| !text.starts_with('/'))
        && std::env::var_os("CLAUDE_CODE_SESSION_KIND").is_none()
        && bridge::worker::active().is_none()
        && session.as_ref().is_some_and(session::Session::print_project_creation_denied)
    {
        // A text answer needs no recorder. Keep `persist` set: peer replies
        // and tool authorizations must still fail without a durable journal.
        session = None;
    }
    if let Some(s) = &mut session {
        session_id = s.id.clone();
        // Only the TUI hands its resumed records' messages to the recorder
        // (`App::new`); elsewhere the recorder copies them now.
        if !interactive {
            s.record.settle_replay();
        }
        // A fork takes its prompt view from the rows it copies.
        if !cli.fork_session {
            snapshot_seed.seed(&mut s.record);
        }
        // The transcript's own `agent-setting` wins over this launch's agent.
        s.set_agent_setting(resumed_agent.setting.clone().or_else(|| main_agent::current().map(|agent| agent.agent_type.clone())));
    }
    if cli.fork_session {
        // A fork starts a plan of its own: a new slug, seeded with the plan the
        // source session had written.
        if let (Some(source_id), Some(s)) = (resumed_id.as_deref(), session.as_mut()) {
            s.defer_fork_state(&resumed_records);
            let transcript =
                config::project_dir(&cwd).join(format!("{source_id}.jsonl"));
            s.defer_fork_copy(fork_copy.context("Missing validated fork source ancestry")?);
            s.defer_fork_inherited_journal(&restored_classifier_journal)
                .map_err(|error| anyhow!("Invalid inherited safety context: {error}"))?;
            if interactive && std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() != Ok("bg") {
                s.inherit_titles(fork_ai_title.as_deref(), None, true);
            }
            if let Some(slug) = session::transcript_plan_slug(&transcript) {
                s.copy_plan_from(prompt::plan_path_for_slug(&slug));
            }
        }
    }
    if let (Some(guard), Some(session)) = (fork_guard, session.as_mut()) {
        session.defer_fork_guard(guard);
    }
    // A conversation the model ended is not continued in print mode: the
    // refusal follows the SessionStart hooks and comes ahead of the worktree
    // check (`DK`, 337@378574905). It opens ended in the terminal.
    let ended = resumed_id.as_deref().is_some_and(|id| {
        compact::ended::in_rows(&*session::shared_rows(&config::project_dir(&cwd).join(format!("{id}.jsonl"))), id)
    });
    let ended_refusal = ended && is_print;
    compact::ended::set(ended);
    let worktree_refusal = if resumed_id.is_some() && !cli.fork_session && !ended_refusal {
        let recorded = match session.as_ref() {
            Some(s) => s.recorded_worktree().cloned(),
            None => resumed_id.as_deref().and_then(|id| {
                session::recorded_worktree_in(&*session::shared_rows(&config::project_dir(&cwd).join(format!("{id}.jsonl"))))
            }),
        };
        recorded.as_ref().and_then(worktree_launch::verify_resume_worktree)
    } else {
        None
    };
    let binding_cleared = session.is_some();
    if worktree_refusal.as_ref().is_some_and(|refusal| refusal.poisoned) {
        if let Some(s) = session.as_mut() {
            s.record_worktree_state(None);
        }
    }
    let resume_worktree_warning = match worktree_refusal {
        Some(refusal) if is_print => {
            if !refusal.poisoned {
                let reason = if refusal.reason == "unverifiable" { "worktree_unverified" } else { "worktree_resume_refused" };
                return fail_worktree_resume(&worktree_launch::worktree_resume_refusal_error(&refusal, None), reason, output_format, &session_id);
            }
            if refusal.reason != "worktree-gone" {
                let message = worktree_launch::worktree_resume_refusal_error(&refusal, Some(binding_cleared));
                return fail_worktree_resume(&message, "worktree_resume_refused", output_format, &session_id);
            }
            eprint!("{}", worktree_launch::worktree_gone_headless_notice(&refusal, binding_cleared));
            None
        }
        Some(refusal) => Some(worktree_launch::worktree_resume_notice(&refusal, !binding_cleared)),
        None => None,
    };
    let launched_worktree = launched_worktree.map(|mut state| {
        state.session_id = session_id.clone();
        if let Some(s) = session.as_mut() {
            // An unnamed worktree takes the session's plan slug as its name.
            if cli.worktree.as_deref() == Some("") {
                s.set_slug(&state.worktree_name);
            }
            s.record_worktree_state(Some(&state));
        }
        state
    });
    if !messages.is_empty() {
        if let Some(s) = session.as_mut() {
            s.had_prompt = true;
        }
    }
    drop(resume_lock);
    drop(fork_lock);
    // A background session that got this far has read the conversation it
    // continues: a `/background` foreground waiting on it may let go.
    bg_rv::report_opened(&session_id);
    api.replace_session_id(&session_id)?;
    // The debug log follows the session that owns the process: `--debug`
    // records here from startup and leaves a `latest` pointer beside it.
    crate::skills::init_debug_log(&session_id, cli.debug.as_deref(), cli.debug_file.as_deref());
    crate::model_catalog::published::flush_log();
    if cli.debug.is_some() || cli.debug_file.is_some() {
        crate::sandbox::log_runtime_lookup();
    }
    crate::skills::debug_log_line(&format!(
        "Session {session_id} started in {}",
        cwd.display()
    ));
    // A resumed session carries the cost of every process before it.
    let resumed_cost = session
        .as_ref()
        .map(|s| s.record.total_cost)
        .unwrap_or(0.0);
    if cli.fork_session {
        messages = messages.clone();
    }

    // The settings hooks `disableAllHooks` and the managed settings leave,
    // then each enabled plugin's, plugin by plugin in `enabledPlugins`
    // order: its `hooks/hooks.json`, then the manifest's.
    let merged_hooks = config::session_hooks(&cwd, &loaded);
    let hooks = Arc::new(
        HookRunner::new(merged_hooks, cwd.clone(), !cli.bare)
            .gated_by_trust(interactive, worktree_launch::launch_dir().unwrap_or(&cwd))
            .streaming_hook_events(is_print && output_format == OutputFormat::StreamJson && cli.include_hook_events),
    );
    hooks.serve_session();

    let custom_system = file_first(cli.system_prompt_file.as_ref().and_then(|path| read_prompt_file(path).ok()), cli.system_prompt.clone());
    let append_file = cli
        .append_system_prompt_file
        .as_ref()
        .and_then(|path| read_prompt_file(path).ok());
    let mut append = file_first(append_file, cli.append_system_prompt.clone());
    if let Some(helper) = policy_helpers::append_system_prompt() {
        append = Some(match append {
            Some(own) => format!("{own}\n\n{helper}"),
            None => helper,
        });
    }
    // Hooks read the session id from the environment and write the exports
    // they accumulate to a per-hook file.
    std::env::set_var("CLAUDE_SESSION_ID", &session_id);
    // `--teammate-mode` (`setCliTeammateModeOverride`): the `/config` row names it until a pick replaces it.
    if let Some(mode) = cli.teammate_mode.as_deref().filter(|mode| matches!(*mode, "auto" | "tmux" | "iterm2" | "in-process")) {
        teams::set_mode_override(mode);
    }
    // Agent Teams: an interactive session that is not itself a teammate owns the team.
    if interactive && cli.agent_id.is_none() && teams::enabled() {
        teams::init_session(&session_id, &cwd);
        teams::runtime::start_lead_poller();
    }
    if teams::enabled() {
        if let (Some(agent_id), Some(name), Some(team)) = (cli.agent_id.clone(), cli.agent_name.clone(), cli.team_name.clone()) {
            teams::teammate_process::init(teams::teammate_process::Identity {
                agent_id,
                name,
                team,
                color: cli.agent_color.clone(),
                plan_mode_required: cli.plan_mode_required,
                parent_session_id: cli.parent_session_id.clone(),
                lead_verify_key: cli.lead_verify_key.clone(),
                agent_type: cli.agent_type.clone(),
            });
            append = teams::teammate_process::with_addendum(append);
        }
    }
    scratchpad::start(&cwd, &session_id);
    tools::artifact::kick_roster();
    let initial_model_usage = session.as_ref().map(|s| s.record.model_usage.clone()).unwrap_or_default();
    let session = Arc::new(Mutex::new(session));
    let _ = SESSION_END_CONTEXT.set(SessionEndContext {
        hooks: hooks.clone(),
        session_id: session_id.clone(),
        session: session.clone(),
    });
    install_session_signal_handlers()?;
    if !cli.bare {
        peer::spawn_listener();
        if let Some(path) = peer::active_socket_path() {
            skills::debug_log_at("INFO", &format!("[uds-messaging] Listening: {path}"));
        }
    }
    {
        let (watched, fallback_id, transcripts) = (session.clone(), session_id.clone(), config::project_dir(&cwd));
        file_watch::initialize(&cwd, hooks.clone(), move || session_fields(&watched, &fallback_id, &transcripts));
    }
    crate::plugin_market::install_join::start(&cwd, interactive);
    // An interactive session runs its SessionStart hooks once the trust
    // dialog has answered (`tui::run`); a print run here, before init.
    if (cli.resume.is_some() || cli.continue_session) && !messages.is_empty() {
        let _ = SESSION_START_SOURCE.set(if cli.fork_session { "fork" } else { "resume" });
    }
    if interactive {
        let _ = SESSION_START_MODEL.set(model.clone());
    } else {
        let stream_json = matches!(
            crate::output::OutputFormat::parse(cli.output_format.as_deref().unwrap_or("text")),
            Ok(crate::output::OutputFormat::StreamJson)
        );
        if let Some(trigger) = (cli.init || cli.maintenance).then(|| if cli.init { "init" } else { "maintenance" }) {
            run_setup(&hooks, &session_id, &cwd, trigger, stream_json).await;
        }
        // Hooks modules load before SessionStart, so `classic.*` hears it.
        if crate::mods::declared() {
            crate::mods::start(&crate::mods::Session { cwd: cwd.clone(), session_id: session_id.clone(), interactive: false, model: model.clone(), runtime: std::sync::Weak::new() }).await;
        }
        let ran_start_hooks = !spare::SPARE.parked() && run_session_start(&hooks, &session_id, &cwd, stream_json).await;
        if ended_refusal {
            return fail_resume(compact::ended::RESUME_REFUSAL, compact::ended::EXIT_REASON, None, output_format, &session_id);
        }
        if stream_json && !ran_start_hooks {
            if let Some(line) = stream_events::ui_invalidate(&cwd, &loaded, cli.bare, &session_id) {
                let _ = output::emit(&line);
            }
        }
        if stream_json {
            crate::mods::dev_mods::attach_print_stream(session_id.clone());
        }
    }

    let cli_effort = cli.effort.as_deref().and_then(|raw| {
        let level = match raw.trim().to_lowercase().as_str() {
            "med" => "medium".to_string(),
            other => other.to_string(),
        };
        if matches!(level.as_str(), "low" | "medium" | "high" | "xhigh" | "max" | "ultracode") {
            Some(level)
        } else {
            eprintln!("Warning: Unknown --effort value '{raw}' \u{2014} ignoring it and using the default effort. Valid values: low, medium, high, xhigh, max.");
            None
        }
    });
    let effort_raw = cli_effort
        .or_else(|| std::env::var("CLAUDE_CODE_EFFORT_LEVEL").ok())
        .filter(|v| !v.is_empty());
    // Keep the user's selection separate so the terminal can explain a conflicting lock.
    let effort = crate::effort_command::locked_level(&model)
        .or_else(|| effort_raw.as_deref().filter(|v| *v != "auto" && *v != "unset").map(str::to_string))
        .unwrap_or_else(|| model::effort::session_level(&model));
    let tools_arg = if cli.tools.is_empty() {
        None
    } else {
        Some(cli.tools.join(","))
    };
    let web_fetch_routed = builtin_agents::web_fetch_routed(
        announced_tool_names(policy.announced_catalog(&model), tools_arg.as_deref(), &policy)
            .iter().any(|name| name == "Agent" || name == "Task"),
        &policy, 0, &cwd,
    );
    // The agent loop rebuilds the pool from the same inputs when a settings
    // reload changes the permission rules (`tool_pool::live`).
    let pool = tool_pool::Pool {
        is_print,
        single_shot: is_print && input_format != InputFormat::StreamJson,
        bare: cli.bare,
        tools_arg: tools_arg.clone(),
        disable_slash_commands: cli.disable_slash_commands,
        web_fetch_routed,
    };
    let enabled_tools = pool.enabled(&model, &policy);
    prompt::note_shell_tool(&enabled_tools);
    let rt = Arc::new(Runtime {
        code_mode: Default::default(),
        cwd: Mutex::new(cwd.clone()),
        additional_dirs: additional_dirs.clone(),
        project_dir: config::project_dir(&cwd),
        cron_project: crate::platform::canonicalize(&cwd)?,
        api,
        model: Mutex::new(model.clone()),
        configured_model: Arc::new(Mutex::new(
            match cli.model.clone() {
                Some(named) => Some(named),
                None if main_agent::model().is_some() => None,
                None => std::env::var("ANTHROPIC_MODEL").ok().filter(|named| !named.is_empty()).or_else(|| settings.model.clone()),
            }
            .or_else(|| restored_choice.clone())
            .filter(|named| !named.trim().is_empty() && !named.trim().eq_ignore_ascii_case("default")),
        )),
        small_model: small_model.clone(),
        fallback_models: agent::configured_fallbacks(fallback_models.as_deref()),
        effort: Mutex::new(effort.clone()),
        owner_session_id: session_id.clone(),
        abort: Arc::new(AtomicBool::new(false)),
        classifier_notice: Arc::new(agent::AutoNoticeGate::default()),
        interactive: !is_print,
        single_shot: is_print && input_format != InputFormat::StreamJson,
        bare: cli.bare,
        disable_slash_commands: cli.disable_slash_commands,
        thinking_updates: !is_print || output_format == OutputFormat::StreamJson,
        depth: 0,
        todos: Mutex::new(Vec::new()),
        read_files: Mutex::new(HashMap::new()),
        read_states: Mutex::new(HashMap::new()),
        context_room: Default::default(),
        media_limits: Default::default(),
        start_only: Mutex::new(Default::default()),
        usage: Mutex::new(Usage::default()),
        policy: Arc::new(Mutex::new(policy)),
        hooks: hooks.clone(),
        crons: Arc::new(Mutex::new(Vec::new())),
        cron_armed: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        total_cost: Arc::new(Mutex::new(resumed_cost)),
        // A resumed session's usage was reported by its earlier results.
        usage_reported: Arc::new(Mutex::new(initial_model_usage.clone())),
        session_usage: Arc::new(Mutex::new(initial_model_usage)),
        cost_since_result: Arc::new(Mutex::new(HashMap::new())),
        subagent_stats: Arc::new(Mutex::new(Default::default())),
        result_index: Arc::new(std::sync::atomic::AtomicU64::new(0)),
        permission_denials: Arc::new(Mutex::new(Vec::new())),
        session: session.clone(),
        classifier_session: session,
        session_persistence: persist,
        loaded_tools: Mutex::new(Vec::new()),
        mcp_announcements: Mutex::new(Default::default()),
        enabled_tools,
        default_tool_selection: tools_arg.as_deref().is_none_or(|arg| arg.trim() == "default"),
        subagent_excluded_tools: Vec::new(),
        subtask_no_detach: false,
        loaded_skills: Mutex::new(Vec::new()),
        inbound: Mutex::new(std::collections::VecDeque::new()),
        agent_messages: Mutex::new(std::collections::VecDeque::new()),
        agent_sessions: Mutex::new(std::collections::HashMap::new()),
        coordinator_inbox: None,
        inbound_notify: tokio::sync::Notify::new(),
        inbound_eof: std::sync::atomic::AtomicBool::new(false),
        inbound_error: Mutex::new(None),
        tasks: Mutex::new(crate::tools::TaskQueue::default()),
        tasks_cv: std::sync::Condvar::new(),
        task_events: Mutex::new(std::collections::VecDeque::new()),
        parent_requests: Arc::new(crate::tools::ParentRequests::new()),
        notifications: Default::default(),
        notification_before_final: std::sync::atomic::AtomicBool::new(false),
        first_request: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        answer: Default::default(),
        journal: Arc::new(Mutex::new(crate::tools::ClassifierJournal::new(restored_classifier_journal))),
        classifier_boundaries: Arc::new(Mutex::new(crate::tools::ClassifierBoundaries::default())),
        observers: crate::observer::hub::Hub::new(),
        worktree: Mutex::new(launched_worktree),
        pending_env: Mutex::new(None),
        denial_tracking: Default::default(),
        review_overflow: Default::default(),
    });
    if interactive {
        teams::teammate_process::start(rt.clone());
    }
    if is_print {
        let (root, roots) = {
            let policy = rt.policy.lock().unwrap_or_else(|error| error.into_inner());
            (policy.root.clone(), policy.roots())
        };
        crate::session::start_folder::record_from_env(cli.sdk_url.as_deref(), &root, &roots);
        crate::session::start_folder::enter(&rt);
    }
    if resumed_id.is_some() {
        crate::compact::restore_discovered(&rt, &resumed_records);
        if !interactive {
            tools::files::restore_reads(&rt, &messages);
        }
    }
    elicitation::install(&rt);
    skills::bind_shell_policy(rt.policy.clone());
    skill_shell_hook::bind(rt.clone());
    tool_search_auto::bind(rt.clone());
    async_hooks::bind(rt.clone(), cli.input_format.as_deref() == Some("stream-json"));
    if !interactive {
        crate::mods::dev_mods::restore(&rt, &session_id);
        crate::peer::headless::start(&rt);
    }
    if !interactive {
        if let Some(title) = hook_fields::take_session_title() {
            if hook_fields::apply_title(&rt, &title) {
                if matches!(crate::output::OutputFormat::parse(cli.output_format.as_deref().unwrap_or("text")), Ok(crate::output::OutputFormat::StreamJson)) {
                    let _ = output::emit(&hook_fields::title_frame(&session_id, &title));
                }
                let kind = crate::env_registry::env_str("CLAUDE_CODE_ENVIRONMENT_KIND");
                if let Some(frame) = bridge::session_start_title(kind.as_deref(), crate::env_registry::env_int("CLAUDE_CODE_WORKER_EPOCH"), &title) {
                    let _ = output::emit(&frame);
                }
            }
        }
    }

    if !cli.bare {
        listing_watch::start(&cwd, &additional_dirs);
        lsp::initialize(&cwd);
        // A settings file or a skill, command or agent definition changed
        // during the session reaches it once its ConfigChange hooks let the
        // change through.
        let (watched, fallback_id, transcripts) = (rt.session.clone(), session_id.clone(), config::project_dir(&cwd));
        let (flag_settings, setting_sources) = (cli.settings.clone(), cli.setting_sources.clone());
        let (runner, reloaded_rt) = (hooks.clone(), rt.clone());
        let settings_dirs = |settings: &config::Settings, cwd: &std::path::Path| -> Vec<PathBuf> {
            settings.permissions.additional_directories.iter().map(|dir| config::normalize_lexically(&cwd.join(dir))).collect()
        };
        let applied_dirs = parking_lot::Mutex::new(settings_dirs(&settings, &cwd));
        // A host's `apply_flag_settings` re-reads the layers through the same
        // handler the file watcher runs.
        let reload: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
                let mut applied = applied_dirs.lock();
                // The directory the session is in now: `set_cwd` moves it.
                let reload_cwd = reloaded_rt.cwd();
                let loaded = config::load_settings(&reload_cwd, flag_settings.as_deref(), setting_sources.as_deref(), false);
                runner.replace_hooks(config::session_hooks(&reload_cwd, &loaded));
                let dirs = settings_dirs(&loaded.merged, &reload_cwd);
                let before = std::mem::replace(&mut *applied, dirs.clone());
                let (added, removed, all) = {
                    let mut policy = reloaded_rt.policy.lock().unwrap_or_else(|error| error.into_inner());
                    policy.replace_settings_rules(&loaded.per_source);
                    mcp::replace_tool_denials(&policy.deny);
                    policy.leave_disabled_bypass_mode(&loaded.per_source);
                    if policy.leave_disabled_auto_mode(loaded.per_source.iter().find(|(name, _)| name == "policySettings").map(|(_, value)| value)) {
                        tui::note_auto_mode_left_by_settings();
                    }
                    let (added, removed) = policy.replace_settings_directories(&before, &dirs, &command_line_dirs);
                    (added, removed, policy.additional_dirs.clone())
                };
                agent::announce_directories(&reloaded_rt, &added, &removed, &all);
                away_summary::settings_reloaded();
                if let Ok(handle) = tokio::runtime::Handle::try_current() {
                    handle.spawn(mcp::reapply_policy());
                }
        });
        config::set_settings_reloader(reload.clone());
        let watched_reload = reload.clone();
        hooks::watch_settings(
            hooks.clone(),
            config::watched_settings_files(&cwd),
            move || session_fields(&watched, &fallback_id, &transcripts),
            move || watched_reload(),
        );
    }

    {
        let idle_rt = rt.clone();
        tokio::spawn(async move {
            loop {
                let due = {
                    let Ok(mut guard) = idle_rt.session.lock() else {
                        return;
                    };
                    guard.as_mut().and_then(session::Session::drain_if_due)
                };
                match due {
                    Some(wait) => tokio::time::sleep(wait).await,
                    None => session::DRAIN_ARMED.notified().await,
                }
            }
        });
    }

    let startup_session = startup_fetch::Session {
        print: is_print,
        claude_ai: rt.api.claude_ai_login(),
        api_key: rt.api.api_key(),
    };
    crate::fast_mode::start(&model, is_print);
    if privacy::background() && !cli.bare {
        let session = startup_session.clone();
        tokio::spawn(async move { crate::fast_mode::prefetch(&session).await });
    }
    let connectors = (privacy::background() && !cli.bare && rt.api.has_auth()).then(|| {
        let session = startup_session.clone();
        tokio::spawn(async move { startup_fetch::claude_ai_connectors(&session).await })
    });
    if connectors.is_none() {
        crate::mcp::note_connector_list_fetched();
    }
    if !cli.bare {
        startup_fetch::spawn_background(startup_session);
    }
    let mut flag_fetch = None;
    if rt.api.has_auth() {
        let remote = is_print && crate::env_registry::js_truthy("CLAUDE_CODE_REMOTE");
        let budget = startup_flag_wait(
            false,
            false,
            config::growthbook_cache_empty(),
            remote,
            crate::env_registry::env_int("CLAUDE_CODE_FLAG_FETCH_WAIT_MS").map(|value| value as u64),
        );
        let mut fetch = tokio::spawn({
            let session_id = session_id.to_string();
            async move { config::refresh_growthbook(&session_id, is_print).await }
        });
        if let Some(budget) = budget.filter(|_| is_print) {
            let _ = tokio::time::timeout(budget, &mut fetch).await;
        }
        flag_fetch = Some(fetch);
    }
    // `--enable-auth-status`: the credential commands' progress goes out as
    // `auth_status` frames.
    if is_print && cli.enable_auth_status && output_format == OutputFormat::StreamJson {
        crate::api::lane::refresh::stream_auth_status(session_id.to_string());
    }
    // The claude.ai marketplace sync starts once the flags are in, in print
    // mode too (the terminal UI starts it beside the official-marketplace
    // install).
    if is_print && !cli.bare {
        crate::claudeai_plugins::sync_marketplaces().await;
    }
    let skills_sync_started = if is_print {
        crate::skills_sync::start_print()
    } else {
        crate::skills_sync::start_interactive();
        None
    };

    let chrome_wiring = chrome::wire(&chrome::Startup {
        flag: chrome::flag_from_args(cli.chrome, cli.no_chrome),
        interactive: !is_print,
        restricted: cli.restricted,
        bypass: cli.dangerously_skip_permissions,
        mcp_configs: &cli.mcp_config,
        offer_blocked: cloud_attach.is_some()
            || cli.teleport.is_some()
            || config::safe_mode()
            || cli.restricted
            || mode == Mode::BypassPermissions
            || (mode == Mode::Plan && (cli.dangerously_skip_permissions || cli.allow_dangerously_skip_permissions))
            // A teammate (`--agent-id`) never gets it either.
            || last_option_value(&crate::argv::args().skip(1).collect::<Vec<_>>(), "--agent-id").is_some(),
    });
    let mcp_specs: Vec<String> = cli.mcp_config.iter().cloned().chain(chrome_wiring.mcp_config).collect();
    runner::mcp_ownership::record(&cli.mcp_config, &cwd);
    crate::nested_memory::judge_with(rt.policy.clone());
    // The session's first eager load of its instruction files: its
    // InstructionsLoaded hooks hear `session_start`.
    let memory = config::collect_memory(&cwd, cli.bare);
    retention::start_background_housekeeping(cwd.clone(), cli.setting_sources.clone(), !is_print, {
        let rt = rt.clone();
        move || rt.session.lock().ok().and_then(|guard| guard.as_ref().map(|session| session.path.clone()))
    });
    instructions_loaded::eager_load(&rt, &memory);
    let claude_md: Vec<config::MemoryFile> = memory;
    sdk_control::initialize::note_launch_prompt(sdk_control::initialize::LaunchPrompt {
        custom: custom_system.clone(),
        append: append.clone(),
        exclude_dynamic: cli.exclude_dynamic_system_prompt_sections,
        output_style: settings.output_style.clone(),
    });

    if !is_print {
        mcp::hold_unapproved_project_servers();
    }
    let mut mcp_servers = mcp::load_servers_tracked(&cwd, &mcp_specs).servers;
    if spare::SPARE.parked() {
        mcp_servers.retain(|name, _| !spare::held_scope(mcp::find_scope(&cwd, name)));
    }
    // MCP tools are held to the session's own deny rules, which a reload
    // replaces (`mcp::replace_tool_denials`).
    mcp::replace_tool_denials(&rt.policy.lock().map_err(|_| anyhow::anyhow!("permission policy lock poisoned"))?.deny);
    let mut mcp_defs = mcp::tool_defs(&mcp_servers, is_print, &cli.allowed_tools, &settings.hooks).await;
    // The permission prompt tool answers prompts; the model never calls it.
    if let Some(prompt_tool) = prompt_tool::mcp_tool() {
        mcp_defs.retain(|def| def.name != prompt_tool);
    }
    // claude.ai connectors mount as pending once their list is in and connect
    // in the background; print mode waits as `mcp::start_claudeai_connectors`
    // says, the TUI never waits on them.
    if let Some(task) = connectors {
        mcp::start_claudeai_connectors(task, session_id.to_string(), is_print).await;
    }
    let mut tool_defs = {
        let policy = rt.policy.lock().map_err(|_| anyhow::anyhow!("permission policy lock poisoned"))?;
        pool.build(&model, mode.as_str(), &policy, &rt.enabled_tools, mcp_defs)
    };
    // The realm's process starts with the session, so a script's first run is not its start-up.
    if code_mode::enabled() {
        rt.code_mode.prewarm_with_probe(&rt, &tool_defs, code_mode_decision.probe);
    } else if let Some(mut child) = code_mode_decision.probe {
        let _ = child.kill().await;
    }
    if coordinator::active() {
        let policy = rt.policy.lock().map_err(|_| anyhow::anyhow!("permission policy lock poisoned"))?;
        coordinator::restrict_main_tools(&mut tool_defs, &model, &rt.enabled_tools, |name| {
            !policy.denies_entire_tool(name) && !(rt.disable_slash_commands && name == "Skill")
        });
    }
    tool_pool::install(pool);
    if tool_defs.iter().any(|def| def.name == "Bash") {
        tools::bash::prewarm_shell_snapshot();
    }
    let structured_output = json_schema.is_some();
    if let Some(schema) = json_schema {
        if let Err(error) = tools::ajv::Draft7::new(&schema) {
            eprintln!("Error: --json-schema is not a valid JSON Schema: {error}");
            return Ok(1);
        }
        if let Some(finding) = schema_lint::lint(&schema) {
            skills::debug_log_at("WARN", &format!("--json-schema: {}: {}", finding.why(), finding.message));
        }
        tool_defs.push(tools::structured_output_def(schema));
        // The declared list keeps the registry's order, so the tool takes its
        // place among the built-ins instead of trailing them.
        tools::sort_defs(&mut tool_defs);
    }
    let mut announced_tools = {
        let policy = rt.policy.lock().map_err(|_| anyhow::anyhow!("permission policy lock poisoned"))?;
        let mut names = announced_tool_names(policy.announced_catalog(&model), tools_arg.as_deref(), &policy);
        extend_with_allowed(&mut names, &cli.allowed_tools, &model);
        names
    };
    if cli.bare {
        announced_tools.retain(|name| tools::bare_builtin(name));
    }
    if rt.disable_slash_commands {
        announced_tools.retain(|name| name != "Skill");
    }
    if let Some(agent) = main_agent::current() {
        announced_tools.retain(|name| main_agent::keeps_tool(&agent, name));
    }
    if web_fetch_routed {
        announced_tools.retain(|name| name != "WebFetch");
    }
    if coordinator::active() {
        announced_tools.retain(|name| coordinator::keeps_tool(name));
    }
    // `system:init` names the startup pool (`tools:Vo`), the tool included.
    if structured_output {
        announce_structured_output(&mut announced_tools);
    }
    if cli.strict_mcp_config {
        let allowed_mcp: Vec<&str> = cli.mcp_config.iter().map(|s| s.as_str()).collect();
        let _ = allowed_mcp;
    }
    if rt.single_shot {
        if let Some(fetch) = flag_fetch.as_mut().filter(|fetch| !fetch.is_finished()) {
            let turn_model = {
                let mode = rt.policy.lock().unwrap_or_else(|error| error.into_inner()).mode;
                crate::plan_model::resolve(mode, &rt.model.lock().unwrap_or_else(|error| error.into_inner()), false)
            };
            crate::model_client_data::wait_with_session_fetch(&turn_model, true, fetch).await;
        }
    }
    let system = prompt::build_harness(
        &PromptContext {
            cwd: &cwd,
            memory_cwd: &cwd,
            model: &model,
            additional_dirs: &additional_dirs,
            claude_md: &claude_md,
            append: append.as_deref(),
            custom: custom_system.as_deref(),
            is_non_interactive: is_print,
            exclude_dynamic: cli.exclude_dynamic_system_prompt_sections,
            output_style: settings.output_style.as_deref(),
            tools: &rt.enabled_tools,
        },
        is_print,
    );

    let opts = agent::RunOptions {
        temperature_override: None,
        model: model.clone(),
        max_tokens: config::max_output_tokens(&model),
        system,
        tools: tool_defs.clone(),
        max_turns: match resolved_max_turns(cli.max_turns, std::env::var("CLAUDE_CODE_MAX_TURNS").ok().as_deref()) {
            Ok(turns) => turn_limit(turns),
            Err(message) => {
                eprintln!("{message}");
                return Ok(1);
            }
        },
        interactive: !is_print,
        depth: 0,
        subagent_parent: None,
        thinking_updates: !is_print || output_format == OutputFormat::StreamJson,
        prompt: None,
        start_gate: None,
        task: None,
        env_delta: None,
        prompt_hooks: Vec::new(),
        answers_peer: false,
        title_gate: None,
        resume_context: resumed_id.as_ref().map(|_| {
            let context = session::resume_context_with_deferred(&resumed_records, &messages, prior_cwd, source_request_usage, deferred_call);
            *context.source_snapshot_partial.lock() = source_snapshot_partial;
            context
        }),
        current_turn_user_index: None,
        failed_announcements: Default::default(),
        command_query: false,
        fallback_models: agent::configured_fallbacks(fallback_models.as_deref()),
        task_budget: cli.task_budget,
    };
    if resumed_id.is_some() {
        let settle = is_print && goal::desktop_own_session() && (cli.fork_session || config::side_chat_enabled());
        let keep = if cli.fork_session { None } else { resumed_id.as_deref() };
        let attachments: Vec<serde_json::Value> = resumed_records.iter()
            .filter(|row| row.get("isSidechain").and_then(serde_json::Value::as_bool) != Some(true))
            .filter_map(|row| row.get("attachment").map(|attachment| if settle {
                goal::settle_foreign(row, attachment, keep)
            } else {
                attachment.clone()
            }))
            .collect();
        goal::restore(&rt, attachments.iter());
    }

    if is_print {
        config::local_grants::record_launch_folder(&cwd, cli.settings.as_deref());
        managed_settings::report_load_errors();
        if let Some(restored) = restored_choice.as_deref() {
            let after_restore = crate::model_switch::mode_model(Some(restored), &model, mode);
            if after_restore != before_restore {
                crate::model_switch::note_source(true, "resume", Some(restored));
                let context_tokens = tui::resumed_context_usage(&resumed_records, &messages).map_or(0, |(tokens, _)| tokens);
                crate::model_switch::switched(&rt, before_restore.clone(), after_restore, context_tokens);
            }
        }
        if !has_auth {
            let cfg = PrintConfig {
                format: output_format,
                include_partial: cli.include_partial_messages || env_registry::env_bool("CLAUDE_CODE_INCLUDE_PARTIAL_MESSAGES"),
                verbose: cli.verbose || cli.sdk_url.is_some(),
                include_hook_events: cli.include_hook_events,
                max_budget_usd: None,
                max_turns: None,
                session_id: session_id.clone(),
                model: model.clone(),
                init_model: None,
                cwd: cwd.clone(),
                additional_dirs: additional_dirs.clone(),
                permission_mode: mode.as_str().to_string(),
                auth_source: "none".to_string(),
                mcp_servers: mcp::init_servers(),
                print_init: true,
                bare: cli.bare,
                announced_tools: announced_tools.clone(),
                hold_result: false,
                stream_input: false,
                origin: None,
                output_style: output_style_name(&cwd),
                local: None,
                inventory: None,
                disable_slash_commands: rt.disable_slash_commands,
            };
            let tool_names: Vec<String> = tool_defs.iter().map(|t| t.name.clone()).collect();
            if oauth::organization_login_ended() {
                let error = api::login_ended_error(false, oauth::login_ended_by_time_limit(), false);
                return output::emit_auth_error(&cfg, &tool_names, &error.to_string());
            }
            let message = if crate::keychain::login_read_unavailable() && keychain_tool_starts() { api::CREDENTIAL_READ_FAILED } else { api::NOT_LOGGED_IN };
            return output::emit_auth_error(&cfg, &tool_names, message);
        }
        if resumed_id.is_some() && !resumed_has_request {
            let level = rt.effort.lock().unwrap_or_else(|error| error.into_inner()).clone();
            let effort = crate::model::per_turn_effort(&model, &level).filter(|_| crate::api::per_turn_control(&model));
            session::state_resumed_effort(&mut messages, effort.as_deref());
            // A manual compact saved its re-announcement after the local
            // command, but it belongs after the next submitted prompt.
            if let Some(next) = compact::take_reannouncement(&mut messages, &resumed_records) {
                if let Some(session) = rt.session.lock().unwrap().as_mut() {
                    session.record.compact_next_prompt = Some(next);
                }
            }
        }
        // A turn the transcript cut off before its answer (after its prompt,
        // its request or a tool result) is closed with the synthetic "No
        // response requested." before the new prompt; a crash restart that
        // goes on with the turn itself keeps it open.
        if resumed_id.is_some()
            && (!resumed_has_request
                || session::needs_context_response(&resumed_records)
                || !crate::env_registry::env_bool("CLAUDE_CODE_RESUME_INTERRUPTED_TURN"))
        {
            tui::owe_requestless_print(&resumed_records);
        }
        output::note_unchecked_actions_host(output_format, cli.sdk_url.is_some());
        if let Some(started) = skills_sync_started {
            crate::skills_sync::print_join(started).await;
        }
        if let Some(id) = resumed_id.as_deref() {
            let rows = session::shared_rows(&config::project_dir(&cwd).join(format!("{id}.jsonl")));
            let records = crate::mods::reask_resumed(&*rows, &mut messages, None).await;
            if !records.is_empty() {
                if let Ok(mut guard) = rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        for record in records {
                            session.record_attachment(record, None, "system", false);
                        }
                    }
                }
            }
        }
        // A print session is up: the transcript's shared parse is let go.
        session::release_shared_rows();
        let instruction_resume = resumed_id.as_ref().map(|_| PrintInstructionResume {
            refresh: instruction_refresh::prepare(&resumed_records, &messages, &claude_md, resumed_has_request, requestless_replay.instructions),
            initial_reminders: !resumed_has_request && !requestless_replay.attribution
                && !rt.session.lock().unwrap().as_ref().is_some_and(|session| session.record.compact_next_prompt.is_some()),
            session_context_recorded: requestless_replay.session_context,
            attribution_recorded: requestless_replay.attribution,
            requestless: !resumed_has_request,
        });
        drop(resumed_records);
        let code = run_print_mode(
            &cli,
            &rt,
            &opts,
            messages,
            &session_id,
            &model,
            &cwd,
            output_format,
            input_format,
            stdin_prompt.as_deref(),
            instruction_resume,
        )
        .await;
        record_cost_state(&rt);
        crate::instructions_loaded::finish_print_reports().await;
        let _ = tokio::task::spawn_blocking(|| crate::mods::wait_for_exit_holds(crate::mods::EXIT_WAIT)).await;
        let _ = tokio::task::spawn_blocking(|| crate::plugin_market::managed_sync::wait_for_exit(crate::plugin_market::managed_sync::EXIT_WAIT)).await;
        let unchecked = output::unchecked_actions_exit(output_format);
        let code = match code {
            Ok(0) if unchecked => Ok(1),
            other => other,
        };
        let current = rt.current_conversation_id().unwrap_or_else(|_| session_id.to_string());
        if persist && cli.sdk_url.is_none() {
            if let Some(warning) = session::print_write_warning(&current) {
                eprintln!("{warning}");
            }
        }
        code.map(|code| output::full_disk_exit(output_format, cli.sdk_url.is_some(), &current, &cwd, code))
    } else {
        let custom_commands = if cli.disable_slash_commands {
            Vec::new()
        } else {
            commands::dispatchable_commands(&cwd)
        };
        let theme_name = settings
            .theme
            .clone()
            .or_else(config::global_theme)
            .unwrap_or_else(|| "dark".into());
        let theme = tui::markdown::Theme::for_name(&theme_name);
        let (initial_prompt, piped_launch) = launch_prompts(cli.prompt.first().map(String::as_str), stdin_prompt.as_deref());
        // A background session restarted after a crash goes on with the
        // turn the crash cut off (`CLAUDE_CODE_RESUME_INTERRUPTED_TURN`): an
        // unanswered prompt is sent again; a cut-off turn goes on under a
        // hidden harness prompt.
        let mut resume_go_on = None;
        let mut reply_on_resume = cli.reply_on_resume && resumed_id.is_some();
        let initial_prompt = match initial_prompt {
            None if resumed_id.is_some() && crate::env_registry::env_bool("CLAUDE_CODE_RESUME_INTERRUPTED_TURN") => {
                let get = |name: &str| std::env::var(name).ok();
                match crate::session::interrupted_turn(&messages, &resumed_records, chrono::Utc::now().timestamp_millis(), &get) {
                    Some(crate::session::InterruptedTurn::Reply) => {
                        reply_on_resume = true;
                        None
                    }
                    Some(crate::session::InterruptedTurn::GoOn(prompt)) => {
                        resume_go_on = Some(prompt);
                        None
                    }
                    None => None,
                }
            }
            prompt => prompt,
        };
        if std::io::stdout().is_terminal()
            && cli.resume.is_none()
            && launch_picker.is_none()
            && !cli.continue_session
            && !cli.fork_session
            && !cli.reply_on_resume
            && cli.prompt.first().is_none()
            && stdin_prompt.is_none()
            && cloud_attach.is_none()
            && config::read_global_root().get("defaultToAgentsView").is_some_and(|value| value.as_bool() == Some(true))
        {
            crate::skills::debug_log_line("tengu_fleetview defaultToAgentsView=true relaunch=false");
            let args = match agentview::parse_args(&[]) {
                Ok(args) => args,
                Err(message) => {
                    eprintln!("{message}");
                    return Ok(1);
                }
            };
            onboarding::ensure_agents_workspace_trust().await?;
            return Ok(fleetview::run(&args));
        }
        // Inside tmux the session reads tmux's mouse and focus-events options
        // in the background and asks whether the client is in control mode.
        crate::tmux_probe::startup();
        // An interactive session publishes its messaging key before the first
        // frame: the file names the socket other sessions reach it on.
        crate::peer::publish_session_key();
        // The fleet view and `agents --json` list sessions through this file.
        let entry_name = cli
            .name
            .clone()
            .unwrap_or_else(|| crate::peer::derived_name(&cwd));
        let key_pending = std::env::var("ANTHROPIC_API_KEY")
            .map(|value| !value.trim().is_empty())
            .unwrap_or(false)
            && !crate::config::env_key_approved()
            && crate::oauth::load().is_none();
        if key_pending {
            crate::peer::publish_session_key();
        } else {
        crate::peer::publish_session_entry(&session_id, &cwd, "cli", &entry_name);
        if let Some(name) = cli.name.as_deref().filter(|name| !name.trim().is_empty()) {
            crate::peer::rename_session_entry(name, "user");
        }
        }
        // `--ide`, `autoConnectIde`, an IDE terminal or CLAUDE_CODE_SSE_PORT:
        // look for the one IDE whose workspace holds this directory.
        ide::start_auto_connect(cli.ide);
        // Among the startup prefetches: the claude.ai quota probe.
        crate::quota::start(&rt.api, cli.bare)?;
        // A `/background` fork running on the service: CLAUDE_CODE_SESSION_KIND
        // is set by the service, and the fork was launched off the foreground's
        // transcript.
        let background_fork = cli.fork_session
            && resumed_id.is_some()
            && std::env::var("CLAUDE_CODE_SESSION_KIND").as_deref() == Ok("bg");
        if let Some(session) = rt.session.lock().unwrap().as_mut() {
            session.set_permission_mode(mode.as_str());
            if let (true, Some(source)) = (background_fork, resumed_id.as_deref()) {
                let titles = session::transcript_titles(&config::project_dir(&cwd).join(format!("{source}.jsonl")));
                let agent_name = std::env::var("CLAUDE_CODE_SESSION_NAME").ok().filter(|name| !name.trim().is_empty());
                session.inherit_titles(titles.ai.as_deref(), agent_name.as_deref(), false);
            }
        }
        if let Some(code) = crate::daemon::sidecar::refuse_untrusted_background(&cwd)
            .or_else(crate::daemon::gateway::stop_without_gateway)
        {
            return Ok(code);
        }
        crate::tui::CLI_TEAMMATE.store(cli.agent_id.is_some() && cli.team_name.is_some(), std::sync::atomic::Ordering::Relaxed);
        let background_flags = background_launch_flags(&cli);
        let result = tui::run(tui::InteractiveOptions {
            rt: rt.clone(),
            model: model.clone(),
            display_model: display_model.clone(),
            initial_verbose,
            model_choice: cli
                .model
                .clone()
                .or_else(|| std::env::var("ANTHROPIC_MODEL").ok())
                .filter(|value| !value.trim().is_empty())
                .or_else(|| restored_choice.clone())
                .or_else(|| settings.model.clone()),
            mode,
            auto_by_default,
            auto_refused,
            tools: tool_defs,
            messages,
            resumed_records,
            resume_context: opts.resume_context.clone(),
            failed_announcements: opts.failed_announcements.clone(),
            resumed_has_request,
            requestless_replay,
            startup_notice: startup_notice.clone(),
            startup_history_warning: startup_history_warning.clone(),
            startup_context_note: startup_context_note.clone(),
            startup_warning: startup_warning.clone(),
            resume_worktree_warning: resume_worktree_warning.clone(),
            session_id: session_id.clone(),
            title: cli.name.clone(),
            custom_commands,
            claude_md,
            append_prompt: append,
            custom_system: custom_system.clone(),
            theme,
            theme_name,
            initial_prompt,
            resume_go_on,
            piped_launch,
            copy_notice: resumed_copy && !cli.reply_on_resume,
            output_style: settings.output_style.clone(),
            effort: effort_raw,
            remote: cloud_attach,
            reply_on_resume,
            restore_mcp_tasks: resumed_id.is_some() && !cli.fork_session && cli.resume_session_at.is_none(),
            background_flags,
            fallback_models: agent::configured_fallbacks(fallback_models.as_deref()),
            task_budget: cli.task_budget,
            launch_picker,
        })
        .await;
        // The exit save restates the session's state and its cost, under the
        // permission mode it ended in.
        let mode = rt.policy.lock().unwrap().mode.as_str().to_string();
        if let Some(session) = rt.session.lock().unwrap().as_mut() {
            session.update_permission_mode(&mode);
        }
        record_cost_state(&rt);
        if let Err(error) = result {
            #[cfg(unix)]
            if error.is::<tui::TerminalHangup>() {
                return Err(error);
            }
            use std::io::Write;
            let _ = writeln!(std::io::stderr(), "\n{}", tui::boot_canary::interface_error_message(&error.to_string()));
            if crate::bg_rv::background_session() {
                return Err(error);
            }
            return Ok(1);
        }
        if tui::agents_view_requested() {
            fleetview::note_handoff();
            let args = match agentview::parse_args(&[]) {
                Ok(args) => args,
                Err(message) => {
                    eprintln!("{message}");
                    return Ok(1);
                }
            };
            let handoff_mode = crate::permissions::Mode::parse(&mode)
                .unwrap_or(crate::permissions::Mode::Default);
            // The handed-off job has a session id of its own: its row is
            // known by the job's short id.
            agentview::note_origin_job(fleetview::origin_short().as_deref());
            return Ok(fleetview::run_current(&args, &session_id, handoff_mode));
        }
        Ok(if tui::managed_consent::session_rejected() || tui::login_dialog::logout_failed() { 1 } else { 0 })
    }
}

fn output_style_name(cwd: &Path) -> String {
    let (settings, sources, bare) = config::launch_settings();
    config::load_settings(cwd, settings.as_deref(), sources.as_deref(), bare)
        .merged
        .output_style
        .unwrap_or_else(|| "default".to_string())
}

fn launch_picker(cli: &mut Cli, cwd: &Path, mode_pinned: bool) -> Option<tui::resume_picker::LaunchPicker> {
    let query = match cli.resume.as_deref() {
        None if cli.from_pr.is_some() => None,
        None => return None,
        Some(value) if uuid::Uuid::parse_str(value).is_ok() || value.ends_with(".jsonl") => return None,
        Some(value) => {
            let term = value.trim().to_lowercase();
            if term.is_empty() {
                None
            } else {
                let mut titled = session::list_sessions(cwd).into_iter().filter(|meta| {
                    let titles = session::transcript_titles(&meta.path);
                    titles.custom.or(titles.ai).is_some_and(|title| title.trim().to_lowercase() == term)
                });
                if let (Some(only), None) = (titled.next(), titled.next()) {
                    cli.resume = Some(only.id);
                    return None;
                }
                Some(value.trim().to_string())
            }
        }
    };
    Some(tui::resume_picker::LaunchPicker {
        query,
        pr: cli.from_pr.as_deref().and_then(tui::resume_picker::PrFilter::from_flag),
        mode_pinned,
    })
}

fn load_resume(
    cli: &Cli,
    cwd: &Path,
) -> Result<(Vec<Message>, Option<String>, Option<String>, Arc<Vec<Value>>, bool, Option<session::SessionLock>, Option<PathBuf>, Option<u64>, session::SnapshotSeed, bool, Option<String>)> {
    // The resumed transcript's readers from here to the session's first
    // frame share one parse of it.
    if cli.resume.is_some() || cli.continue_session {
        session::share_rows();
    }
    if let Some(value) = &cli.resume {
        let mut loaded = if value.is_empty() {
            session::load_latest(cwd, cli.fork_session)?
        } else if cli.fork_session {
            // A fork never writes its source, whose own session may still
            // be finishing (a `/background` foreground recording its exit).
            session::load_fork_source(cwd, value)?
        } else {
            session::load_launch_session(cwd, value)?
        };
        if cli.reply_on_resume && !cli.fork_session {
            drop_unanswered_tool_use(&mut loaded.messages, &mut loaded.records);
        }
        return Ok((loaded.messages, Some(loaded.id), loaded.name, loaded.records, loaded.has_request, loaded.snapshot_lock, loaded.prior_cwd, loaded.source_request_usage, loaded.snapshot_seed, loaded.source_snapshot_partial, loaded.fork_source_text));
    }
    // `-p -c` in a folder with no conversation starts a fresh session; only
    // the interactive launch reports that there is nothing to continue.
    if cli.continue_session && !(cli.print && session::list_sessions(cwd).is_empty()) {
        let mut loaded = session::load_latest(cwd, cli.fork_session)?;
        if cli.reply_on_resume && !cli.fork_session {
            drop_unanswered_tool_use(&mut loaded.messages, &mut loaded.records);
        }
        return Ok((loaded.messages, Some(loaded.id), loaded.name, loaded.records, loaded.has_request, loaded.snapshot_lock, loaded.prior_cwd, loaded.source_request_usage, loaded.snapshot_seed, loaded.source_snapshot_partial, loaded.fork_source_text));
    }
    Ok((Vec::new(), None, None, Arc::default(), false, None, None, None, session::SnapshotSeed::default(), false, None))
}

fn drop_unanswered_tool_use(messages: &mut Vec<Message>, records: &mut Arc<Vec<Value>>) {
    use crate::api::ContentBlock;
    let Some(round) = messages.iter().rposition(|message| message.role == "assistant") else { return };
    let calls: Vec<String> = messages[round]
        .content
        .iter()
        .filter_map(|block| match block {
            ContentBlock::ToolUse { id, .. } => Some(id.clone()),
            _ => None,
        })
        .collect();
    let answered: Vec<String> = messages[round + 1..]
        .iter()
        .flat_map(|message| message.content.iter())
        .filter_map(|block| match block {
            ContentBlock::ToolResult { tool_use_id, .. } => Some(tool_use_id.clone()),
            _ => None,
        })
        .collect();
    let missing: Vec<&String> = calls.iter().filter(|id| !answered.contains(id)).collect();
    if missing.is_empty() {
        return;
    }
    if answered.is_empty() {
        messages.truncate(round);
        let last = records.iter().rposition(|record| {
            record.get("isSidechain").and_then(Value::as_bool) != Some(true)
                && matches!(record.get("type").and_then(Value::as_str), Some("user" | "assistant"))
        });
        if let Some(index) = last {
            let tool_use = records[index].get("type").and_then(Value::as_str) == Some("assistant")
                && records[index].pointer("/message/content").and_then(Value::as_array).is_some_and(|blocks| {
                    blocks.iter().any(|block| block.get("type").and_then(Value::as_str) == Some("tool_use"))
                });
            if tool_use {
                Arc::make_mut(records).remove(index);
            }
        }
        return;
    }
    let Some(results) = messages[round + 1..].iter_mut().find(|message| {
        message.role == "user" && message.content.iter().any(|block| matches!(block, ContentBlock::ToolResult { .. }))
    }) else {
        return;
    };
    let at = results.content.iter().rposition(|block| matches!(block, ContentBlock::ToolResult { .. })).map_or(0, |index| index + 1);
    let interrupted: Vec<ContentBlock> = missing
        .into_iter()
        .map(|id| ContentBlock::ToolResult {
            tool_use_id: id.clone(),
            content: Value::String("[Request interrupted by user for tool use]".into()),
            is_error: Some(true),
        })
        .collect();
    results.content.splice(at..at, interrupted);
}

fn background_continuation(cwd: &Path) -> Option<String> {
    let latest = session::list_sessions(cwd).into_iter().max_by_key(|session| session.modified)?;
    if let Some(next) = session::continued_in(&latest.path) {
        if bg::session_in_background(&next).is_some() {
            return Some(next);
        }
    }
    bg::session_in_background(&latest.id).map(|_| latest.id)
}

fn background_resume_own_options(argv: &[String], prompt: &[String]) -> bool {
    let mut rest = Vec::new();
    let mut index = 0;
    while index < argv.len() {
        let word = argv[index].as_str();
        index += 1;
        if word == "--" {
            rest.extend(argv[index..].iter().cloned());
            break;
        }
        match word {
            "--bg" | "--background" | "--fork-session" | "--continue" | "-c" => {}
            "--session-id" => index += usize::from(index < argv.len()),
            "--resume" | "-r" => {
                if argv.get(index).is_some_and(|next| !next.starts_with('-')) {
                    index += 1;
                }
            }
            _ if word.starts_with("--resume=") || word.starts_with("--session-id=") => {}
            _ if word.starts_with("-r") && !word.starts_with("--") => {}
            _ => rest.push(word.to_string()),
        }
    }
    rest.iter().any(|word| !prompt.contains(word))
}

fn background_launch_flags(cli: &Cli) -> Vec<String> {
    let mut flags = Vec::new();
    if let Some(level) = startup_proactivity_level(cli) {
        flags.extend(["--proactivity".to_string(), level.to_string()]);
    }
    let mut value = |flag: &str, value: &str| {
        if matches!(flag, "--settings" | "--setting-sources") && (value.is_empty() || value.starts_with('-')) {
            flags.push(format!("{flag}={value}"));
        } else {
            flags.push(flag.to_string());
            flags.push(value.to_string());
        }
    };
    if let Some(effort) = &cli.effort {
        value("--effort", effort);
    }
    if let Some(model) = &cli.fallback_model {
        value("--fallback-model", model);
    }
    if let Some(budget) = &cli.task_budget {
        value("--task-budget", &budget.to_string());
    }
    if let Some(settings) = &cli.settings {
        value("--settings", settings);
    }
    if let Some(sources) = &cli.setting_sources {
        value("--setting-sources", sources);
    }
    for dir in &cli.add_dir {
        value("--add-dir", &dir.to_string_lossy());
    }
    for config in &cli.mcp_config {
        value("--mcp-config", config);
    }
    for dir in &cli.plugin_dir {
        value("--plugin-dir", &dir.to_string_lossy());
    }
    if let Some(agent) = &cli.agent {
        value("--agent", agent);
    }
    for rule in &cli.allowed_tools {
        value("--allowedTools", rule.trim());
    }
    for rule in &cli.disallowed_tools {
        value("--disallowedTools", rule.trim());
    }
    // `--tools ""` turns every tool off; the empty value is kept.
    for tool in &cli.tools {
        flags.push("--tools".to_string());
        flags.push(tool.trim().to_string());
    }
    for (set, flag) in [
        (cli.strict_mcp_config, "--strict-mcp-config"),
        // The live permission mode is passed on its own; bypass stays only
        // reachable, never forced over it.
        (
            cli.dangerously_skip_permissions || cli.allow_dangerously_skip_permissions,
            "--allow-dangerously-skip-permissions",
        ),
        (cli.safe_mode, "--safe-mode"),
        (cli.restricted, "--restricted"),
        (cli.bare, "--bare"),
        (cli.disable_slash_commands, "--disable-slash-commands"),
    ] {
        if set {
            flags.push(flag.to_string());
        }
    }
    for channel in &cli.channels {
        flags.push("--channels".to_string());
        flags.push(channel.clone());
    }
    flags
}

fn startup_proactivity_level(cli: &Cli) -> Option<&'static str> {
    let selector_allowed = !env_registry::env_bool("CLAUDE_CODE_DISABLE_PROACTIVITY")
        && config::growthbook_gate("tengu_proactivity_selector")
        && !cli.bare
        && !config::bare_session()
        && !env_registry::env_bool("CLAUDE_CODE_DISABLE_ATTACHMENTS");
    proactivity_level(
        cli.proactivity.as_deref(),
        env_registry::env_str("CLAUDE_CODE_RELAUNCH_PROACTIVITY_LEVEL").as_deref(),
        env_registry::parse_bool(env_registry::env_str("CLAUDE_CODE_RELAUNCH_PROACTIVITY_EVER_ON").as_deref()),
        selector_allowed,
    )
}

fn proactivity_level(typed: Option<&str>, relaunch: Option<&str>, relaunch_ever_on: bool, selector_allowed: bool) -> Option<&'static str> {
    let level = |value: &str| ["ask", "default", "proactive"].into_iter().find(|level| *level == value);
    let relaunch = relaunch.and_then(level);
    if !selector_allowed || !(typed.is_some() || relaunch.is_some() && relaunch_ever_on) {
        return None;
    }
    Some(relaunch.or_else(|| typed.and_then(level)).unwrap_or("default"))
}

#[cfg(test)]
mod proactivity_handoff_tests {
    use super::proactivity_level;

    #[test]
    fn a_fork_carries_the_level_the_session_started_at() {
        assert_eq!(proactivity_level(Some("proactive"), None, false, true), Some("proactive"));
        assert_eq!(proactivity_level(Some("ask"), Some("default"), false, true), Some("default"));
        assert_eq!(proactivity_level(None, Some("ask"), true, true), Some("ask"));
        assert_eq!(proactivity_level(None, Some("ask"), false, true), None);
        assert_eq!(proactivity_level(None, None, false, true), None);
        assert_eq!(proactivity_level(Some("proactive"), None, false, false), None);
    }
}

fn auth_source(settings: &config::Settings) -> String {
    let set = |name: &str| {
        std::env::var(name)
            .map(|v| !v.trim().is_empty())
            .unwrap_or(false)
    };
    if set("ANTHROPIC_API_KEY") {
        "ANTHROPIC_API_KEY".into()
    } else if set("ANTHROPIC_AUTH_TOKEN") {
        "ANTHROPIC_AUTH_TOKEN".into()
    } else if settings.api_key_helper.is_some() {
        "apiKeyHelper".into()
    } else {
        "none".into()
    }
}

const PIPED_STDIN_CAP: usize = 10_485_760;

fn utf16_units(bytes: &[u8]) -> usize {
    bytes.iter().map(|&byte| usize::from(byte & 0xC0 != 0x80) + usize::from(byte >= 0xF0)).sum()
}

fn read_stdin_with_grace(grace: std::time::Duration) -> Option<String> {
    use std::io::Read;
    use std::sync::mpsc;
    #[cfg(windows)]
    if platform::disconnected_stdin(false).is_some() {
        console::yellow_warning("Warning: stdin is unreadable (EPIPE), proceeding without piped input.");
        return Some(String::new());
    }
    let (tx, rx) = mpsc::channel::<Vec<u8>>();
    std::thread::spawn(move || {
        let mut stdin = std::io::stdin();
        let mut buf = [0u8; 8192];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    if tx.send(buf[..n].to_vec()).is_err() {
                        break;
                    }
                }
            }
        }
    });
    let mut bytes = Vec::new();
    let mut units = 0;
    let mut take = |chunk: Vec<u8>| -> bool {
        units += utf16_units(&chunk);
        bytes.extend_from_slice(&chunk);
        units <= PIPED_STDIN_CAP
    };
    let within = match rx.recv_timeout(grace) {
        Ok(chunk) => take(chunk) && std::iter::from_fn(|| rx.recv().ok()).all(&mut take),
        Err(mpsc::RecvTimeoutError::Timeout) => {
            console::yellow_warning(
                "Warning: no stdin data received in 3s, proceeding without it. If piping from a slow command, redirect stdin explicitly: < /dev/null to skip, or wait longer.",
            );
            true
        }
        Err(mpsc::RecvTimeoutError::Disconnected) => true,
    };
    if !within {
        console::cli_error!(
            "Error: piped stdin input exceeds {}MB. Pass large content as a file path in your prompt instead.",
            PIPED_STDIN_CAP / 1024 / 1024
        );
        return None;
    }
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

fn launch_prompts(typed: Option<&str>, piped: Option<&str>) -> (Option<String>, Option<tui::piped_launch::PipedLaunchPrompt>) {
    let launch_text = match piped {
        Some(piped) => Some(tui::piped_launch::join_input(typed.unwrap_or(""), piped)),
        None => typed.map(str::to_string),
    };
    let piped_launch = piped
        .and_then(|_| tui::piped_launch::PipedLaunchPrompt::new(typed.unwrap_or(""), launch_text.as_deref().unwrap_or("")))
        .map(|piped| piped.map(|text| agent_launch_prompt(Some(text.to_string())).unwrap_or_default()));
    (agent_launch_prompt(launch_text), piped_launch)
}

#[cfg(test)]
mod piped_stdin_cap_tests {
    use super::*;

    #[test]
    fn the_cap_counts_utf16_units_across_chunk_splits() {
        let text = "aé€😀";
        assert_eq!(utf16_units(text.as_bytes()), text.encode_utf16().count());
        let bytes = text.as_bytes();
        let (head, tail) = bytes.split_at(bytes.len() - 2);
        assert_eq!(utf16_units(head) + utf16_units(tail), 5);
    }
}

#[cfg(test)]
mod relaunch_add_dirs_tests {
    use super::*;

    #[test]
    fn a_restart_carries_the_session_own_folders_back_once() {
        let cwd = std::env::temp_dir().join(format!("relaunch-cwd-{}", uuid::Uuid::new_v4()));
        let (flag_dir, own_dir) = (PathBuf::from("/relaunch/flag"), PathBuf::from("/relaunch/own"));
        let mut policy = PermissionPolicy::new(Mode::Default, &[], &[], &[], cwd, vec![flag_dir.clone(), own_dir], true);
        policy.host_directory_sources.insert(flag_dir, "cliArg");
        let (name, value) = relaunch_session_add_dirs_env(&policy, Path::new("/")).unwrap();
        assert_eq!((name, value.as_str()), ("CLAUDE_RELAUNCH_SESSION_ADD_DIRS", r#"["/relaunch/own"]"#));
        std::env::set_var(name, &value);
        assert_eq!(take_relaunch_session_add_dirs(false), ["/relaunch/own"]);
        assert!(std::env::var_os(name).is_none());
        std::env::set_var(name, &value);
        assert!(take_relaunch_session_add_dirs(true).is_empty());
        assert!(std::env::var_os(name).is_none());
    }
}

#[cfg(not(unix))]
fn attach_terminal_stdin() {}

#[cfg(unix)]
fn attach_terminal_stdin() {
    use std::os::fd::AsRawFd;
    let named = [libc::STDOUT_FILENO, libc::STDERR_FILENO].into_iter().find_map(|fd| {
        let mut name = [0 as libc::c_char; 1024];
        // SAFETY: `name` is writable for its whole length, which is passed.
        let found = unsafe { libc::ttyname_r(fd, name.as_mut_ptr(), name.len()) } == 0;
        // SAFETY: on success `ttyname_r` wrote a NUL-terminated path.
        found.then(|| unsafe { std::ffi::CStr::from_ptr(name.as_ptr()) }.to_string_lossy().into_owned())
    });
    let path = named.unwrap_or_else(|| "/dev/tty".to_string());
    if let Ok(terminal) = std::fs::OpenOptions::new().read(true).write(true).open(path) {
        // SAFETY: both descriptors are open; `dup2` replaces stdin with a
        // copy of the terminal's, which outlives `terminal`.
        unsafe { libc::dup2(terminal.as_raw_fd(), libc::STDIN_FILENO) };
    }
}

fn extend_with_allowed(announced: &mut Vec<String>, allowed: &[String], model: &str) {
    let catalog = crate::tools::catalog_names(model);
    for raw in allowed {
        let name = raw.split('(').next().unwrap_or(raw).trim();
        if name.is_empty() || announced.iter().any(|known| known == name) {
            continue;
        }
        if !catalog.iter().any(|known| known == name) && !matches!(name, "Glob" | "Grep") {
            continue;
        }
        // The pair travels together (`glob-default`: naming Glob declares
        // Grep too).
        if matches!(name, "Glob" | "Grep") {
            for pair in ["Glob", "Grep"] {
                if pair == name || announced.iter().any(|known| known == pair) {
                    continue;
                }
                let start = usize::from(announced.first().is_some_and(|first| first == "Task"));
                let at = announced
                    .iter()
                    .enumerate()
                    .skip(start)
                    .find(|(_, existing)| existing.to_lowercase() > pair.to_lowercase())
                    .map_or(announced.len(), |(index, _)| index);
                announced.insert(at, pair.to_string());
            }
        }
        // After the leading Task, in the pool's case-insensitive order.
        let start = usize::from(announced.first().is_some_and(|first| first == "Task"));
        let at = announced
            .iter()
            .enumerate()
            .skip(start)
            .find(|(_, existing)| existing.to_lowercase() > name.to_lowercase())
            .map_or(announced.len(), |(index, _)| index);
        announced.insert(at, name.to_string());
    }
}

fn announced_tool_names(
    catalog: Vec<String>,
    tools_arg: Option<&str>,
    policy: &PermissionPolicy,
) -> Vec<String> {
    let Some(arg) = tools_arg.filter(|arg| arg.trim() != "default") else {
        return catalog;
    };
    let wanted: Vec<&str> = arg
        .split([',', ' '])
        .map(str::trim)
        .filter(|name| !name.is_empty())
        .map(crate::editor_permissions::current_tool_name)
        .collect();
    // A `--tools` list never withholds EndConversation (`ezt`,
    // 337@334135899); an empty one leaves no built-in tool at all.
    let mut names: Vec<String> = catalog
        .into_iter()
        .filter(|name| {
            (!wanted.is_empty() && compact::ended::exempt(name))
                || wanted.iter().any(|want| *want == name || (name == "Task" && *want == "Agent"))
        })
        .collect();
    for want in &wanted {
        // TodoWrite's `isEnabled` decides it; the catalog carries it when on.
        let known = *want != "TodoWrite" && tools::defs().iter().any(|def| &def.name == want);
        if known
            && (policy.interactive || !matches!(*want, "EnterPlanMode" | "ExitPlanMode"))
            && !policy.denies_entire_tool(want)
            && !names.iter().any(|name| name == want)
        {
            names.push((*want).to_string());
        }
    }
    names.sort();
    if let Some(position) = names.iter().position(|name| name == "Task") {
        let task = names.remove(position);
        names.insert(0, task);
    }
    names
}

#[cfg(test)]
mod tool_selection_tests {
    use super::*;

    #[test]
    fn announcements_match_tool_selection_separators() {
        let policy = PermissionPolicy::new(
            Mode::Default, &[], &[], &[], PathBuf::from("."), Vec::new(), false,
        );
        let catalog = vec!["CronCreate".to_string(), "ToolSearch".to_string()];
        for selection in ["ToolSearch,CronCreate", "ToolSearch CronCreate", "ToolSearch  CronCreate"] {
            assert_eq!(announced_tool_names(catalog.clone(), Some(selection), &policy), catalog);
        }
        assert!(announced_tool_names(catalog, Some("ToolSearch\tCronCreate"), &policy).is_empty());
    }

    #[test]
    fn per_turn_inventory_keeps_tools_the_conversation_declared() {
        let names = |list: &[&str]| list.iter().map(|name| name.to_string()).collect::<Vec<_>>();
        let mut announced = names(&["Task", "Edit", "Glob", "Grep", "Read"]);
        keep_declared(&mut announced, &names(&["Task", "Bash", "Edit", "Read"]), &names(&["Agent", "Bash", "Edit", "Read"]));
        assert_eq!(announced, names(&["Task", "Bash", "Edit", "Glob", "Grep", "Read"]));
        let mut without_task = names(&["Edit", "Read"]);
        keep_declared(&mut without_task, &names(&["Task", "Edit", "Read", "WebFetch"]), &names(&["Agent", "Edit", "Read"]));
        assert_eq!(without_task, names(&["Task", "Edit", "Read"]));
    }
}

struct PrintInstructionResume {
    refresh: Option<instruction_refresh::Refresh>,
    initial_reminders: bool,
    session_context_recorded: bool,
    attribution_recorded: bool,
    requestless: bool,
}

async fn run_print_mode(
    cli: &Cli,
    rt: &Arc<Runtime>,
    opts: &agent::RunOptions,
    mut messages: Vec<Message>,
    session_id: &str,
    model: &str,
    cwd: &Path,
    format: OutputFormat,
    input_format: InputFormat,
    stdin_prompt: Option<&str>,
    mut instruction_resume: Option<PrintInstructionResume>,
) -> Result<i32> {
    let mut print_opts = (*opts).clone();
    let opts = &mut print_opts;
    // Every request this run makes, its subagents' included, checks the
    // shared spend against `--max-budget-usd` before it goes out.
    output::set_budget_limit(cli.max_budget_usd);
    let settings = config::load_settings(
        cwd,
        cli.settings.as_deref(),
        cli.setting_sources.as_deref(),
        cli.bare,
    )
    .merged;
    let auth = auth_source(&settings);
    if cli.prompt.is_empty() && stdin_prompt.is_none() && input_format != InputFormat::StreamJson
        && opts.resume_context.as_ref().is_some_and(|cx| cx.deferred_tool.lock().is_some()) {
        let cfg = turn_print_config(cli, rt, model, format, &auth)?;
        let outcome = {
            let _turn = print_interrupt::begin(rt);
            output::run(rt.clone(), (*opts).clone(), messages, cfg.clone()).await?
        };
        messages = outcome.messages;
        let mut held = outcome.held_result.into_iter().collect();
        let (code, _) = notification_turns(rt, opts, &mut messages, &cfg, &mut held, outcome.exit_code, outcome.last_usage).await?;
        return Ok(code);
    }

    if let Some(initial) = hook_fields::take_initial_user_message() {
        let exit_code = print_one(
            cli, rt, opts, &mut messages, initial, model, cwd, format, &auth,
            false, None, None, &mut instruction_resume,
        )
        .await?;
        if exit_code != 0 {
            return Ok(exit_code);
        }
    }

    if !cli.prompt.is_empty() {
        let mut prompt = cli.prompt[0].clone();
        if let Some(extra) = stdin_prompt.filter(|text| !text.is_empty()) {
            prompt.push('\n');
            prompt.push_str(extra);
        }
        let prompt = agent_launch_prompt(Some(prompt)).unwrap_or_default();
        let exit_code = print_one(
            cli, rt, opts, &mut messages, prompt, model, cwd, format, &auth,
            false, None, None, &mut instruction_resume,
        )
        .await?;
        return deliver_wakeups(
            cli, rt, opts, &mut messages, model, cwd, format, &auth,
            exit_code, &mut instruction_resume,
        )
        .await;
    }

    if let Some((host_owned, line)) = runner::mcp_ownership::set_servers_authority() {
        crate::skills::debug_log_line(&line);
        sdk_control::mcp::seed_owned(host_owned);
    }

    if let Some(url) = cli.sdk_url.as_deref() {
        return run_sdk_worker(
            cli, rt, opts, messages, session_id, model, cwd, format, &auth, instruction_resume, url,
        )
        .await;
    }

    if input_format == InputFormat::StreamJson {
        sdk_control::session::lifecycle::configure_replay(cli.replay_user_messages);
        let session_handle = sdk_control::SessionHandle::default();
        let mut ack_tx = Some(sdk_control::reader::start(rt.clone(), session_handle.clone()));
        let cron_scheduler = crate::tools::cron::spawn_print_scheduler(rt.clone());

        output::mark_stream_reader();
        // A resumed conversation takes up the MCP tasks it left running.
        output::restore_mcp_tasks(rt, &turn_print_config(cli, rt, model, format, &auth)?);
        let outcome: Result<i32> = async {
        let mut exit_code = 0;
        let mut idle_exit = sdk_control::idle_exit::IdleExit::from_env();
        loop {
            // A prompt is taken ahead of a task notification that is waiting
            // at the same time.
            session_handle.set_turn_running(false);
            // A spare runs in the folder its claim moved it to.
            let claimed_cwd = (spare::SPARE.state() != spare::ClaimState::None).then(|| rt.cwd());
            let cwd: &Path = claimed_cwd.as_deref().unwrap_or(cwd);
            let mut pending = tokio::select! {
                biased;
                // A control request waits for the loop between turns.
                _ = session_handle.jobs_ready() => {
                    session_handle.run_jobs(&mut sdk_control::LoopState {
                        rt, messages: &mut messages, opts, cwd, session_id,
                    });
                    continue;
                }
                pending = drain_inbound_until(&rt.inbound, &rt.inbound_notify, || {
                    rt.inbound_eof.load(std::sync::atomic::Ordering::SeqCst)
                        || rt.inbound_error.lock().unwrap().is_some()
                }) => pending,
                _ = notification_pending(rt, cli.max_budget_usd) => Vec::new(),
                // `CLAUDE_CODE_EXIT_AFTER_STOP_DELAY`: idle long enough after a turn.
                _ = idle_exit.expired(|| sdk_control::idle_exit::session_idle(rt)) => return Ok(0),
            };
            if let Some(error) = rt.inbound_error.lock().unwrap().clone() {
                return Err(anyhow!(error));
            }
            if pending.is_empty() {
                // Spend past `--max-budget-usd` ends the session.
                if output::over_budget(rt, cli.max_budget_usd) {
                    output::halt_for_budget(rt, cli.max_budget_usd);
                    exit_code = 1;
                    break;
                }
                let ended = rt.inbound_eof.load(std::sync::atomic::Ordering::SeqCst);
                let stopped = ended && sdk_control::session::interrupt::last_turn_stopped();
                if !stopped && (rt.notification_turn_ready() || (ended && !rt.running_tasks().is_empty())) {
                    stream_events::begin_unaddressed_turn();
                    idle_exit.stop();
                    session_handle.set_turn_running(true);
                    exit_code = print_notifications(cli, rt, opts, &mut messages, model, format, &auth).await?;
                    // After the stream ended, the turns above waited out every
                    // task; a prompt that arrived just before the end still runs.
                    if exit_code != 0 || (ended && rt.inbound.lock().unwrap().is_empty()) {
                        break;
                    }
                    idle_exit.start(sdk_control::idle_exit::session_idle(rt));
                    continue;
                }
                if ended {
                    break;
                }
                continue;
            }
            sdk_control::session::interrupt::hold_dispatch(&pending);
            let mixed = pending.len() > 1 && pending.iter().any(|item| item.origin == transcript::QueuedOrigin::Scheduled);
            idle_exit.stop();
            session_handle.set_turn_running(true);
            // SDK-hosted MCP servers (`initialize.sdkMcpServers`) connect
            // before the first model request builds its tool pool.
            sdk_control::mcp::settled(std::time::Duration::from_secs(30)).await;
            if let Some(ack) = ack_tx.take() {
                let _ = ack.send(());
            }
            if mixed {
                let mut first_failure = 0;
                for index in 0..pending.len() {
                    if !sdk_control::session::interrupt::release_dispatch(rt, &pending[index]) {
                        continue;
                    }
                    if rt.abort.load(std::sync::atomic::Ordering::SeqCst) {
                        requeue_owned(rt, pending.drain(index..).filter(|item| sdk_control::session::interrupt::release_dispatch(rt, item)));
                        first_failure = 130;
                        break;
                    }
                    // Spend past the budget, a task's included, asks the model
                    // nothing more; the prompt stays queued.
                    if output::over_budget(rt, cli.max_budget_usd) {
                        output::halt_for_budget(rt, cli.max_budget_usd);
                        requeue_owned(rt, pending.drain(index..).filter(|item| sdk_control::session::interrupt::release_dispatch(rt, item)));
                        first_failure = 1;
                        break;
                    }
                    record_queued_dequeues(rt, 1);
                    let prompt = pending[index].turn_text();
                    let lifecycle_ids = sdk_control::session::lifecycle::client_ids(std::slice::from_ref(&pending[index]));
                    let lifecycle_session = rt.current_conversation_id().unwrap_or_default();
                    sdk_control::session::lifecycle::stamp_turn(rt, &lifecycle_ids);
                    if cli.replay_user_messages {
                        sdk_control::session::lifecycle::stage_replay(std::slice::from_ref(&pending[index]));
                    }
                    bridge::sdk_bridge::turn_started(rt, std::slice::from_ref(&pending[index]));
                    let content = take_typed_content(std::slice::from_mut(&mut pending[index]));
                    stream_events::begin_turn([pending[index].uuid.as_str()]);
                    sdk_control::session::lifecycle::started(&lifecycle_ids, &lifecycle_session);
                    let result = print_one(
                        cli, rt, opts, &mut messages, prompt, model, cwd, format, &auth,
                        true, Some(std::slice::from_ref(&pending[index])), content, &mut instruction_resume,
                    ).await;
                    session_handle.settle_reply_title(&messages);
                    sdk_control::session::lifecycle::finished(rt, &lifecycle_ids, &lifecycle_session);
                    crate::tools::cron::settle_print_fires(rt, [pending[index].uuid.as_str()], matches!(result, Ok(0)));
                    match result {
                        Ok(code) if code != 0 => {
                            first_failure = code;
                            requeue_owned(rt, pending.drain(index + 1..).filter(|item| sdk_control::session::interrupt::release_dispatch(rt, item)));
                            break;
                        }
                        Ok(_) => {}
                        Err(error) => {
                            requeue_owned(rt, pending.drain(index + 1..).filter(|item| sdk_control::session::interrupt::release_dispatch(rt, item)));
                            return Err(error);
                        }
                    }
                }
                exit_code = first_failure;
            } else if output::over_budget(rt, cli.max_budget_usd) {
                output::halt_for_budget(rt, cli.max_budget_usd);
                requeue_owned(rt, pending.drain(..).filter(|item| sdk_control::session::interrupt::release_dispatch(rt, item)));
                exit_code = 1;
            } else {
                pending.retain(|item| sdk_control::session::interrupt::release_dispatch(rt, item));
                if pending.is_empty() {
                    idle_exit.start(sdk_control::idle_exit::session_idle(rt));
                    continue;
                }
                let prompt = transcript::batch_turn_text(&pending);
                record_queued_dequeues(rt, pending.len());
                let lifecycle_ids = sdk_control::session::lifecycle::client_ids(&pending);
                let lifecycle_session = rt.current_conversation_id().unwrap_or_default();
                sdk_control::session::lifecycle::stamp_turn(rt, &lifecycle_ids);
                if cli.replay_user_messages {
                    sdk_control::session::lifecycle::stage_replay(&pending);
                }
                bridge::sdk_bridge::turn_started(rt, &pending);
                let content = take_typed_content(&mut pending);
                stream_events::begin_turn(pending.iter().map(|item| item.uuid.as_str()));
                sdk_control::session::lifecycle::started(&lifecycle_ids, &lifecycle_session);
                let result = print_one(
                    cli, rt, opts, &mut messages, prompt, model, cwd, format, &auth,
                    true, Some(&pending), content, &mut instruction_resume,
                ).await;
                session_handle.settle_reply_title(&messages);
                // A saved task's run is recorded once its turn completes.
                crate::tools::cron::settle_print_fires(rt, pending.iter().map(|item| item.uuid.as_str()), matches!(result, Ok(0)));
                exit_code = result?;
                sdk_control::session::lifecycle::finished(rt, &lifecycle_ids, &lifecycle_session);
            }
            idle_exit.start(sdk_control::idle_exit::session_idle(rt));
            if exit_code != 0 {
                break;
            }
        }
        Ok::<i32, anyhow::Error>(if exit_code == 0 && sdk_control::session::last_turn_stopped() { 1 } else { exit_code })
        }
        .await;
        session_handle.end_loop();
        if let Some(scheduler) = cron_scheduler {
            scheduler.abort();
        }
        crate::tools::cron::release_print_fires(rt);
        // An attached Remote Control goes as the process does (`host_exit`).
        bridge::sdk_bridge::shutdown().await;
        end_stream_session(rt, cli.max_budget_usd).await;
        return outcome;
    }

    let Some(prompt) = stdin_prompt else {
        return Err(anyhow!(
            "No prompt provided. Pass a prompt, pipe input, or use --input-format=stream-json."
        ));
    };
    if format == OutputFormat::StreamJson {
        crate::tools::cron::emit_held_without_trust(rt);
    }
    output::restore_mcp_tasks(rt, &turn_print_config(cli, rt, model, format, &auth)?);
    let exit_code = print_one(
        cli,
        rt,
        opts,
        &mut messages,
        agent_launch_prompt(Some(prompt.to_string())).unwrap_or_default(),
        model,
        cwd,
        format,
        &auth,
        false,
        None,
        None,
        &mut instruction_resume,
    )
    .await?;
    deliver_wakeups(
        cli, rt, opts, &mut messages, model, cwd, format, &auth, exit_code, &mut instruction_resume,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn run_sdk_worker(
    cli: &Cli,
    rt: &Arc<Runtime>,
    opts: &mut agent::RunOptions,
    mut messages: Vec<Message>,
    session_id: &str,
    model: &str,
    cwd: &Path,
    format: OutputFormat,
    auth: &str,
    mut instruction_resume: Option<PrintInstructionResume>,
    url: &str,
) -> Result<i32> {
    use bridge::worker::{Inbound, InboundPrompt, SdkChild};
    use std::io::BufRead;

    let flag = |name: &str| std::env::var(name).is_ok_and(|value| matches!(value.trim().to_ascii_lowercase().as_str(), "1" | "true" | "yes" | "on"));
    let debug = cli.debug.is_some() || cli.debug_file.is_some() || flag("DEBUG") || flag("DEBUG_SDK");
    let mode = rt.policy.lock().unwrap().mode.as_str().to_string();
    // `--resume=<url>` became the session's own id (or a transcript to continue).
    let resumed = cli.resume.is_some() || cli.session_id.is_some();
    let Ok((child, mut inbound, recovered)) =
        SdkChild::connect(url, session_id, debug, &mode, config::context_window(model), resumed).await
    else {
        return Ok(1);
    };
    child.attach_runtime(rt.clone());
    {
        let (read_rt, read_child, begun_child) = (rt.clone(), child.clone(), child.clone());
        bridge::activity::report_ready_idle(
            move || {
                let no_turn_imminent = read_rt.inbound.lock().map(|queue| queue.is_empty()).unwrap_or(false);
                let no_prompt = !read_child.waits_on_host();
                bridge::activity::ReadyState { held: [true, true, true, true, no_turn_imminent, no_prompt, true, true, true] }
            },
            move || begun_child.work_begun(),
        );
    }
    if let Some(rows) = &recovered.history {
        if messages.is_empty() && !rows.is_empty() {
            let restored = session::messages_from_rows(rows)?;
            if !restored.is_empty() {
                if let Some(session) = rt.session.lock().unwrap().as_ref() {
                    if let Some(path) = bridge::worker::preserve_before_reload(&session.path, rows)? {
                        eprintln!("Reloaded this conversation from the server's copy, which can lack messages typed in a terminal. The earlier file is saved as {}", path.display());
                    }
                }
                messages = restored;
            }
        }
    }
    let mut disk_note = recovered.history.as_deref().and_then(|rows| bridge::worker::runner_disk_note(rows,
        crate::env_registry::env_str("CLAUDE_CODE_RESUME_PROMPT").as_deref(),
        crate::env_registry::env_str("CCR_CHECKPOINT_URL").is_some_and(|v| !v.is_empty())));
    if resumed && !cli.fork_session && cli.resume_session_at.is_none() {
        if let (Some(rows), Some(state)) = (recovered.history, recovered.state) {
            if let Err(error) = tools::tasks::restore_runner_list(rt, session_id, rows, &state) {
                skills::debug_log_at("WARN", &format!("Could not restore the runner task list: {error}"));
            }
        }
    }
    let session_handle = sdk_control::SessionHandle::default();

    fn enqueue(rt: &Runtime, child: &SdkChild, prompt: InboundPrompt) {
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                session.record_enqueue(&prompt.text);
            }
        }
        let queued = transcript::Queued {
            content: transcript::InputContent::Text(prompt.text.clone()),
            uuid: prompt.uuid.clone(),
            delivery: uuid::Uuid::new_v4().to_string(),
            arrived: transcript::now_iso(),
            origin: transcript::QueuedOrigin::User,
            priority: transcript::QueuePriority::Next,
        };
        crate::stream_events::note_client_uuid(&queued.uuid, prompt.uuid.clone());
        child.remember(prompt);
        rt.journal_push_queued(&queued);
        if let Ok(mut queue) = rt.inbound.lock() {
            queue.push_back(queued);
        }
        rt.inbound_notify.notify_waiters();
    }

    {
        let rt = rt.clone();
        let child = child.clone();
        let session = session_handle.clone();
        // Waiting for the print loop must not stall permission answers on SSE.
        let (rewind_tx, mut rewind_rx) =
            tokio::sync::mpsc::unbounded_channel::<(String, Value, bridge::worker::RewindTiming)>();
        // Model checks can await the turn loop. Keep settings ordered without
        // blocking permission answers or a stop on the stream reader.
        let (settings_tx, mut settings_rx) = tokio::sync::mpsc::unbounded_channel::<(String, Value)>();
        {
            let rt = rt.clone();
            let child = child.clone();
            let session = session.clone();
            tokio::spawn(async move {
                while let Some((id, payload)) = settings_rx.recv().await {
                    child.serve_control(rt.clone(), session.clone(), &id, payload).await;
                }
            });
        }
        {
            let rt = rt.clone();
            let child = child.clone();
            let session = session.clone();
            tokio::spawn(async move {
                while let Some((event_id, payload, timing)) = rewind_rx.recv().await {
                    child.serve_rewind(rt.clone(), session.clone(), &event_id, payload, timing).await;
                }
            });
        }
        tokio::spawn(async move {
            while let Some(item) = inbound.recv().await {
                match item {
                    Inbound::Event { event_id, payload, rewind_timing: Some(timing) } => {
                        let _ = rewind_tx.send((event_id, payload, timing));
                    }
                    Inbound::Event { event_id, payload, rewind_timing: None }
                        if payload["type"] == "control_request" && payload["request"]["subtype"] == "interrupt" =>
                    {
                        child.serve_control(rt.clone(), session.clone(), &event_id, payload).await;
                    }
                    Inbound::Event { event_id, payload, rewind_timing: None }
                        if payload["type"] == "control_request" && matches!(payload["request"]["subtype"].as_str(), Some("set_model" | "set_permission_mode" | "rename_session")) =>
                    {
                        let _ = settings_tx.send((event_id, payload));
                    }
                    Inbound::Event { event_id, payload, rewind_timing: None } => match child.end_session(&payload) {
                        Some(true) => {
                            child.transport.close_disconnected().await;
                            std::process::exit(0);
                        }
                        Some(false) => {}
                        None => {
                            if let Some(prompt) = child.accept(&event_id, payload, true) {
                                enqueue(&rt, &child, prompt);
                            }
                        }
                    },
                    Inbound::Closed { code } => {
                        eprintln!("RemoteIO: transport closed permanently (code {code})");
                        child.transport.close_disconnected().await;
                        std::process::exit(1);
                    }
                    Inbound::Conflict => std::process::exit(1),
                }
            }
        });
    }
    // Stdin stays open for control lines (a refreshed session token) and SDK
    // input; its end does not end the worker.
    {
        let rt = rt.clone();
        let child = child.clone();
        std::thread::spawn(move || {
            for line in std::io::stdin().lock().lines() {
                let Ok(line) = line else {
                    break;
                };
                let Ok(value) = serde_json::from_str::<Value>(line.trim()) else {
                    continue;
                };
                if value.get("type").and_then(Value::as_str) == Some("update_environment_variables") {
                    if let Some(variables) = value.get("variables").and_then(Value::as_object) {
                        child.update_environment(variables);
                    }
                    continue;
                }
                if value["type"] == "control_request" && value["request"]["subtype"] == "rename_session"
                    && value["request"]["source"] == "remote"
                {
                    if let Some(title) = value["request"]["title"].as_str().map(crate::session_title::clean).filter(|title| !title.is_empty()) {
                        if let Some(session) = rt.session.lock().unwrap().as_mut() {
                            session.set_custom_title_as(&title, "remote");
                        }
                    }
                    continue;
                }
                if let Some(prompt) = child.accept("", value, false) {
                    enqueue(&rt, &child, prompt);
                }
            }
        });
    }

    let mut idle_exit = sdk_control::idle_exit::IdleExit::from_env();
    loop {
        // A notification that lands while the session waits (a task's report,
        // the nudge for queued notifications) is answered in a turn of its own.
        let pending = tokio::select! {
            biased;
            _ = session_handle.jobs_ready() => {
                session_handle.run_jobs(&mut sdk_control::LoopState { rt, messages: &mut messages, opts, cwd, session_id });
                continue;
            }
            pending = drain_inbound_until(&rt.inbound, &rt.inbound_notify, || false) => pending,
            _ = notification_pending(rt, None) => Vec::new(),
            // `CLAUDE_CODE_EXIT_AFTER_STOP_DELAY`: idle long enough after a turn.
            _ = idle_exit.expired(|| sdk_control::idle_exit::session_idle(rt)) => {
                session_handle.end_loop();
                child.transport.close_disconnected().await;
                return Ok(0);
            }
        };
        idle_exit.stop();
        session_handle.set_turn_running(true);
        tools::read_notifications::set_turn_running(true);
        let uuids: Vec<String> = pending.iter().map(|item| item.uuid.clone()).collect();
        // The turn's user line keeps the client's uuid and origin.
        let continuation = match uuids.as_slice() {
            [uuid] => child.continuation(uuid, rt),
            _ => None,
        };
        let stamp = child.turn_started(&uuids, session_id);
        let disk = disk_note.take();
        if let Some(note) = disk { messages.push(Message::system(note)); }
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                if let Some(note) = disk {
                    session.record_attachment(serde_json::json!({"type":"critical_system_reminder","content":note}), Some(note), "system", false);
                }
                if continuation.is_some() { session.mark_next_prompt_meta(); }
                session.record.next_prompt = stamp;
            }
        }
        let mixed = pending.len() > 1 && pending.iter().any(|item| item.origin == transcript::QueuedOrigin::Scheduled);
        let outcome = if pending.is_empty() {
            print_notifications(cli, rt, opts, &mut messages, model, format, auth).await
        } else if mixed {
            let mut outcome = Ok(0);
            for (index, item) in pending.iter().enumerate() {
                record_queued_dequeues(rt, 1);
                let fired = announce_fires(rt, std::slice::from_ref(item), format);
                let result = print_one(
                        cli, rt, opts, &mut messages, item.turn_text(), model, cwd, format, auth,
                    true, Some(std::slice::from_ref(item)), None, &mut instruction_resume,
                )
                .await;
                finish_fires(rt, &fired, format);
                if !matches!(result, Ok(0)) {
                    requeue_pending(rt, &pending[index + 1..]);
                    outcome = result;
                    break;
                }
            }
            outcome
        } else {
            record_queued_dequeues(rt, pending.len());
            let prompt = continuation.map(str::to_owned).unwrap_or_else(|| transcript::batch_turn_text(&pending));
            let fired = announce_fires(rt, &pending, format);
            let outcome = print_one(
                cli, rt, opts, &mut messages, prompt, model, cwd, format, auth,
                true, Some(&pending), None, &mut instruction_resume,
            )
            .await;
            finish_fires(rt, &fired, format);
            outcome
        };
        session_handle.set_turn_running(false);
        tools::read_notifications::set_turn_running(false);
        idle_exit.start(sdk_control::idle_exit::session_idle(rt));
        if let Err(error) = outcome {
            session_handle.end_loop();
            child.transport.close_disconnected().await;
            return Err(error);
        }
        tools::read_notifications::rearm(rt);
    }
}

fn announce_fires(rt: &Arc<Runtime>, items: &[transcript::Queued], format: OutputFormat) -> Vec<String> {
    let session = rt.current_conversation_id().unwrap_or_default();
    let mut stamp: Option<sdk_control::session::lifecycle::Wakeup> = None;
    let fired = items
        .iter()
        .filter_map(|item| {
            let wakeup = sdk_control::session::lifecycle::take_wakeup(&item.uuid)?;
            if format == OutputFormat::StreamJson {
                sdk_control::session::lifecycle::started_wakeup(&item.uuid, wakeup.source, wakeup.scheduled_for, &session);
            }
            // `wakeupText` of a batch: as scheduled only when every prompt is.
            match stamp.as_mut() {
                Some(held) if wakeup.text == "for_model" => held.text = "for_model",
                Some(_) => {}
                None => stamp = Some(wakeup),
            }
            Some(item.uuid.clone())
        })
        .collect();
    if let Some(held) = stamp.as_mut() {
        held.skills_before = rt.loaded_skills.lock().map_or(0, |skills| skills.len());
    }
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            session.record.fire = stamp;
        }
    }
    fired
}

fn finish_fires(rt: &Arc<Runtime>, fired: &[String], format: OutputFormat) {
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            session.record.fire = None;
        }
    }
    if format == OutputFormat::StreamJson && !fired.is_empty() {
        let session = rt.current_conversation_id().unwrap_or_default();
        sdk_control::session::lifecycle::finished(rt, fired, &session);
    }
}

#[allow(clippy::too_many_arguments)]
async fn deliver_wakeups(
    cli: &Cli,
    rt: &Arc<Runtime>,
    opts: &mut agent::RunOptions,
    messages: &mut Vec<Message>,
    model: &str,
    cwd: &Path,
    format: OutputFormat,
    auth: &str,
    mut exit_code: i32,
    instruction_resume: &mut Option<PrintInstructionResume>,
) -> Result<i32> {
    while exit_code == 0 {
        let pending = drain_inbound_until(&rt.inbound, &rt.inbound_notify, || {
            !crate::tools::extras::wakeup_armed()
        })
        .await;
        if pending.is_empty() {
            break;
        }
        // Spend past `--max-budget-usd` (background work's included) asks
        // the model nothing more; the wakeup stays queued.
        if output::over_budget(rt, cli.max_budget_usd) {
            output::halt_for_budget(rt, cli.max_budget_usd);
            requeue_pending(rt, &pending);
            exit_code = 1;
            break;
        }
        let prompt = transcript::batch_turn_text(&pending);
        let mixed = pending.len() > 1 && pending.iter().any(|item| item.origin == transcript::QueuedOrigin::Scheduled);
        if format == OutputFormat::Text {
            // A delivered turn's output starts after a blank line.
            println!();
        }
        if mixed {
            let mut first_failure = 0;
            for (index, item) in pending.iter().enumerate() {
                if rt.abort.load(std::sync::atomic::Ordering::SeqCst) {
                    requeue_pending(rt, &pending[index..]);
                    first_failure = 130;
                    break;
                }
                record_queued_dequeues(rt, 1);
                let fired = announce_fires(rt, std::slice::from_ref(item), format);
                let result = print_one(
                    cli, rt, opts, messages, item.turn_text(), model, cwd, format, auth,
                    true, Some(std::slice::from_ref(item)), None, instruction_resume,
                ).await;
                finish_fires(rt, &fired, format);
                match result {
                    Ok(code) if code != 0 => {
                        first_failure = code;
                        requeue_pending(rt, &pending[index + 1..]);
                        break;
                    }
                    Ok(_) => {}
                    Err(error) => {
                        requeue_pending(rt, &pending[index + 1..]);
                        return Err(error);
                    }
                }
            }
            exit_code = first_failure;
        } else {
            record_queued_dequeues(rt, pending.len());
            let fired = announce_fires(rt, &pending, format);
            let outcome = print_one(
                cli, rt, opts, messages, prompt, model, cwd, format, auth, true, Some(&pending), None, instruction_resume,
            ).await;
            finish_fires(rt, &fired, format);
            exit_code = outcome?;
        }
    }
    Ok(exit_code)
}

fn take_typed_content(items: &mut [transcript::Queued]) -> Option<transcript::InputContent> {
    if !items.iter().any(|item| matches!(&item.content, transcript::InputContent::Blocks(_))) {
        return None;
    }
    let mut blocks = Vec::new();
    for item in items {
        match std::mem::replace(&mut item.content, transcript::InputContent::Text(String::new())) {
            transcript::InputContent::Text(text) => blocks.push(crate::api::ContentBlock::text(text)),
            transcript::InputContent::Blocks(content) => blocks.extend(content),
        }
    }
    Some(transcript::InputContent::Blocks(blocks))
}

fn image_companion_message(
    mut blocks: Vec<crate::api::ContentBlock>,
    image_sources: &[String],
    model: &str,
    include_attribution: bool,
    memory: &[config::MemoryFile],
    cwd: &Path,
) -> Result<(Message, usize)> {
    let original_last_text_len = if !image_sources.is_empty()
        && blocks.iter().position(|block| matches!(block, crate::api::ContentBlock::Text { .. })) == blocks.len().checked_sub(1)
    {
        match blocks.last() {
            Some(crate::api::ContentBlock::Text { text, .. }) => Some(text.len()),
            _ => None,
        }
    } else {
        None
    };
    if !image_sources.is_empty() {
        if let Some(crate::api::ContentBlock::Text { text, .. }) = blocks.last_mut() {
            text.push('\n');
        }
    }
    let (mut message, start) = prompt::user_content_blocks(None, blocks, model, include_attribution, memory, cwd);
    message.billing_text_len = original_last_text_len;
    message.content.extend(image_sources.iter().cloned().map(crate::api::ContentBlock::text));
    Ok((message, start))
}

async fn drain_inbound_until(
    inbound: &Mutex<std::collections::VecDeque<transcript::Queued>>,
    notify: &tokio::sync::Notify,
    finished: impl Fn() -> bool,
) -> Vec<transcript::Queued> {
    loop {
        let notified = notify.notified();
        tokio::pin!(notified);
        // Register before checking either predicate: producers may notify
        // after that check but before this future is polled again.
        notified.as_mut().enable();
        {
            let mut queue = inbound.lock().unwrap();
            if !queue.is_empty() || finished() {
                let mut taken: Vec<transcript::Queued> = queue.pop_front().into_iter().collect();
                while taken.first().zip(queue.front()).is_some_and(|(head, next)| batches(head, next)) {
                    taken.extend(queue.pop_front());
                }
                return taken;
            }
        }
        notified.await;
    }
}

fn batches(head: &transcript::Queued, next: &transcript::Queued) -> bool {
    match (head.origin, next.origin) {
        (transcript::QueuedOrigin::Peer { sender, .. }, transcript::QueuedOrigin::Peer { sender: other, .. }) => {
            head.priority == next.priority && sender.same(other)
        }
        (transcript::QueuedOrigin::Peer { .. }, _) | (_, transcript::QueuedOrigin::Peer { .. }) => false,
        _ => !queued_slash_command(head) && !queued_slash_command(next),
    }
}

fn queued_slash_command(item: &transcript::Queued) -> bool {
    match &item.content {
        transcript::InputContent::Text(text) => text.trim().starts_with('/'),
        transcript::InputContent::Blocks(blocks) => matches!(
            blocks.last(),
            Some(crate::api::ContentBlock::Text { text, .. }) if text.trim().starts_with('/')
        ),
    }
}

#[cfg(test)]
mod inbound_wait_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::task::{Context, Poll, Wake, Waker};

    #[derive(Default)]
    struct WakeCount(AtomicUsize);

    impl Wake for WakeCount {
        fn wake(self: Arc<Self>) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    #[test]
    fn idle_wait_yields_and_cancellation_preserves_arrivals() {
        let inbound = Default::default();
        let notify = tokio::sync::Notify::new();
        let wakes = Arc::new(WakeCount::default());
        let waker = Waker::from(wakes.clone());
        let mut cx = Context::from_waker(&waker);
        let mut waiting = Box::pin(drain_inbound_until(&inbound, &notify, || false));
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        assert!(inbound.try_lock().is_ok());

        notify.notify_waiters();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 1);
        assert!(waiting.as_mut().poll(&mut cx).is_pending());
        {
            let mut queue = inbound.lock().unwrap();
            for (text, origin) in [
                ("user", transcript::QueuedOrigin::User),
                ("scheduled", transcript::QueuedOrigin::Scheduled),
            ] {
                queue.push_back(transcript::Queued {
                    content: transcript::InputContent::Text(text.into()),
                    uuid: String::new(),
                    delivery: String::new(),
                    arrived: String::new(),
                    origin,
                    priority: transcript::QueuePriority::Next,
                });
            }
        }
        notify.notify_waiters();
        assert_eq!(wakes.0.load(Ordering::SeqCst), 2);
        drop(waiting);

        let mut resumed = Box::pin(drain_inbound_until(&inbound, &notify, || false));
        let Poll::Ready(pending) = resumed.as_mut().poll(&mut cx) else {
            panic!("arrivals must survive cancellation before the next poll");
        };
        assert_eq!(pending.iter().map(|item| item.content.text_projection()).collect::<Vec<_>>(), ["user", "scheduled"]);
        assert_eq!(pending[0].origin, transcript::QueuedOrigin::User);
        assert_eq!(pending[1].origin, transcript::QueuedOrigin::Scheduled);
    }

    #[test]
    fn completion_notification_between_predicate_and_await_is_not_lost() {
        let inbound = Default::default();
        let notify = tokio::sync::Notify::new();
        let finished = std::cell::Cell::new(false);
        let waker = Waker::from(Arc::new(WakeCount::default()));
        let mut cx = Context::from_waker(&waker);
        let mut waiting = Box::pin(drain_inbound_until(&inbound, &notify, || {
            if finished.replace(true) {
                true
            } else {
                notify.notify_waiters();
                false
            }
        }));
        let Poll::Ready(pending) = waiting.as_mut().poll(&mut cx) else {
            panic!("EOF or wakeup disarm must not lose its notification");
        };
        assert!(pending.is_empty());
    }

    #[test]
    fn slash_commands_never_batch() {
        let inbound: Mutex<std::collections::VecDeque<transcript::Queued>> = Default::default();
        let notify = tokio::sync::Notify::new();
        let waker = Waker::from(Arc::new(WakeCount::default()));
        let mut cx = Context::from_waker(&waker);
        for text in ["one", "two", " /compact", "three", "four"] {
            inbound.lock().unwrap().push_back(transcript::Queued {
                content: transcript::InputContent::Text(text.into()),
                uuid: String::new(),
                delivery: String::new(),
                arrived: String::new(),
                origin: transcript::QueuedOrigin::User,
                priority: transcript::QueuePriority::Next,
            });
        }
        let mut turns = Vec::new();
        for _ in 0..3 {
            let Poll::Ready(pending) = Box::pin(drain_inbound_until(&inbound, &notify, || false)).as_mut().poll(&mut cx) else {
                panic!("queued input is ready");
            };
            turns.push(pending.iter().map(|item| item.content.text_projection()).collect::<Vec<_>>());
        }
        assert_eq!(turns, [vec!["one", "two"], vec![" /compact"], vec!["three", "four"]]);
    }

    #[test]
    fn peer_messages_batch_only_with_the_same_senders_next_ones() {
        let inbound: Mutex<std::collections::VecDeque<transcript::Queued>> = Default::default();
        let notify = tokio::sync::Notify::new();
        let waker = Waker::from(Arc::new(WakeCount::default()));
        let mut cx = Context::from_waker(&waker);
        let sender = |from: &str, pid: u32| {
            crate::peer::PeerSender::of(&crate::peer::PeerMessage::held_for_test("", Some(from), Some(pid)))
        };
        let a = sender("uds:/tmp/a.sock", 11);
        let b = sender("uds:/tmp/b.sock", 12);
        let a_restarted = sender("uds:/tmp/a.sock", 13);
        let queued = [
            ("one", None),
            ("a1", Some(a)),
            ("a2", Some(a)),
            ("b1", Some(b)),
            ("a3", Some(a)),
            ("a4", Some(a_restarted)),
            ("two", None),
            ("three", None),
        ];
        for (text, sender) in queued {
            inbound.lock().unwrap().push_back(transcript::Queued {
                content: transcript::InputContent::Text(text.into()),
                uuid: String::new(),
                delivery: String::new(),
                arrived: String::new(),
                origin: match sender {
                    Some(sender) => transcript::QueuedOrigin::Peer { reply_tool: true, sender },
                    None => transcript::QueuedOrigin::User,
                },
                priority: transcript::QueuePriority::Next,
            });
        }
        let mut turns = Vec::new();
        let mut prompts = Vec::new();
        for _ in 0..6 {
            let Poll::Ready(pending) = Box::pin(drain_inbound_until(&inbound, &notify, || false)).as_mut().poll(&mut cx) else {
                panic!("queued input is ready");
            };
            turns.push(pending.iter().map(|item| item.content.text_projection()).collect::<Vec<_>>());
            prompts.push(transcript::batch_turn_text(&pending));
        }
        assert_eq!(
            turns,
            [vec!["one"], vec!["a1", "a2"], vec!["b1"], vec!["a3"], vec!["a4"], vec!["two", "three"]]
        );
        assert_eq!(prompts[1], crate::peer::prompt("a1\na2"));
        assert_eq!(prompts[2], crate::peer::prompt("b1"));
        assert_eq!(prompts[5], "two\nthree");
    }
}

fn record_queued_dequeues(rt: &Runtime, count: usize) {
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            for _ in 0..count {
                session.record_dequeue();
            }
        }
    }
}

fn requeue_owned(rt: &Runtime, pending: impl DoubleEndedIterator<Item = crate::transcript::Queued>) {
    let mut queue = rt.inbound.lock().unwrap_or_else(|error| error.into_inner());
    for item in pending.rev() {
        queue.push_front(item);
    }
    rt.inbound_notify.notify_waiters();
}

fn requeue_pending(rt: &Runtime, pending: &[crate::transcript::Queued]) {
    let mut queue = rt.inbound.lock().unwrap_or_else(|error| error.into_inner());
    prepend_queued(&mut queue, pending);
    rt.inbound_notify.notify_waiters();
}

fn prepend_queued(queue: &mut std::collections::VecDeque<crate::transcript::Queued>, pending: &[crate::transcript::Queued]) {
    for item in pending.iter().rev() {
        queue.push_front(item.clone());
    }
}

#[cfg(test)]
mod queued_failure_tests {
    use super::*;

    #[test]
    fn undelivered_items_return_ahead_of_new_arrivals_in_fifo_order() {
        let item = |text: &str| transcript::Queued {
            content: transcript::InputContent::Text(text.into()), uuid: String::new(), delivery: String::new(),
            arrived: String::new(), origin: transcript::QueuedOrigin::User,
            priority: transcript::QueuePriority::Next,
        };
        let mut queue = std::collections::VecDeque::from([item("new arrival")]);
        prepend_queued(&mut queue, &[item("second"), item("third")]);
        assert_eq!(queue.iter().map(|item| item.content.text_projection()).collect::<Vec<_>>(), ["second", "third", "new arrival"]);
    }

    #[test]
    fn taking_queued_media_preserves_order_and_moves_payload() {
        let image = serde_json::json!({"type":"image","source":{"type":"base64","media_type":"image/png","data":"aW1hZ2U="}});
        let doc = serde_json::json!({"type":"document","source":{"type":"base64","media_type":"application/pdf","data":"cGRm"}});
        let make = |content| transcript::Queued {
            content, uuid: String::new(), delivery: String::new(), arrived: String::new(),
            origin: transcript::QueuedOrigin::User,
            priority: transcript::QueuePriority::Next,
        };
        let mut pending = vec![
            make(transcript::InputContent::Text("before".into())),
            make(transcript::InputContent::Blocks(vec![serde_json::from_value(image.clone()).unwrap(), serde_json::from_value(doc.clone()).unwrap()])),
            make(transcript::InputContent::Text("after".into())),
        ];
        let moved = take_typed_content(&mut pending).unwrap().as_value();
        assert_eq!(moved, serde_json::json!([{"type":"text","text":"before"},image,doc,{"type":"text","text":"after"}]));
        assert!(pending.iter().all(|item| item.content.text_projection().is_empty()));
    }

    #[test]
    fn image_source_companions_preserve_media_only_and_text_billing_origin() {
        let image: api::ContentBlock = serde_json::from_value(json!({
            "type":"image","source":{"type":"base64","media_type":"image/png","data":"aW1hZ2U="}
        })).unwrap();
        let sources = vec!["[Image: source: /owned/1.png]".to_string()];
        let (message, _) = image_companion_message(vec![image.clone()], &sources, "test", false, &[], Path::new(".")).unwrap();
        assert_eq!(prompt::first_user_text(&[message, Message::user("later")]).unwrap(), "");
        let (message, _) = image_companion_message(vec![image, api::ContentBlock::text("original")], &sources, "test", false, &[], Path::new(".")).unwrap();
        assert_eq!(prompt::first_user_text(std::slice::from_ref(&message)).unwrap(), "original");
        let wire = serde_json::to_value(&message.content).unwrap();
        assert_eq!(wire[0]["source"]["media_type"], "image/png");
        assert_eq!(wire[1]["text"], "original\n");
        assert_eq!(wire[2]["text"], sources[0]);
    }

    #[test]
    fn clear_accounting_changes_only_after_successful_commit() {
        let total = Mutex::new(0.1);
        let usage = Mutex::new(api::Usage { input_tokens: 1000, ..Default::default() });
        let entry = transcript::ModelUsage { input_tokens: 1000, cost_usd: 0.1, ..Default::default() };
        let mut models = HashMap::from([("model".to_string(), entry.clone())]);
        let reported = Mutex::new(HashMap::from([("model".to_string(), entry)]));
        let pending = Mutex::new(HashMap::from([("model".to_string(), 0.1)]));

        clear_accounting_after_commit(Ok(()), &total, &usage, &mut models, &reported, &pending).unwrap();
        assert_eq!(*total.lock().unwrap(), 0.0);
        assert_eq!(usage.lock().unwrap().input_tokens, 0);
        assert!(models.is_empty());
        assert!(reported.lock().unwrap().is_empty());
        assert!(pending.lock().unwrap().is_empty());
    }
}

#[allow(clippy::too_many_arguments)]
fn clear_accounting_after_commit<T>(
    committed: Result<T>,
    total: &Mutex<f64>,
    usage: &Mutex<api::Usage>,
    models: &mut HashMap<String, transcript::ModelUsage>,
    reported: &Mutex<HashMap<String, transcript::ModelUsage>>,
    pending_costs: &Mutex<HashMap<String, f64>>,
) -> Result<T> {
    let value = committed?;
    *total.lock().unwrap() = 0.0;
    *usage.lock().unwrap() = Default::default();
    models.clear();
    reported.lock().unwrap().clear();
    pending_costs.lock().unwrap().clear();
    Ok(value)
}

struct PrintClear<'a> {
    rt: &'a Arc<Runtime>,
    cwd: &'a Path,
    model: &'a str,
    opts: &'a mut agent::RunOptions,
    messages: &'a mut Vec<Message>,
    local: &'a mut Option<crate::localcmd::LocalTurn>,
    submitted: &'a str,
    slash_name: &'a str,
    queue_recorded: bool,
    turn_session_id: &'a str,
    instruction_resume: &'a mut Option<PrintInstructionResume>,
    local_recorded: &'a mut bool,
}

async fn clear_print_conversation(clear: PrintClear<'_>) -> Result<()> {
    let PrintClear {
        rt, cwd, model, opts, messages, local, submitted, slash_name, queue_recorded,
        turn_session_id, instruction_resume, local_recorded,
    } = clear;
    let mut replacement = if rt.session_persistence {
        Some(session::Session::create(cwd, model, None, None)
            .map_err(|error| anyhow!("Could not open required session transcript after /clear: {error}"))?)
    } else {
        None
    };
    let new_id = replacement.as_ref().map(|session| session.id.clone())
        .unwrap_or_else(|| uuid::Uuid::new_v4().to_string());
    let mut identity = rt.api.session_identity_guard()?;
    let old_id = identity.as_deref().map(str::to_owned).ok_or_else(|| anyhow!("Current conversation identity is unavailable"))?;
    let mut boundaries = rt.classifier_boundaries.lock().unwrap_or_else(|error| error.into_inner());
    let mut journal = rt.journal.lock().unwrap_or_else(|error| error.into_inner());
    let mut guard = rt.session.lock().map_err(|_| anyhow!("Could not lock session transcript for /clear"))?;
    let mut accounting = rt.session_usage.lock().unwrap();
    if let Some(turn) = local.as_mut() {
        turn.command_user_uuid = Some(Uuid::new_v4().to_string());
        turn.reset_session_id = Some(old_id);
    }
    let committed = (|| -> Result<_> {
        let was_closed = if let Some(old) = guard.as_mut() {
            if old.had_prompt {
                if !queue_recorded {
                    old.record_enqueue(submitted);
                    old.record_dequeue();
                }
                let cost = *rt.total_cost.lock().unwrap();
                old.record.model_usage = accounting.clone();
                Some(old.close_cost_state_checked(cost)?)
            } else if old.transcript_failed() {
                anyhow::bail!("Could not close the previous session transcript");
            } else {
                None
            }
        } else {
            None
        };
        if let (Some(new), Some(turn)) = (replacement.as_mut(), local.as_mut()) {
            new.record_local_command(submitted, slash_name, turn, queue_recorded);
            if new.transcript_failed() {
                if let (Some(old), Some(was_closed)) = (guard.as_mut(), was_closed) {
                    old.restore_closed_after_failed_cutover(was_closed);
                }
                anyhow::bail!("Could not record /clear in the new session transcript");
            }
            *local_recorded = true;
        }
        journal.reset(&mut boundaries, Vec::new());
        *identity = Some(new_id.into());
        identity.reset_classifier_beta();
        Ok(std::mem::replace(&mut *guard, replacement))
    })();
    let old = clear_accounting_after_commit(
        committed, &rt.total_cost, &rt.usage, &mut accounting,
        &rt.usage_reported, &rt.cost_since_result,
    )?;
    drop(accounting);
    drop(guard);
    drop(journal);
    drop(boundaries);
    drop(identity);
    if let Some(old) = old {
        if !old.had_prompt {
            let path = old.path.clone();
            drop(old);
            let _ = std::fs::remove_file(path);
        }
    }
    messages.clear();
    goal::reset();
    crate::hooks::clear_skill_hooks();
    crate::mods::session_end("clear", turn_session_id, rt.hooks.session_end_bound()).await;
    autonomous_loop::reset();
    instructions_loaded::arm("session_start");
    if let Some(turn) = local.as_ref() {
        messages.extend(tui::local_command_messages(turn));
    }
    *opts.failed_announcements.lock().unwrap_or_else(|error| error.into_inner()) = None;
    opts.resume_context = None;
    *instruction_resume = None;
    image_store::release_session(turn_session_id)?;
    scratchpad::switch(&rt.current_conversation_id()?);
    chrome::tab_group::session_switched(turn_session_id);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn print_one(
    cli: &Cli,
    rt: &Arc<Runtime>,
    opts: &mut agent::RunOptions,
    messages: &mut Vec<Message>,
    prompt: String,
    _launch_model: &str,
    cwd: &Path,
    format: OutputFormat,
    auth: &str,
    queue_recorded: bool,
    queued: Option<&[crate::transcript::Queued]>,
    mut typed_content: Option<transcript::InputContent>,
    instruction_resume: &mut Option<PrintInstructionResume>,
) -> Result<i32> {
    sdk_control::reader::begin_turn(queued);
    if queued.is_none_or(|items| items.iter().any(|item| item.origin == transcript::QueuedOrigin::User && !sdk_control::reader::is_synthetic(&item.uuid))) {
        rt.hold_notification_turns(false);
    }
    if let Some(next) = crate::fable_consent::take_switch().filter(|next| *next != opts.model) {
        crate::tools::retarget(&mut opts.tools, rt, &opts.model, &next);
        opts.max_tokens = config::max_output_tokens(&next);
        opts.model = next;
    }
    // A `/model` or `/fast on` turn moves the session to another model; the
    // runtime holds the one each later turn runs on.
    let resting_model = rt.model.lock().unwrap().clone();
    let session_model = crate::plan_model::for_main(rt, &resting_model);
    let model = session_model.as_str();
    static PROMPT_RENDERED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
    if !PROMPT_RENDERED.swap(true, std::sync::atomic::Ordering::SeqCst) && session_model != resting_model {
        opts.system = crate::sdk_control::initialize::render_system(cwd, rt, model);
    }
    crate::api::mark_turn_start();
    crate::listing_watch::note_interaction();
    let turn_session_id = rt.current_conversation_id()?;
    let submitted = prompt.clone();
    let owns_typed_content = typed_content.is_some();
    let include_attribution = !messages.iter().any(|m| m.role == "user")
        || tui::print_clear_context_only(messages)
        || instruction_resume.as_ref().is_some_and(|state| state.initial_reminders);
    let claude_md = config::collect_memory(cwd, cli.bare);
    let session_effort = rt.effort.lock().unwrap().clone();
    let slash_env = crate::skills::SlashEnv {
        cwd,
        session_id: &turn_session_id,
        model,
        interactive: rt.interactive,
        effort: &session_effort,
    };
    let scheduled_fire = (typed_content.is_none()
        && prompt.starts_with('/')
        && !crate::skills::scheduled::dispatches_as_typed(&prompt)
        && queued.is_some_and(|items| !items.is_empty() && items.iter().all(|item| item.origin == transcript::QueuedOrigin::Scheduled)))
    .then(|| crate::skills::scheduled::turn(&prompt, &slash_env, &rt.policy));
    if let Some(fired) = &scheduled_fire {
        typed_content = Some(transcript::InputContent::Blocks(fired.blocks.iter().cloned().map(crate::api::ContentBlock::text).collect()));
    }
    let bridge_line = (typed_content.is_none()
        && prompt.starts_with('/')
        && queued.is_some_and(|items| !items.is_empty() && items.iter().all(|item| crate::sdk_control::reader::is_bridge_origin(&item.uuid))))
    .then(|| {
        let typed = !queued.is_some_and(|items| items.iter().any(|item| crate::sdk_control::reader::is_not_typed(&item.uuid)));
        bridge::sdk_bridge::bridge_line(&prompt, typed, rt)
    });
    let bridge_text = bridge_line == Some(bridge::sdk_bridge::BridgeLine::Text);
    let bridge_held = bridge_line.as_ref().is_some_and(|line| *line != bridge::sdk_bridge::BridgeLine::Run);
    let spaced = (typed_content.is_none() && !bridge_held && !rt.disable_slash_commands).then(|| {
        let names = std::cell::OnceCell::new();
        crate::plugin_market::spaced_command(&prompt, |name| {
            let (slash, skills, _) = names.get_or_init(|| output::init_inventory(cwd).into_parts());
            slash.iter().chain(skills).any(|known| known == name)
        })
    }).flatten();
    let prompt = spaced.unwrap_or(prompt);
    // Dispatch reads the typed text as it is: a leading space defeats it, so
    // `  /debug` travels as a plain prompt.
    let (slash_name, slash_args) = if typed_content.is_some() || bridge_held { ("", "") }
        else { crate::skills::slash_parts(&prompt).unwrap_or(("", "")) };
    let review_session = (!rt.disable_slash_commands && matches!(slash_name, "code-review" | "review"))
        .then(|| crate::skills::code_review::Session::live(rt, cwd));
    let fork_review = review_session.as_ref().is_some_and(crate::skills::code_review::forks);
    // The install record lands before any command runs, local ones included.
    let _ = crate::config::seed_feature_cache();
    crate::plugin_usage::seed(
        &crate::skills::installed_plugins_with_ids(&cwd).into_iter().map(|(_, _, id)| id).collect::<Vec<_>>(),
    );
    // `system:init` lists commands, skills and agents as the session found
    // them; a local command that writes one (an applied `/import`) must not
    // show up in the same announcement.
    let inventory = (typed_content.is_none() && submitted.starts_with('/')).then(|| output::init_inventory(cwd));
    let mut local = if let Some(bridge::sdk_bridge::BridgeLine::Refused(answer)) = &bridge_line {
        let sent = queued.and_then(|items| items.first()).and_then(|item| crate::stream_events::client_uuid_of(&item.uuid));
        Some(crate::localcmd::LocalTurn::bridge_refusal(&prompt, sent, answer))
    } else if typed_content.is_some() || review_session.is_some() || bridge_text {
        None
    } else if rt.disable_slash_commands {
        // The command list is empty, but the built-in table still answers a
        // typed name with the refusal.
        crate::localcmd::disabled_slash(slash_name)
    } else if crate::commands::builtin_command(slash_name)
        && crate::skills::discover(cwd).iter().any(|skill| skill.path.is_some() && skill.user_invocable && skill.name == slash_name)
    {
        // Print mode has no menu pick. As with a typed name in the
        // composer, a local skill precedes a same-named native command.
        None
    } else {
        crate::localcmd::resolve_hooked(
            slash_name,
            slash_args,
            model,
            model == crate::agent::default_model().as_str(),
            rt,
        )
        .await
    };
    tui::settle_requestless_print(rt, messages, local.as_ref().is_none_or(|turn| turn.query.is_some()));
    // A refused bridge line never reaches dispatch, which stamps the route.
    if let Some(turn) = local.as_mut().filter(|turn| turn.sent_line.is_none()) {
        let (provider, credential) = rt.api.request_route();
        turn.request_route = Some((provider.to_string(), credential.to_string()));
    }
    if let Some(next) = local.as_ref().and_then(|turn| turn.model.clone()) {
        crate::tools::retarget(&mut opts.tools, rt, model, &next);
        *rt.model.lock().unwrap() = next.clone();
        opts.max_tokens = config::max_output_tokens(&next);
        opts.model = next;
    }
    let mut local_recorded = false;
    if local.as_ref().is_some_and(|turn| turn.reset) {
        let mut failure = None;
        let mut ran = false;
        let made = {
            let (failure, ran, local, local_recorded) = (&mut failure, &mut ran, &mut local, &mut local_recorded);
            let (opts, messages, instruction_resume) = (&mut *opts, &mut *messages, &mut *instruction_resume);
            let (submitted, turn_session_id) = (submitted.as_str(), turn_session_id.as_str());
            crate::mods::session_load(None, Some(&[][..]), &[], move || async move {
                *ran = true;
                let cleared = clear_print_conversation(PrintClear {
                    rt, cwd, model, opts, messages, local, submitted, slash_name, queue_recorded,
                    turn_session_id, instruction_resume, local_recorded,
                })
                .await
                .and_then(|()| rt.current_conversation_id());
                cleared.map_err(|error| {
                    *failure = Some(error);
                    String::new()
                })
            })
            .await
        };
        if let Some(error) = failure {
            return Err(error);
        }
        if let (false, Err(reason), Some(turn)) = (ran, made, local.as_mut()) {
            turn.not_cleared(&reason);
        }
    }
    let owning_id = rt.current_conversation_id()?;
    let session_id = owning_id.as_str();
    // `/clear` and `/resume` move the session; the log moves with it.
    crate::skills::init_debug_log(session_id, cli.debug.as_deref(), cli.debug_file.as_deref());
    crate::skills::debug_log_line(&format!(
        "Turn start: {} message(s) for {model}, prompt {} characters",
        messages.len(),
        prompt.chars().count()
    ));
    // `/compact` with a conversation to summarize: the status events go out
    // ahead of `system:init`, the rest after it, and the command's rows land
    // between the summary and the re-announced context.
    if slash_name == "compact" && local.is_some() && messages.iter().any(|message| message.role == "assistant") {
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                if !queue_recorded {
                    session.record_enqueue(&submitted);
                    session.record_dequeue();
                }
                session.record.prompt_id = Some(uuid::Uuid::new_v4().to_string());
            }
        }
        let stream = format == OutputFormat::StreamJson;
        let mut events = Vec::new();
        let mut failure: Option<String> = None;
        let mut emit = |event: Value| {
            if event.get("subtype").and_then(Value::as_str) == Some("status") {
                if let Some(error) = event.get("compact_error").and_then(Value::as_str) {
                    failure = Some(error.to_string());
                }
                if stream {
                    println!("{event}");
                }
            } else {
                events.push(event);
            }
        };
        let mut turn = crate::localcmd::compacted(slash_args);
        let (provider, credential) = rt.api.request_route();
        turn.request_route = Some((provider.to_string(), credential.to_string()));
        let mut between = |session: &mut session::Session, display: Option<&str>| {
            if let Some(display) = display {
                turn.text = format!("{}{display}", turn.text);
                turn.record_text = turn.text.clone();
            }
            turn.prompt_id = session.record.prompt_id.clone();
            turn.parent = session.record.last_uuid.clone();
            session.record_local_command(&submitted, slash_name, &mut turn, true);
        };
        let compacted = agent::compact_manual(rt, opts, messages, slash_args, &mut emit, &mut between).await?;
        if let Some(compacted) = compacted {
            *messages = compacted.messages;
            // The command's rows ride the next prompt's user turn.
            messages.extend(tui::local_command_messages(&turn));
            turn.events = events;
            local = Some(turn);
            local_recorded = true;
        } else if let (Some(reason), Some(failed)) = (failure.as_deref(), local.as_mut()) {
            failed.compact_failure(reason);
        }
    }
    if slash_name == "recap" {
        if let Some(turn) = local.as_mut() {
            away_summary::print_recap(rt, opts, messages, turn).await;
        }
    }
    let checks_line = typed_content.is_none() && !bridge_text && local.is_none() && !rt.disable_slash_commands;
    let mcp_prompt = if checks_line { crate::mcp::prompts::expand_line_when_connected(&prompt).await } else { None };
    let mcp_skill = if checks_line && mcp_prompt.is_none() {
        crate::mcp::skills::expand_line(&prompt, model, &session_effort).await
    } else {
        None
    };
    let resolved = if checks_line && mcp_prompt.is_none() && mcp_skill.is_none() {
        if review_session.is_some() {
            crate::skills::code_review::expand_with(crate::skills::code_review::Session::live(rt, cwd), || {
                crate::skills::resolve_slash_line(&prompt, &slash_env, true)
            })
        } else {
            crate::skills::resolve_slash_line(&prompt, &slash_env, true)
        }
    } else {
        None
    };
    let typed_fork: Option<(String, &'static str)> = resolved
        .as_ref()
        .and_then(|resolved| Some((resolved.fork_skill()?.to_string(), resolved.prompt_source()?)))
        .filter(|_| !fork_review && !crate::coordinator::active());
    if let Some((name, _)) = &typed_fork {
        crate::config::record_skill_usage(name);
    }
    let line_checked = !fork_review
        && typed_fork.is_none()
        && (mcp_prompt.is_some() || mcp_skill.is_some() || resolved.as_ref().is_some_and(|resolved| resolved.prompt_source().is_some()));
    let early_hook = if line_checked && (rt.hooks.has(HookEvent::UserPromptSubmit) || crate::mods::declared()) {
        let hook_session_id = rt.current_conversation_id()?;
        Some(prompt_hook_for(rt, &submitted, &hook_session_id, Some(json!({"name": slash_name, "args": slash_args})), prompt_media(typed_content.as_ref(), model)).await)
    } else {
        None
    };
    let line_blocked = early_hook.as_ref().is_some_and(|hook| matches!(hook.ending, Some((_, false))));
    // An MCP prompt's messages become the turn's prompt under the command
    // block; a refusal (a missing argument, coordinator mode) answers the
    // command instead.
    let mut prompt_expansion: Option<crate::skills::SlashExpansion> = None;
    match mcp_prompt.filter(|_| !line_blocked) {
        Some(Ok(run)) => match run.run().await {
            Ok(blocks) => {
                let (name, args) = crate::skills::slash_parts(&prompt).unwrap_or(("", ""));
                prompt_expansion = Some(crate::skills::SlashExpansion::Send {
                    command: crate::skills::slash_command_block(name, args),
                    body: blocks.join("\n\n"),
                    source: "mcp",
                    allowed_tools: Vec::new(),
                    disallowed_tools: Vec::new(),
                    notes: Vec::new(),
                });
            }
            Err(message) => local = Some(crate::localcmd::prompt_error(slash_name, slash_args, &message)),
        },
        Some(Err(message)) => local = Some(crate::localcmd::prompt_error(slash_name, slash_args, &message)),
        None => {}
    }
    match mcp_skill.filter(|_| !line_blocked) {
        Some(Ok(body)) => {
            let (name, args) = crate::skills::slash_parts(&prompt).unwrap_or(("", ""));
            prompt_expansion = Some(crate::skills::SlashExpansion::Send {
                command: crate::skills::slash_command_block(name, args),
                body,
                source: "mcp",
                allowed_tools: Vec::new(),
                disallowed_tools: Vec::new(),
                notes: Vec::new(),
            });
        }
        Some(Err(message)) => local = Some(crate::localcmd::prompt_error(slash_name, slash_args, &message)),
        None => {}
    }
    let typed_model = resolved.as_ref().and_then(crate::skills::SlashResolved::model).and_then(|requested| {
        let session = rt.model.lock().unwrap().clone();
        let judges = rt.policy.lock().unwrap_or_else(|error| error.into_inner()).classifier_judges();
        crate::skills::skill_turn_model(&requested, &session, judges).map(|model| agent::resolve_model_alias(&model))
    });
    let typed_effort = resolved.as_ref().and_then(crate::skills::SlashResolved::effort).or_else(|| {
        review_session.as_ref().filter(|_| !fork_review).and_then(|session| crate::skills::code_review::effort(slash_args, session))
    });
    let mut expansion = if line_blocked || typed_content.is_some() || bridge_text || local.is_some() || rt.disable_slash_commands || typed_fork.is_some() {
        None
    } else {
        prompt_expansion.or_else(|| resolved.map(|resolved| resolved.expand(&prompt, &slash_env)))
    };
    if let Some(crate::skills::SlashExpansion::UserRestricted(message)) = &expansion {
        local = Some(crate::localcmd::LocalTurn::user_restricted_skill(message, &submitted));
        expansion = None;
    }
    if let Some(crate::skills::SlashExpansion::Local(message)) = &expansion {
        local = Some(crate::localcmd::prompt_error(slash_name, slash_args, message));
        expansion = None;
    }
    if let Some(crate::skills::SlashExpansion::Stopped(message)) = &expansion {
        let mut turn = crate::localcmd::prompt_error(slash_name, slash_args, message);
        turn.prompt_failed = false;
        local = Some(turn);
        expansion = None;
    }
    let typed_skill = match &expansion {
        Some(crate::skills::SlashExpansion::Send { command, body, source, allowed_tools, notes, .. }) if !command.is_empty() && *source != "mcp" => {
            Some((command.clone(), body.clone(), allowed_tools.clone(), notes.clone()))
        }
        _ => None,
    };
    // The command's `disallowed-tools`: deny rules for its turn.
    let typed_disallowed: Vec<String> = match &expansion {
        Some(crate::skills::SlashExpansion::Send { disallowed_tools, source, .. }) if *source != "mcp" => disallowed_tools.clone(),
        _ => Vec::new(),
    };
    let slash_turn = expansion.is_some();
    let expansion_source = match &expansion {
        Some(crate::skills::SlashExpansion::Send { source, .. }) => Some(*source),
        _ => None,
    };
    if slash_turn && fork_review {
        // A level named on the review line is the effort its fork runs at,
        // whatever the session was set to; the context message carries it too.
        if let Some(level) = review_session.as_ref().and_then(|session| crate::skills::code_review::effort(slash_args, session)) {
            *rt.effort.lock().unwrap() = level.to_string();
        }
    }
    let mut lead_count = 0;
    let memory_for_builder: &[config::MemoryFile] = if instruction_resume.is_some() { &[] } else { &claude_md };
    let mut user_message = match (local.as_ref(), expansion) {
        // A command that asks the model after answering sends its command
        // line, its output, and the meta prompt as one user turn.
        (Some(turn), _) => turn.query.as_ref().map(|query| {
            let mut blocks: Vec<String> = turn.user_lines.iter().map(|line| format!("{line}\n")).collect();
            blocks.push(format!("<{0}>{1}</{0}>\n", turn.stream.tag(), turn.record_text));
            blocks.push(query.clone());
            prompt::user_message_blocks(None, blocks, model, include_attribution, memory_for_builder, cwd)
        }),
        (None, Some(crate::skills::SlashExpansion::Send { command, body, notes, .. })) => {
            let mut blocks = if command.is_empty() {
                vec![body]
            } else {
                vec![command, body]
            };
            // A skill whose hooks were not registered says so after its body.
            blocks.extend(notes);
            Some(prompt::user_message_blocks(
                None,
                blocks,
                model,
                include_attribution,
                memory_for_builder,
                cwd,
            ))
        }
        (None, Some(crate::skills::SlashExpansion::Local(_)))
        | (None, Some(crate::skills::SlashExpansion::Stopped(_)))
        | (None, Some(crate::skills::SlashExpansion::UserRestricted(_))) => {
            println!();
            return Ok(0);
        }
        (None, None) => {
            // A `/name` this session does not answer travels as a plain
            // request, announced by a reminder that it did not run.
            let reminder = if typed_content.is_some() || bridge_text || typed_fork.is_some() { None } else {
                crate::skills::slash_parts(&submitted)
                    .and_then(|(name, _)| prompt::unknown_slash_reminder(name, model, cwd, rt.disable_slash_commands))
            };
            lead_count = usize::from(reminder.is_some());
            if typed_content.is_some() || typed_fork.is_some() {
                None
            } else {
                Some(prompt::user_message_blocks(reminder.as_deref(), vec![prompt.clone()], model, include_attribution, memory_for_builder, cwd))
            }
        }
    };
    let reads_mentions = user_message.is_some() && local.is_none() && !slash_turn
        && !crate::env_registry::env_bool("CLAUDE_CODE_EVAL_CONFINED");
    // A prompt a plugin rewrites reads its mentions again over the rewrite
    // (`io`), so the message keeps its form before any mention went in.
    let mut unmentioned = crate::mods::declared().then(|| user_message.clone()).flatten();
    let mut resource_mentions = if reads_mentions { crate::mcp::mentions::attach(&rt, &prompt).await } else { Vec::new() };
    let reads_agents = user_message.is_some() && local.is_none() && !slash_turn;
    let mut mentioned_agents = if reads_agents { agent_mentions::attach(&prompt, &agents::discover(cwd)) } else { Vec::new() };
    if let Some(message) = user_message.as_mut() {
        insert_resource_mentions(message, &resource_mentions);
        insert_agent_mentions(message, &mentioned_agents);
    }
    let mut file_mentions = if reads_mentions {
        file_mentions::collect(rt, &prompt).await
    } else {
        file_mentions::Mentions::Attached(Vec::new())
    };
    let permission_mode = rt.policy.lock().unwrap().mode.as_str().to_string();
    let plan_path = if permission_mode == "plan" {
        // The plan file is session state: a slug is minted when plan mode is
        // first entered and then reused, including after a resume.
        let from_session = rt.session.lock().ok().and_then(|mut guard| {
            guard
                .as_mut()
                .map(|session| session.ensure_plan_path(Some(&submitted)))
        });
        Some(from_session.unwrap_or_else(|| prompt::plan_file_path(&submitted)))
    } else {
        None
    };
    rt.policy.lock().unwrap().plan_file = plan_path.clone();
    let forked_review = slash_turn && fork_review;
    let mut sections = if forked_review {
        // The review runs as a fork, so its context is a subagent's: the tool
        // notice leads, and no agent listing, MCP note, or plan file follows.
        prompt::forked_review_sections(cwd, &rt.additional_dirs, model, &rt.enabled_tools)
    } else {
        prompt::environment_sections_for(rt, cwd, model, &permission_mode, plan_path.as_deref(), &rt.enabled_tools)
    };
    sections.mention_reference = file_mentions::reference_text(&file_mentions);
    if !forked_review && !rt.bare {
        let selected = config::load_settings(cwd, cli.settings.as_deref(), cli.setting_sources.as_deref(), false).merged.output_style;
        sections.output_style = output_style::prompt(cwd, selected.as_deref());
        if let Some(item) = turn_reminders::first_prompt_style(cwd, selected.as_deref()) {
            sections.style_reminder = Some(item.text);
            sections.style_reminder_attachment = Some(item.attachment);
        }
    }
    if !slash_turn && !forked_review && typed_fork.is_none() {
        // A prompt holding `ultrathink` owes the keyword's reminder.
        sections.ultrathink = crate::ultrathink::reminder_for(&submitted).map(str::to_string);
        // A later prompt carries the reminder as an attachment of its own.
        crate::ultrathink::note_prompt(submitted.clone(), include_attribution);
    }
    if slash_turn {
        sections.total_tokens = None;
    }
    let mod_notices = crate::mods::dev_mods::take_passive_notices();
    if !mod_notices.is_empty() {
        sections.notice = Some(crate::tools::monitor::notification_body(&mod_notices.join("\n\n")));
    }
    // A fork's context message is the subagent's, so whatever the main context
    // carries and it does not is delivered with the fork's first continuation.
    let fork_delta = forked_review
        .then(|| {
            let mut main = prompt::environment_sections_for(rt, cwd, model, &permission_mode, plan_path.as_deref(), &rt.enabled_tools);
            if !rt.bare {
                let selected = config::load_settings(cwd, cli.settings.as_deref(), cli.setting_sources.as_deref(), false).merged.output_style;
                main.output_style = output_style::prompt(cwd, selected.as_deref());
                if let Some(item) = turn_reminders::first_prompt_style(cwd, selected.as_deref()) {
                    main.style_reminder = Some(item.text);
                    main.style_reminder_attachment = Some(item.attachment);
                }
            }
            main.total_tokens = None;
            let present: Vec<&str> = sections.parts().iter().map(|(key, _)| *key).collect();
            main.parts()
                .into_iter()
                .filter(|(key, _)| !present.contains(key))
                .map(|(_, text)| text)
                .collect::<Vec<_>>()
                .join("\n\n")
        })
        .filter(|delta| !delta.is_empty());
    // UserPromptSubmit hooks run once the prompt's interaction is open. A
    // block drops the prompt; a `continue: false` keeps it but ends the turn;
    // otherwise their output rides the prompt's context after the token
    // reminder.
    // `notifyStateChanged`: a stream-json turn is `running` before anything
    // of it is written, `idle` once its result is out.
    if format == OutputFormat::StreamJson {
        session_state::running(&rt.current_conversation_id().unwrap_or_default());
    } else {
        // The session's state drives its idle notices in every format.
        crate::peer::idle::note_status(false, true);
    }
    let mut fork_expansion: Vec<hooks::HookAttachment> = Vec::new();
    if let (Some((name, source)), true) = (&typed_fork, local.is_none()) {
        if let Some(expanded) = run_expansion_hook(rt, name, slash_args, source, None).await {
            let hook_session_id = rt.current_conversation_id()?;
            if format == OutputFormat::StreamJson && cli.include_hook_events {
                for record in &expanded.run.records {
                    let _ = output::emit(&record.stream_event(&hook_session_id));
                }
            }
            if let Some((event, stopped)) = expanded.ending.clone() {
                let text = event.get("content").and_then(Value::as_str).unwrap_or_default().to_string();
                if let Ok(mut guard) = rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        if !queue_recorded {
                            session.record_enqueue(&submitted);
                            session.record_dequeue();
                        }
                        if stopped {
                            session.record_hook_stop_user(&text);
                        }
                        session.record_prompt_ending(&event);
                    }
                }
                local = Some(crate::localcmd::LocalTurn::hook_ending(&text, event));
                local_recorded = true;
            } else {
                fork_expansion = expanded.run.attachments;
            }
        }
    }
    // A prompt command's hooks already ran on its typed line, before it
    // expanded.
    let mut prompt_hook = match early_hook {
        Some(hook) => Some(hook),
        None if local.is_none() && (rt.hooks.has(HookEvent::UserPromptSubmit) || crate::mods::declared()) => {
            let hook_session_id = rt.current_conversation_id()?;
            let command = slash_turn.then(|| json!({"name": slash_name, "args": slash_args}));
            Some(prompt_hook_for(rt, &submitted, &hook_session_id, command, prompt_media(typed_content.as_ref(), model)).await)
        }
        None => None,
    };
    if let Some(hook) = &prompt_hook {
        let hook_session_id = rt.current_conversation_id()?;
        if format == OutputFormat::StreamJson && output::streams_hook_lifecycle(cli.include_hook_events, Some("UserPromptSubmit")) {
            for record in &hook.run.records {
                let _ = output::emit(&record.stream_event(&hook_session_id));
            }
        }
        if let Some(title) = hook.run.session_title.as_deref() {
            if hook_fields::apply_title(rt, title) && format == OutputFormat::StreamJson {
                let _ = output::emit(&hook_fields::title_frame(&hook_session_id, title));
            }
        }
    }
    let mut hook_ending: Option<crate::localcmd::LocalTurn> = None;
    if let Some(hook) = &prompt_hook {
        match hook.ending(&submitted) {
            Some((turn, false)) => {
                // The prompt never lands: the queue records and the ending.
                if let Ok(mut guard) = rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        if !queue_recorded {
                            session.record_enqueue(&submitted);
                            session.record_dequeue();
                        }
                        session.record_prompt_ending(&turn.events[0]);
                    }
                }
                local = Some(turn);
                local_recorded = true;
            }
            Some((turn, true)) => hook_ending = Some(turn),
            None => {
                sections.prompt_hooks = hook.run.attachments.iter().filter_map(|item| item.rendered.clone()).collect();
            }
        }
    }
    let mut rewrite_notice = None;
    if let Some(hook) = prompt_hook.as_mut() {
        if slash_turn {
            if hook.rewritten.take().is_some() {
                rewrite_notice = crate::mods::slash_rewrite_notice().await;
            }
        } else if let Some(text) = hook.rewritten.as_mut() {
            if let Some(content) = typed_content.as_mut() {
                rewrite_prompt_blocks(content, text);
            }
            *text = rewritten_text(text);
            if let Some(mut message) = unmentioned.take() {
                if let api::BillingOrigin::User(Some(position)) = message.billing_origin {
                    message.content[position] = api::ContentBlock::text(text.clone());
                }
                resource_mentions = if reads_mentions { crate::mcp::mentions::attach(&rt, text).await } else { Vec::new() };
                insert_resource_mentions(&mut message, &resource_mentions);
                mentioned_agents = if reads_agents { agent_mentions::attach(text, &agents::discover(cwd)) } else { Vec::new() };
                insert_agent_mentions(&mut message, &mentioned_agents);
                file_mentions = if reads_mentions {
                    file_mentions::collect(rt, text).await
                } else {
                    file_mentions::Mentions::Attached(Vec::new())
                };
                sections.mention_reference = file_mentions::reference_text(&file_mentions);
                user_message = Some(message);
            }
        }
    }
    let file_mention_items: &[file_mentions::FileMention] = match &file_mentions {
        file_mentions::Mentions::Attached(items) => items,
        file_mentions::Mentions::Reference(_) => &[],
    };
    let (mut mention_head, mention_rest) = file_mentions::wire_blocks(file_mention_items);
    if let Some(message) = user_message.as_mut() {
        for (offset, block) in mention_rest.iter().enumerate() {
            message.insert_meta_block(lead_count + offset, block.clone());
        }
    }
    if let (Some(source), true, true) = (expansion_source, local.is_none(), hook_ending.is_none()) {
        let hook_session_id = rt.current_conversation_id()?;
        if let Some(expanded) = run_expansion_hook(rt, slash_name, slash_args, source, prompt_hook.as_ref().map(|hook| hook.prompt_id.as_str())).await {
            if format == OutputFormat::StreamJson && cli.include_hook_events {
                for record in &expanded.run.records {
                    let _ = output::emit(&record.stream_event(&hook_session_id));
                }
            }
            if let Some((event, stopped)) = expanded.ending.clone() {
                let text = event.get("content").and_then(Value::as_str).unwrap_or_default().to_string();
                if let Ok(mut guard) = rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        if !queue_recorded {
                            session.record_enqueue(&submitted);
                            session.record_dequeue();
                        }
                        if stopped {
                            session.record_hook_stop_user(&text);
                        }
                        session.record_prompt_ending(&event);
                    }
                }
                local = Some(crate::localcmd::LocalTurn::hook_ending(&text, event));
                local_recorded = true;
            } else {
                sections.prompt_hooks.extend(expanded.run.attachments.iter().filter_map(|item| item.rendered.clone()));
                match prompt_hook.as_mut() {
                    Some(hook) => hook.run.attachments.extend(expanded.run.attachments),
                    None => prompt_hook = Some(expanded),
                }
            }
        }
    }
    let mut fork_init_sent = false;
    let mut fork_stop: Option<ForkStopHooks> = None;
    if let (Some((name, _)), true, true) = (&typed_fork, local.is_none(), hook_ending.is_none()) {
        match crate::tools::extras::user_slash_fork_prepare(rt, name, slash_args) {
            Some(Ok(mut fork)) => {
                let submit = prompt_hook.as_ref().map_or(&[][..], |hook| hook.run.attachments.as_slice());
                fork.prompt_messages = crate::tools::extras::fork_hook_messages(&fork_expansion, submit);
                let mut fork_cfg = turn_print_config(cli, rt, model, format, auth)?;
                fork_cfg.inventory = inventory.clone();
                let outcome = output::run_forked_command(rt, &mut fork_cfg, opts, fork).await?;
                fork_init_sent = true;
                let skills = crate::skills::discover(cwd);
                let id = skills.iter().find(|skill| skill.name == *name).map_or_else(
                    || "custom".to_string(),
                    |skill| crate::localcmd::skill_local_command(&skill.name, skill.source, skill.plugin_repository.as_deref()),
                );
                let (text, failed) = match outcome {
                    output::ForkedCommand::Report(text) => (text, false),
                    output::ForkedCommand::Failed(text) => (text, true),
                };
                let last = (!failed && text != "Command completed").then_some(text.as_str());
                let stop = fork_dispatch_stop_hooks(rt, messages, last).await;
                let mut turn = crate::localcmd::LocalTurn::forked_command(text.clone(), failed, &submitted, &id);
                turn.query = stop.query.clone();
                if turn.query.is_some() {
                    let blocks = fork_query_blocks(&turn, &stop.query_blocks);
                    user_message = Some(prompt::user_message_blocks(None, blocks, model, include_attribution, memory_for_builder, cwd));
                }
                fork_stop = Some(stop);
                local = Some(turn);
            }
            Some(Err(message)) => local = Some(crate::localcmd::prompt_error(slash_name, slash_args, &message)),
            None => local = Some(crate::localcmd::prompt_error(slash_name, slash_args, &format!("Unknown command: {name}"))),
        }
    }
    if opts.resume_context.is_some()
        && hook_ending.is_none()
        && (local.is_none() || local.as_ref().is_some_and(|turn| turn.query.is_some()))
    {
        let mut guard = rt.session.lock().map_err(|_| anyhow!("Could not lock session transcript for resumed tool recovery"))?;
        if local.is_none() {
            if let Some(session) = guard.as_mut() {
                session.record.next_prompt_id = Some(prompt_hook.as_ref().map(|hook| hook.prompt_id.clone())
                    .unwrap_or_else(|| uuid::Uuid::new_v4().to_string()));
            }
        }
        session::materialize_resume_recovery(
            opts.resume_context.as_deref(), messages, guard.as_mut(), rt.session_persistence,
        )?;
    }
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            session.flush_fork_state()?;
        }
    }
    // `fs(Ut(…, "warning"))`: a print resume whose model could not be
    // restored records why ahead of its first prompt.
    if let Some(text) = crate::model_switch::take_resume_warning() {
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut().filter(|session| !session.recorded_prompt()) {
                session.record_system(
                    vec![("subtype", serde_json::json!("informational")), ("content", serde_json::json!(text)), ("isMeta", serde_json::json!(false))],
                    vec![("level", serde_json::json!("warning"))],
                );
            }
        }
    }
    // `fs(Ut(gE(…), "warning"))`: a print session started on another model
    // than the refused one records why ahead of its first prompt, unless the
    // resumed transcript already says so.
    if let Some(text) = crate::model::access::restricted_start_text() {
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut().filter(|session| !session.recorded_prompt()) {
                let path = config::project_dir(cwd).join(format!("{}.jsonl", session.id));
                let recorded = std::fs::read_to_string(&path).is_ok_and(|file| {
                    file.lines().filter_map(|line| serde_json::from_str::<Value>(line).ok()).any(|row| {
                        row.get("type").and_then(Value::as_str) == Some("system")
                            && row.get("subtype").and_then(Value::as_str) == Some("informational")
                            && row.get("content").and_then(Value::as_str).is_some_and(|content| content.contains(&text))
                    })
                });
                if !recorded {
                    session.record_system(
                        vec![("subtype", serde_json::json!("informational")), ("content", serde_json::json!(text)), ("isMeta", serde_json::json!(false))],
                        vec![("level", serde_json::json!("warning"))],
                    );
                }
            }
        }
    }
    let display_note = local.as_ref().and_then(|turn| turn.run.as_ref())
        .and_then(|(name, _)| localcmd::display_only_note(name, &opts.tools));
    if let Some(turn) = local.as_mut().filter(|_| !local_recorded) {
        // The command's transcript records replace the prompt's. A command
        // that then asks the model adds its meta prompt; any other one sends
        // no user turn, so the environment attachments never land either.
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                let rows = fork_stop.as_ref().map_or(&[][..], |stop| stop.rows.as_slice());
                session.record_local_command_rows(&submitted, slash_name, turn, queue_recorded, rows);
                if let Some(note) = display_note {
                    session.record_harness_meta(note);
                }
            }
        }
    }
    // A command that answers and then asks the model runs a turn of its own,
    // carrying the per-turn context but none of the startup attachments.
    if let Some(note) = display_note {
        let mut message = Message::user(note);
        message.billing_origin = api::BillingOrigin::Meta;
        messages.push(message);
    }
    let query_turn = local.as_ref().is_some_and(|turn| turn.query.is_some());
    if local.is_none() || query_turn {
        let session_context_recorded = instruction_resume.as_ref().is_some_and(|state| state.session_context_recorded);
        let attribution_recorded = instruction_resume.as_ref().is_some_and(|state| state.attribution_recorded);
        let requestless = instruction_resume.as_ref().is_some_and(|state| state.requestless);
        let had_resume_state = instruction_resume.is_some();
        let refresh = instruction_resume.take().and_then(|state| state.refresh);
        let initial_attachment = rt.session.lock().ok().and_then(|guard| {
            guard.as_ref().map(|session| !session.recorded_prompt() && !session.is_resumed())
        }).unwrap_or(false);
        let recorded_md: &[config::MemoryFile] = if had_resume_state && initial_attachment {
            refresh.as_ref().map(|item| item.files.as_slice()).unwrap_or(&[])
        } else {
            &claude_md
        };
        let limits = crate::image_input::limits_for(model);
        let mut images: Vec<image_store::InputImage> = Vec::new();
        let mut dimensions: Vec<Option<crate::image_input::Dimensions>> = Vec::new();
        let mut processed = typed_content.take();
        if let Some(transcript::InputContent::Blocks(blocks)) = processed.as_mut() {
            for block in blocks.iter_mut() {
                let api::ContentBlock::Image { source, .. } = block else { continue };
                if source.get("type").and_then(Value::as_str) != Some("base64") {
                    images.push(image_store::InputImage::Reference);
                    dimensions.push(None);
                    continue;
                }
                let data = source.get("data").and_then(Value::as_str).context("Missing base64 image data")?;
                let bytes = image_store::decode_image(data)?;
                let pasted = crate::image_input::pasted(&bytes, &limits);
                images.push(if pasted.cache { image_store::InputImage::Store(bytes) } else { image_store::InputImage::Skip });
                dimensions.push(pasted.dimensions);
                *block = serde_json::from_value(pasted.block).context("Invalid pasted image block")?;
            }
        }
        let artifacts: Vec<Option<image_store::ImageArtifact>> = if processed.is_some() && rt.session_persistence {
            let floor = rt.session.lock().map_err(|_| anyhow!("Could not lock session for image input"))?
                .as_ref().map(|session| session.record.next_image_id()).transpose()?.unwrap_or(1);
            image_store::materialize_images(&images, cwd, session_id, floor)?
        } else {
            images.iter().map(|_| None).collect()
        };
        let image_ids: Vec<u64> = artifacts.iter().flatten().map(|image| image.id).collect();
        let mut image_sources: Vec<String> = Vec::new();
        for (artifact, dimensions) in artifacts.iter().zip(dimensions.iter()) {
            let Some(path) = artifact.as_ref().and_then(|artifact| artifact.path.as_ref()) else { continue };
            let shown = path.to_str().ok_or_else(|| anyhow!("Image source path is not valid UTF-8"))?;
            image_sources.push(crate::image_input::companion(*dimensions, Some(shown))
                .ok_or_else(|| anyhow!("Missing image companion"))?);
        }
        let synthetic = queued.is_some_and(|items| {
            !items.is_empty() && items.iter().all(|item| crate::sdk_control::reader::is_synthetic(&item.uuid))
        });
        if synthetic && !query_turn && typed_skill.is_none() {
            if let Some(session) = rt.session.lock().ok().as_mut().and_then(|guard| guard.as_mut()) {
                session.mark_next_prompt_meta();
            }
        }
        if queued.and_then(|items| items.first()).is_some_and(|item| crate::sdk_control::reader::is_not_typed(&item.uuid)) {
            if let Some(session) = rt.session.lock().ok().as_mut().and_then(|guard| guard.as_mut()) {
                session.mark_next_prompt_not_typed();
            }
        }
        // A peer's message is its turn's user row (`origin: {kind: "peer"}`).
        crate::peer::headless::turn_starts(rt, queued);
        record_prompt_transcript(
            rt,
            &submitted,
            processed.as_ref(),
            &image_ids,
            &image_sources,
            &permission_mode,
            model,
            cwd,
            &sections,
            recorded_md,
            queue_recorded,
            refresh.as_ref().is_none_or(|item| item.persist && !item.changed),
            !session_context_recorded,
            !attribution_recorded,
            query_turn,
            prompt_hook.as_ref(),
            typed_skill.as_ref().map(|(command, body, allowed, notes)| (command.as_str(), body.as_str(), allowed.as_slice(), notes.as_slice())),
            file_mention_items,
            rewrite_notice.as_deref(),
        );
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                for attached in &resource_mentions {
                    session.record_attachment_blocks(attached.record(), &attached.blocks());
                }
                for attached in &mentioned_agents {
                    session.record_attachment_blocks(attached.record(), &[attached.block()]);
                }
            }
        }
        let mut input_start = None;
        if let Some(transcript::InputContent::Blocks(blocks)) = processed.take() {
            let (mut message, start) = image_companion_message(blocks, &image_sources, model, include_attribution, memory_for_builder, cwd)?;
            let mention_blocks = mention_rest.clone();
            input_start = Some(start + mention_blocks.len());
            for (offset, block) in mention_blocks.into_iter().enumerate() {
                message.insert_meta_block(lead_count + offset, block);
            }
            user_message = Some(message);
        }
        if let (Some(message), Some(refresh)) = (&mut user_message, &refresh) {
            if let crate::api::BillingOrigin::User(Some(index)) = &mut message.billing_origin {
                if *index >= lead_count { *index += 1; }
            }
            if let Some(start) = &mut input_start {
                if *start >= lead_count { *start += 1; }
            }
            let text = if refresh.changed {
                format!("{}\n", refresh.rendered)
            } else {
                refresh.rendered.clone()
            };
            message.content.insert(lead_count, crate::api::ContentBlock::text(text));
        }
        if let Some(refresh) = refresh.filter(|refresh| refresh.persist && (!initial_attachment || refresh.changed)) {
            if let Ok(mut guard) = rt.session.lock() {
                if let Some(session) = guard.as_mut() {
                    if let Err(error) = session.record_instructions(
                        &refresh.files, &refresh.removed, refresh.changed, &refresh.rendered,
                    ) {
                        crate::skills::debug_log_line(&format!("Could not record instruction refresh: {error}"));
                    }
                }
            }
        }
        if requestless && !initial_attachment {
            if let Ok(mut guard) = rt.session.lock() {
                if let Some(session) = guard.as_mut() {
                    if !session_context_recorded {
                        session.record_session_context(cwd);
                    }
                    if !attribution_recorded {
                        session.record_attribution(model, cwd);
                    }
                }
            }
        }
        if let Some(mut message) = user_message {
            if let Some(start) = &mut input_start {
                let content = message.content.split_off(*start);
                tui::fold_print_local_commands(messages, &mut message);
                *start = message.content.len();
                message.content.extend(content);
            } else {
                tui::fold_print_local_commands(messages, &mut message);
            }
            // The first mention's call stands alone as a user message ahead of the rest.
            if let Some(head) = mention_head.take() {
                messages.push(api::Message::user_plain(head));
            }
            messages.push(message);
        }
        if let Some(queued) = queued {
            if !owns_typed_content {
                for item in queued {
                    rt.journal_push_queued(item);
                }
            }
        } else {
            match prompt_hook.as_ref().and_then(|hook| hook.rewritten.as_deref()) {
                Some(text) => rt.journal_push_boundary(crate::classifier::user_entry(&format!("{}\n{text}", crate::classifier_replay::PLUGIN_REWROTE))),
                None => rt.journal_push_boundary(crate::classifier::user_entry(&submitted)),
            }
        }
        // After a `/compact` the run announces the context the compaction left
        // (`compact::NextPrompt`).
        let compacted = rt.session.lock().ok()
            .is_some_and(|guard| guard.as_ref().is_some_and(|session| session.record.compact_next_prompt.is_some()));
        if forked_review {
            prompt::append_subagent_environment(
                messages,
                &sections,
                model,
                rt.effort.lock().unwrap().as_str(),
            );
        } else if compacted {
        } else if query_turn {
            prompt::append_date(
                messages,
                &sections,
                model,
                rt.effort.lock().unwrap().as_str(),
            );
        } else {
            prompt::append_environment(
                messages,
                &sections,
                model,
                rt.effort.lock().unwrap().as_str(),
                input_start,
            );
        }
    }
    if let Some(turn) = hook_ending {
        // The hook stopped the turn: the prompt is on file, the model is
        // not asked.
        local = Some(turn);
    }

    let mut cfg = turn_print_config(cli, rt, model, format, auth)?;
    cfg.local = local;
    cfg.inventory = inventory;
    // The forked command already wrote `system:init` ahead of its progress.
    if fork_init_sent {
        cfg.print_init = false;
    }
    let mut turn_opts = (*opts).clone();
    turn_opts.prompt = Some(submitted.clone());
    if typed_skill.is_some() {
        rt.loaded_skills.lock().unwrap().push(slash_name.to_string());
        if let Some((_, _, allowed, _)) = &typed_skill {
            rt.policy.lock().unwrap().add_turn_rules(allowed, &typed_disallowed);
        }
    }
    sdk_control::turn_deny::begin_turn(rt, queued, messages, model);
    turn_opts.env_delta = fork_delta;
    if let Some(model) = typed_model.filter(|_| matches!(expansion_source, Some(source) if source != "mcp")) {
        turn_opts.model = model;
    }
    crate::skills::set_typed_turn_effort(typed_effort.filter(|_| matches!(expansion_source, Some(source) if source != "mcp")));
    // The command a timer's line ran holds its grants, deny rules, `model:`
    // and `effort:` for this turn; its stacked commands' warnings are rows.
    if let Some(fired) = scheduled_fire {
        rt.policy.lock().unwrap().add_turn_rules(&fired.allowed_tools, &fired.disallowed_tools);
        if let Some(model) = fired.model.and_then(|requested| {
            let session = rt.model.lock().unwrap().clone();
            let judges = rt.policy.lock().unwrap_or_else(|error| error.into_inner()).classifier_judges();
            crate::skills::skill_turn_model(&requested, &session, judges).map(|model| agent::resolve_model_alias(&model))
        }) {
            turn_opts.model = model;
        }
        crate::skills::set_typed_turn_effort(fired.effort);
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                for text in &fired.warnings {
                    let _ = session.record_warning(text);
                }
            }
        }
    }
    turn_opts.command_query = query_turn;
    if query_turn && messages.iter().filter(|message| message.role == "user").count() == 1 {
        if let Some(command) = cfg.local.as_ref().and_then(|turn| turn.user_lines.first()) {
            if let Some(header) = turn_opts.system.first_mut().filter(|header| header.text.contains(prompt::FINGERPRINT_MARKER)) {
                // A query command is the first user row, not local-command
                // history; its generated meta prompt does not seed billing.
                header.text = header.text.replace(prompt::FINGERPRINT_MARKER, &prompt::billing_fingerprint(command));
            }
        }
    }
    if forked_review {
        turn_opts.failed_announcements = Default::default();
        // The review runs as a fork of this session: the general-purpose
        // agent's prompt, and no scheduling or workflow launches while it
        // looks at the diff.
        if let Some(body) = turn_opts.system.last_mut() {
            body.text = agent::forked_review_prompt(cwd, model);
        }
        if let Some(header) = turn_opts.system.first_mut() {
            if header.text.contains(prompt::FINGERPRINT_MARKER) {
                // The fork builds its request before adopting the inherited
                // messages, so its fingerprint sees no user text of its own.
                header.text = header
                    .text
                    .replace(prompt::FINGERPRINT_MARKER, &prompt::billing_fingerprint(""));
            }
        }
        turn_opts.tools.retain(|tool| {
            !matches!(tool.name.as_str(), "ScheduleWakeup" | "Workflow")
        });
    }
    let outcome = {
        let _turn = print_interrupt::begin(rt);
        output::run(rt.clone(), turn_opts, messages.clone(), cfg.clone()).await
    };
    // Rules a skill brought for the turn (typed, or launched by the Skill tool) go.
    rt.policy.lock().unwrap().drop_turn_rules();
    let outcome = outcome?;
    *messages = outcome.messages;
    let exit_code = outcome.exit_code;
    let last_usage = outcome.last_usage;
    let mut held: Vec<serde_json::Value> = outcome.held_result.into_iter().collect();
    // A notification that was already queued when the turn's final answer
    // arrived is answered after this turn's `result` line, not before it.
    if rt
        .notification_before_final
        .swap(false, std::sync::atomic::Ordering::SeqCst)
    {
        if cfg.format != OutputFormat::Json {
            emit_held(&rt, &mut held, cfg.format)?;
        }
    }
    let (exit_code, last_usage) = notification_turns(rt, opts, messages, &cfg, &mut held, exit_code, last_usage).await?;
    crate::peer::idle::set_last_turn_text(crate::peer::idle::last_turn_text(messages));
    if format == OutputFormat::StreamJson {
        if session_state::enabled() && cfg.input_open(rt) {
            let held_rt = rt.clone();
            session_state::idle_after_turn(move || session_state::background_work(&held_rt), session_state::idle);
        } else {
            session_state::idle();
        }
    } else {
        crate::peer::idle::note_status(true, false);
    }
    // `--prompt-suggestions`: once the result is out, the suggestion for the
    // next prompt follows as its own line.
    // No suggestion request is made once spend is past `--max-budget-usd`.
    if (cli.prompt_suggestions.as_deref().is_some_and(|value| matches!(value, "true" | "1" | "yes" | "on")) || sdk_control::initialize::prompt_suggestions()) && exit_code == 0 && format == OutputFormat::StreamJson
        && prompt_suggestion::print_enabled()
        && !sdk_control::queries::prompt_suggestions_paused()
        && !output::over_budget(rt, cli.max_budget_usd)
        && agent::prompt_suggestion_skip(messages, &last_usage).is_none()
    {
        let suggestion_scope = rt.api.request_scope()?;
        if let Some(suggestion) = agent::prompt_suggestion(rt, opts, messages, &suggestion_scope).await {
            output::emit(&serde_json::json!({
                "type": "prompt_suggestion",
                "suggestion": suggestion,
                "uuid": uuid::Uuid::new_v4().to_string(),
                "session_id": suggestion_scope.session_id(),
            }))?;
        }
    }
    if exit_code == 0 && !output::over_budget(rt, cli.max_budget_usd) {
        let scope = rt.api.request_scope()?;
        memory_extract::after_turn(rt.clone(), opts.clone(), messages.clone(), scope).await;
        memory_hosted::drain().await;
    }
    if let Some(limit) = cli.max_budget_usd {
        if *rt.total_cost.lock().unwrap() > limit {
            return Ok(1);
        }
    }
    Ok(exit_code)
}

fn notification_message(companion: Option<String>, wrapped: String) -> Message {
    let Some(mut line) = companion else { return Message::user(wrapped) };
    line.push('\n');
    Message::user_blocks(vec![api::ContentBlock::text(line), api::ContentBlock::text(wrapped)])
}

#[test]
fn notification_provenance_precedes_the_report_as_a_separate_block() {
    let line = "<system-reminder>\n<tools-used-before-summary>Bash</tools-used-before-summary>\n</system-reminder>";
    let report = tools::monitor::wrap_notification("<task-notification>done</task-notification>");
    let message = notification_message(Some(line.into()), report.clone());
    let blocks = serde_json::to_value(message.content).unwrap();
    assert_eq!(blocks[0]["text"], format!("{line}\n"));
    assert_eq!(blocks[1]["text"], report);
    assert_eq!(notification_message(None, report).content.len(), 1);
}

fn emit_held(rt: &Arc<Runtime>, held: &mut Vec<serde_json::Value>, format: OutputFormat) -> anyhow::Result<()> {
    for mut event in held.drain(..) {
        output::finalize_result(rt, &mut event);
        output::emit_result_flushed(rt, &event, format)?;
    }
    Ok(())
}

fn turn_print_config(
    cli: &Cli,
    rt: &Arc<Runtime>,
    model: &str,
    format: OutputFormat,
    auth: &str,
) -> Result<PrintConfig> {
    let tools_arg = if cli.tools.is_empty() {
        None
    } else {
        Some(cli.tools.join(","))
    };
    let mut announced_tools = {
        let policy = rt.policy.lock().map_err(|_| anyhow::anyhow!("permission policy lock poisoned"))?;
        let mut names = announced_tool_names(policy.announced_catalog(model), tools_arg.as_deref(), &policy);
        extend_with_allowed(&mut names, &cli.allowed_tools, model);
        names
    };
    if cli.bare {
        announced_tools.retain(|name| tools::bare_builtin(name));
    }
    // A tool the conversation already declared stays in its pool after a
    // settings change denies it (the declared-tools latch); `system:init`
    // keeps naming it beside the tools the change brought in.
    let declared = rt.session.lock().ok().and_then(|guard| {
        guard.as_ref().and_then(|session| session.record.declared_tools().map(<[String]>::to_vec))
    });
    if let Some(declared) = declared {
        keep_declared(&mut announced_tools, &rt.enabled_tools, &declared);
    }
    if cli.json_schema.is_some() || sdk_control::initialize::json_schema().is_some() {
        announce_structured_output(&mut announced_tools);
    }
    Ok(PrintConfig {
        format,
        include_partial: cli.include_partial_messages || env_registry::env_bool("CLAUDE_CODE_INCLUDE_PARTIAL_MESSAGES"),
        verbose: cli.verbose || cli.sdk_url.is_some(),
        include_hook_events: cli.include_hook_events,
        max_budget_usd: cli.max_budget_usd,
        max_turns: resolved_max_turns(cli.max_turns, std::env::var("CLAUDE_CODE_MAX_TURNS").ok().as_deref()).ok().flatten(),
        session_id: rt.current_conversation_id()?,
        model: model.to_string(),
        // `system:init` names the session's model, and the directory the session
        // is in now (`set_cwd` moves it between turns).
        init_model: Some(rt.model.lock().unwrap().clone()),
        cwd: rt.cwd(),
        additional_dirs: rt.additional_dirs.clone(),
        permission_mode: rt.policy.lock().unwrap().mode.as_str().to_string(),
        auth_source: auth.to_string(),
        mcp_servers: mcp::init_servers(),
        print_init: true,
                bare: cli.bare,
        announced_tools,
        // The notification turns that follow a launch would otherwise see
        // this turn's `result` line ahead of their own `system:init`.
        hold_result: true,
        stream_input: output::stream_reader(),
        origin: None,
        output_style: output_style_name(&rt.cwd()),
        local: None,
        inventory: None,
        disable_slash_commands: rt.disable_slash_commands,
    })
}

fn keep_declared(announced: &mut Vec<String>, startup: &[String], declared: &[String]) {
    for name in startup {
        let wire = if name == "Task" { "Agent" } else { name.as_str() };
        if announced.contains(name) || !declared.iter().any(|known| known == wire || known == name) {
            continue;
        }
        let at = if name == "Task" {
            0
        } else {
            announced.iter().enumerate()
                .skip(usize::from(announced.first().is_some_and(|first| first == "Task")))
                .find(|(_, existing)| existing.as_str() > name.as_str())
                .map_or(announced.len(), |(index, _)| index)
        };
        announced.insert(at, name.clone());
    }
}

fn announce_structured_output(names: &mut Vec<String>) {
    const NAME: &str = "StructuredOutput";
    if names.iter().any(|name| name == NAME) {
        return;
    }
    let at = names.iter().enumerate().skip(1)
        .find(|(_, name)| name.as_str() > NAME)
        .map_or(names.len(), |(index, _)| index);
    names.insert(at, NAME.to_string());
}

#[allow(clippy::too_many_arguments)]
async fn notification_turns(
    rt: &Arc<Runtime>,
    opts: &agent::RunOptions,
    messages: &mut Vec<Message>,
    cfg: &PrintConfig,
    held: &mut Vec<serde_json::Value>,
    mut exit_code: i32,
    mut last_usage: crate::api::Usage,
) -> Result<(i32, crate::api::Usage)> {
    let mut idle_since = std::time::Instant::now();
    let mut swept = false;
    let mut announced_work: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut halted = false;
    let mut host = HostWatch::new(cfg.stream_input);
    let mut team_shutdown_sent = false;
    loop {
        // The model ended the conversation: nothing more is asked of it.
        if crate::compact::ended::is_ended() {
            exit_code = 1;
            break;
        }
        // Spend past `--max-budget-usd` (tasks' included) asks the model
        // nothing more: background work is stopped now, the result still held
        // reports the exceeded budget, and the run ends with exit code 1. A
        // stream-json session leaves the rest to its teardown; a one-shot run
        // waits for the stopped tasks to end, answering none.
        if !halted && output::over_budget(rt, cfg.max_budget_usd) {
            output::halt_for_budget(rt, cfg.max_budget_usd);
            for event in held.iter_mut() {
                output::mark_budget_exceeded(event);
            }
            exit_code = 1;
            if cfg.stream_input {
                break;
            }
            halted = true;
        }
        if !halted && !rt.has_pending_notification() {
            if let Some(text) = teams::print_shutdown_prompt(cfg.input_open(rt), &mut team_shutdown_sent) {
                rt.push_notification(text.to_string(), serde_json::json!({"kind":"harness"}));
            }
        }
        if !rt.has_pending_notification() {
            if cfg.input_open(rt) {
                break;
            }
            wait_for_tasks(rt, cfg, print_wait_ceiling(), idle_since, halted, &mut swept, &mut host, &mut announced_work).await;
            if !halted && output::over_budget(rt, cfg.max_budget_usd) {
                continue;
            }
            if !rt.has_pending_notification() {
                break;
            }
        }
        if !halted && !rt.notification_turn_ready() {
            break;
        }
        let Some(pending_notification) = rt.next_notification() else { break };
        if swept || halted || host.given_up() {
            pending_notification.discard();
            continue;
        }
        // A task that finishes after the turn ended is answered in its own
        // turn, which the closed turn's `result` line precedes.
        if cfg.format != OutputFormat::Json {
            emit_held(rt, held, cfg.format)?;
        }
        // Close the previous turn's write batch before recording the notice.
        // There may be no held result to flush it (notably in text mode).
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut().filter(|s| s.needs_state_save()) {
                session.flush_queue();
            }
        }
        let (notice_tx, mut notice_rx) = tokio::sync::mpsc::unbounded_channel();
        let review = pending_notification.review(&notice_tx);
        tokio::pin!(review);
        let notes = loop {
            tokio::select! {
                notes = &mut review => break notes,
                Some(event) = notice_rx.recv() => {
                    if let agent::AgentEvent::AutoModeNotice { reply, .. } = event {
                        let _ = reply.send(());
                    }
                }
            }
        };
        let mut notes = notes.into_iter();
        let Some(note) = notes.next() else { continue };
        // JSON has one answer, but superseded turns still consume their
        // result index and settle their usage before the next request.
        if cfg.format == OutputFormat::Json {
            for mut event in held.drain(..) {
                output::finalize_result(rt, &mut event);
            }
        }
        let note = rt.commit_notification(note);
        let permission_mode = rt.policy.lock().unwrap().mode.as_str().to_string();
        let wrapped = if note.origin["kind"] == "harness" {
            note.text.clone()
        } else {
            crate::tools::monitor::notification_turn_text(&note.text, &note.origin)
        };
        // An observer's report is recorded as the model reads it.
        let recorded = if note.origin.get("kind").and_then(serde_json::Value::as_str) == Some("observer") { wrapped.clone() } else { note.text.clone() };
        let polled = crate::code_mode::bridge::is_poll_event(&note);
        let mut blocks = Vec::new();
        if let Ok(mut guard) = rt.session.lock() {
            if let Some(session) = guard.as_mut() {
                if polled {
                    blocks = crate::code_mode::bridge::open_turn(rt, session, std::slice::from_ref(&note));
                } else {
                    session.record_dequeue();
                    if let Some(line) = &note.companion {
                        session.record_companion_user(line, None);
                    }
                    session.record_notification_user(&recorded, &note.origin, &permission_mode, &note.arrived);
                }
            }
        }
        if polled {
            messages.push(Message::user_blocks(blocks.into_iter().map(api::ContentBlock::text).collect()));
        } else {
            let mut message = notification_message(note.companion, wrapped);
            for additional in notes {
                let additional = rt.commit_notification(additional);
                if let Ok(mut guard) = rt.session.lock() {
                    if let Some(session) = guard.as_mut() {
                        session.record_dequeue();
                        session.record_notification_user(&additional.text, &additional.origin, &permission_mode, &additional.arrived);
                    }
                }
                let text = tools::monitor::notification_turn_text(&additional.text, &additional.origin);
                agent::nudge(std::slice::from_mut(&mut message), text);
            }
            if cfg.format == OutputFormat::Text && note.later && note.origin["producer"] == "session-task"
                && messages.last().is_some_and(|last| last.content.iter().any(|block| matches!(block, api::ContentBlock::Text { text, .. } if !text.is_empty())))
            {
                println!();
            }
            messages.push(message);
        }
        if !rt.bare && !crate::config::attachments_disabled() {
            if let Some(companion) = turn_reminders::turn_companion(rt, &messages[..messages.len() - 1], false) {
                messages.push(Message::user_plain(companion));
            }
        }
        let mut next = opts.clone();
        next.prompt = None;
        let mut next_cfg = cfg.clone();
        next_cfg.print_init = true;
        next_cfg.origin = Some(if polled { serde_json::json!({"kind": "task-notification", "producer": "session-task"}) } else { note.origin.clone() });
        output::flush_task_events(rt, &next_cfg);
        // A notification opens no prompt of its own: the last prompt's denied
        // tools hold again (`keepsDisallowedTools`).
        sdk_control::turn_deny::begin_turn(rt, None, messages, &next.model);
        sdk_control::reader::begin_turn(None);
        // Held auto-mode denials survive a session-task notification turn.
        agent::note_notification_turn(&note.origin);
        let outcome = {
            let _turn = print_interrupt::begin(rt);
            output::run(rt.clone(), next, messages.clone(), next_cfg).await
        };
        let outcome = outcome?;
        *messages = outcome.messages;
        exit_code = outcome.exit_code;
        last_usage = outcome.last_usage;
        held.extend(outcome.held_result);
        if rt
            .notification_before_final
            .swap(false, std::sync::atomic::Ordering::SeqCst)
        {
            if cfg.format != OutputFormat::Json {
                emit_held(rt, held, cfg.format)?;
            }
        }
        if exit_code != 0 {
            break;
        }
        idle_since = std::time::Instant::now();
    }
    output::flush_task_events(rt, cfg);
    emit_held(rt, held, cfg.format)?;
    if crate::tools::git_operation::settle_lookups().await {
        output::flush_task_events(rt, cfg);
    }
    Ok((exit_code, last_usage))
}

#[allow(clippy::too_many_arguments)]
async fn wait_for_tasks(
    rt: &Arc<Runtime>,
    cfg: &PrintConfig,
    ceiling: Option<std::time::Duration>,
    idle_since: std::time::Instant,
    halted: bool,
    swept: &mut bool,
    host: &mut HostWatch,
    announced_work: &mut std::collections::HashSet<String>,
) {
    while !rt.has_pending_notification() && (rt.running_tasks().iter().any(|task| !crate::tools::artifact_watch::ambient(&task.task_id) && !crate::mcp::background::parked(&task.task_id)) || rt.observers.busy()) && (halted || !output::over_budget(rt, cfg.max_budget_usd)) {
        if !*swept && ceiling.is_some_and(|ceiling| idle_since.elapsed() >= ceiling) {
            stop_background_tasks(rt);
            *swept = true;
        }
        if !*swept && host.gone_long_enough(rt) {
            stop_background_tasks_for_gone_host(rt);
            *swept = true;
        }
        if idle_since.elapsed() >= LONG_WAIT_NOTICE_AFTER {
            announce_long_wait(rt, cfg.format, announced_work);
        }
        host.probe();
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

#[allow(clippy::too_many_arguments)]
async fn print_notifications(
    cli: &Cli,
    rt: &Arc<Runtime>,
    opts: &agent::RunOptions,
    messages: &mut Vec<Message>,
    model: &str,
    format: OutputFormat,
    auth: &str,
) -> Result<i32> {
    crate::api::mark_turn_start();
    let cfg = turn_print_config(cli, rt, model, format, auth)?;
    let (exit_code, _) = notification_turns(rt, opts, messages, &cfg, &mut Vec::new(), 0, crate::api::Usage::default()).await?;
    if let Some(limit) = cli.max_budget_usd {
        if *rt.total_cost.lock().unwrap() > limit {
            return Ok(1);
        }
    }
    Ok(exit_code)
}

async fn notification_pending(rt: &Runtime, budget_limit: Option<f64>) {
    while !rt.notification_turn_ready() && !output::over_budget(rt, budget_limit) {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
}

fn print_wait_ceiling() -> Option<std::time::Duration> {
    let ms = crate::env_registry::env_int("CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS").unwrap_or(600_000);
    (ms > 0).then(|| std::time::Duration::from_millis(ms as u64))
}

fn ceiling_text(ms: u128) -> String {
    if ms < 60_000 {
        return format!("{}s", ms / 1000);
    }
    let (mut days, mut hours, mut minutes) = (ms / 86_400_000, ms % 86_400_000 / 3_600_000, ms % 3_600_000 / 60_000);
    let mut seconds = (ms % 60_000 + 500) / 1000;
    if seconds == 60 {
        seconds = 0;
        minutes += 1;
    }
    if minutes == 60 {
        minutes = 0;
        hours += 1;
    }
    if hours == 24 {
        hours = 0;
        days += 1;
    }
    match (days, hours, minutes, seconds) {
        (d, 0, 0, _) if d > 0 => format!("{d}d"),
        (d, h, 0, _) if d > 0 => format!("{d}d {h}h"),
        (d, h, m, _) if d > 0 => format!("{d}d {h}h {m}m"),
        (_, h, 0, 0) if h > 0 => format!("{h}h"),
        (_, h, m, 0) if h > 0 => format!("{h}h {m}m"),
        (_, h, m, s) if h > 0 => format!("{h}h {m}m {s}s"),
        (_, _, m, 0) => format!("{m}m"),
        (_, _, m, s) => format!("{m}m {s}s"),
    }
}

fn background_task_label(task_type: &str, task_id: &str, description: &str) -> String {
    let kind = match task_type {
        "local_bash" if crate::tools::bash::background_started(task_id).is_none() => "monitor",
        "local_bash" => "shell",
        "local_agent" => "subagent",
        "local_workflow" => "workflow",
        "monitor_ws" => "monitor",
        "remote_agent" => "cloud session",
        other => other,
    };
    let description: String = description.split_whitespace().collect::<Vec<_>>().join(" ");
    let description = if description.chars().count() > 60 {
        format!("{}\u{2026}", description.chars().take(59).collect::<String>())
    } else {
        description
    };
    if description.is_empty() { kind.to_string() } else { format!("{kind} \"{description}\"") }
}

fn stop_background_tasks(rt: &Arc<Runtime>) {
    let tasks = rt.running_tasks();
    let listed: Vec<String> = tasks.iter().map(|task| background_task_label(&task.task_type, &task.task_id, &task.description)).collect();
    let ceiling = print_wait_ceiling().map_or(0, |ceiling| ceiling.as_millis());
    eprintln!(
        "Background tasks still running {} after the last turn ({}); stopping them. Set CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=0 to wait indefinitely.",
        ceiling_text(ceiling),
        listed.join(", ")
    );
    output::request_task_stops(rt, &tasks);
}

const HOST_GONE_GRACE: std::time::Duration = std::time::Duration::from_millis(5000);
const HOST_PROBE_EVERY: std::time::Duration = std::time::Duration::from_secs(30);

struct HostWatch {
    watching: bool,
    probing: bool,
    last_probe: std::time::Instant,
    given_up_at: Option<std::time::Instant>,
    running_when_gone: Option<std::collections::HashSet<String>>,
}

impl HostWatch {
    fn new(stream_input: bool) -> Self {
        let attended = stream_input && crate::bridge::worker::active().is_none();
        let watching = attended && print_wait_ceiling().is_some() && crate::flags::on("tengu_lonely_heron");
        Self {
            watching,
            probing: watching && !crate::env_registry::env_bool("CLAUDE_CODE_REMOTE"),
            last_probe: std::time::Instant::now(),
            given_up_at: None,
            running_when_gone: None,
        }
    }

    fn probe(&mut self) {
        if self.probing && self.last_probe.elapsed() >= HOST_PROBE_EVERY {
            self.last_probe = std::time::Instant::now();
            let _ = output::emit(&serde_json::json!({"type": "keep_alive"}));
        }
    }

    fn given_up(&self) -> bool {
        self.given_up_at.is_some()
    }

    fn gone_long_enough(&mut self, rt: &Runtime) -> bool {
        if !self.watching || output::reader_gone_at().is_none() {
            return false;
        }
        let tasks = rt.running_tasks();
        let before = self.running_when_gone.get_or_insert_with(|| tasks.iter().map(|task| task.task_id.clone()).collect());
        let holds = tasks.iter().any(|task| {
            let monitor = matches!(task.task_type.as_str(), "monitor_ws" | "monitor_mcp")
                || task.task_type == "local_bash" && crate::tools::bash::background_started(&task.task_id).is_none();
            matches!(task.task_type.as_str(), "local_agent" | "local_workflow") || !monitor && !before.contains(&task.task_id)
        });
        if holds {
            return false;
        }
        let given_up_at = *self.given_up_at.get_or_insert_with(|| {
            crate::skills::debug_log_line("The host is gone: no longer waiting to wake the model");
            std::time::Instant::now()
        });
        given_up_at.elapsed() >= HOST_GONE_GRACE
    }
}

fn stop_background_tasks_for_gone_host(rt: &Arc<Runtime>) {
    let tasks = rt.running_tasks();
    let listed: Vec<String> = tasks.iter().map(|task| background_task_label(&task.task_type, &task.task_id, &task.description)).collect();
    eprintln!(
        "Nothing reads the output any more; stopping background tasks ({}). Set CLAUDE_CODE_PRINT_BG_WAIT_CEILING_MS=0 to wait indefinitely.",
        listed.join(", ")
    );
    output::request_task_stops(rt, &tasks);
}

const LONG_WAIT_NOTICE_AFTER: std::time::Duration = std::time::Duration::from_millis(5000);

fn announce_long_wait(rt: &Arc<Runtime>, format: OutputFormat, announced: &mut std::collections::HashSet<String>) {
    let tasks = rt.running_tasks();
    if tasks.iter().all(|task| announced.contains(&task.task_id)) {
        return;
    }
    announced.extend(tasks.iter().map(|task| task.task_id.clone()));
    let listed: Vec<String> = tasks.iter().map(|task| background_task_label(&task.task_type, &task.task_id, &task.description)).collect();
    let named = if listed.is_empty() { String::new() } else { format!(" ({})", listed.join(", ")) };
    let on_stderr = std::io::stderr().is_terminal()
        && !(matches!(format, OutputFormat::Json | OutputFormat::StreamJson) && std::io::stdout().is_terminal());
    if on_stderr {
        eprint!("\nWaiting for background work to finish{named}. Press Ctrl+C to exit now.\n");
    } else {
        crate::skills::debug_log_line("Waiting for background work to finish");
    }
}

async fn end_stream_session(rt: &Arc<Runtime>, budget_limit: Option<f64>) {
    if output::over_budget(rt, budget_limit) {
        output::halt_for_budget(rt, budget_limit);
    }
    let tasks = rt.running_tasks();
    if !tasks.is_empty() {
        output::request_task_stops(rt, &tasks);
        let deadline = std::time::Instant::now() + crate::workflow::STOP_WAIT;
        while !rt.running_tasks().is_empty() && std::time::Instant::now() < deadline {
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
    }
    // Only notifications already waiting are taken, so the pop never blocks
    // on a task that is still running.
    while rt.has_pending_notification() {
        match rt.next_notification() {
            Some(pending) => pending.discard(),
            None => break,
        }
    }
    output::settle_forwarded_events().await;
    for event in rt.take_task_events() {
        let _ = output::emit(&event);
    }
}

fn record_cost_state(rt: &Arc<Runtime>) {
    let total = *rt.total_cost.lock().unwrap();
    // The cost-state record reports the whole session, subagent requests
    // included, so it takes the shared tally rather than the main thread's.
    let usage = rt.session_usage.lock().map(|u| u.clone()).unwrap_or_default();
    if let Ok(mut guard) = rt.session.lock() {
        if let Some(session) = guard.as_mut() {
            session.record.model_usage = usage;
            session.record_cost_state(total);
        }
    }
}

fn record_plan_mode(session: &mut session::Session, sections: &prompt::EnvSections, text: &str) {
    session.record_attachment(
        serde_json::json!({
            "type": "plan_mode",
            "reminderType": "full",
            "isSubAgent": false,
            "planFilePath": sections
                .plan_path
                .as_ref()
                .map(|path| path.to_string_lossy().replace('\\', "/"))
                .unwrap_or_default(),
            "planExists": sections
                .plan_path
                .as_ref()
                .map(|path| path.exists())
                .unwrap_or(false),
        }),
        Some(text),
        "system",
        false,
    );
}

pub(crate) struct PromptHook {
    pub(crate) run: hooks::HookRun,
    uuid: String,
    pub(crate) prompt_id: String,
    pub(crate) ending: Option<(serde_json::Value, bool)>,
    pub(crate) rewritten: Option<String>,
}

impl PromptHook {
    fn ending(&self, _prompt: &str) -> Option<(crate::localcmd::LocalTurn, bool)> {
        let (event, kept) = self.ending.as_ref()?;
        let text = event.get("content").and_then(serde_json::Value::as_str).unwrap_or_default();
        Some((crate::localcmd::LocalTurn::hook_ending(text, event.clone()), *kept))
    }
}

pub(crate) async fn run_prompt_hook(rt: &Arc<Runtime>, prompt: &str, session_id: &str) -> PromptHook {
    prompt_hook_for(rt, prompt, session_id, None, Vec::new()).await
}

pub(crate) async fn run_prompt_hook_with_media(rt: &Arc<Runtime>, prompt: &str, session_id: &str, media: Vec<crate::mods::media::Item>) -> PromptHook {
    prompt_hook_for(rt, prompt, session_id, None, media).await
}

fn prompt_media(content: Option<&transcript::InputContent>, model: &str) -> Vec<crate::mods::media::Item> {
    let Some(transcript::InputContent::Blocks(blocks)) = content else { return Vec::new() };
    let limits = crate::image_input::limits_for(model);
    blocks.iter().filter_map(|block| serde_json::to_value(block).ok()).filter_map(|block| crate::mods::media::Item::from_block(&block, limits)).collect()
}

async fn prompt_hook_for(rt: &Arc<Runtime>, prompt: &str, session_id: &str, command: Option<serde_json::Value>, media: Vec<crate::mods::media::Item>) -> PromptHook {
    let uuid = uuid::Uuid::new_v4().to_string();
    let prompt_id = uuid::Uuid::new_v4().to_string();
    let classic = |text: &str| {
        let payload = agent::hook_payload(rt, "UserPromptSubmit", Some(&prompt_id), None, vec![("prompt", serde_json::json!(text))]);
        async move {
            let turn = hook_kinds::HookTurn { rt, agent_id: None, messages: &[] };
            rt.hooks.run_event_in(HookEvent::UserPromptSubmit, None, &uuid::Uuid::new_v4().to_string(), &payload, Some(&turn)).await
        }
    };
    let mut rewritten = None;
    let mut dropped = None;
    let session = crate::mods::Session::of(rt, session_id);
    let origin = crate::mods::prompts::origin_for(prompt);
    let (attachments, _held) = crate::mods::media::hold(media);
    let submitted = crate::mods::Prompt { text: prompt.to_string(), wait: false, origin, command, attachments };
    let mods = if crate::mods::declared() {
        crate::mods::submit(&session, &submitted, |text| classic(&text), |run: &hooks::HookRun| run.blocking.clone()).await
    } else {
        None
    };
    let (run, checked) = match mods {
        Some(made) => {
            let mut run = made.run.unwrap_or_default();
            run.attachments.extend(prompt_submit_context(&made.context));
            rewritten = made.rewritten;
            dropped = made.dropped.map(|(text, kind, reason)| (text, kind, reason.unwrap_or_default()));
            (run, made.checked)
        }
        None => (classic(prompt).await, prompt.to_string()),
    };
    let outcome = if let Some((text, kind, reason)) = dropped {
        Some((text, kind, false, reason))
    } else if let Some(blocking) = &run.blocking {
        let original = if checked == prompt { format!("\n\nOriginal prompt: {prompt}") } else { String::new() };
        Some((
            format!("UserPromptSubmit operation blocked by hook:\n{blocking}{original}"),
            "blocked_by_hook",
            false,
            run.blocking_reason.clone().unwrap_or_default(),
        ))
    } else if run.prevent_continuation {
        let reason = run.stop_reason.clone().unwrap_or_default();
        let text = if reason.is_empty() { "Operation stopped by hook".to_string() } else { format!("Operation stopped by hook: {reason}") };
        Some((text, "stopped_by_hook", true, reason))
    } else {
        None
    };
    let ending = outcome.map(|(text, kind, kept, reason)| {
        (
            serde_json::json!({
                "type": "system",
                "subtype": "informational",
                "content": text,
                "level": "warning",
                "prevent_continuation": true,
                "prompt_submit_outcome": {"kind": kind, "prompt_kept": kept, "reason": reason},
                "uuid": uuid::Uuid::new_v4().to_string(),
                "session_id": session_id,
            }),
            kept,
        )
    });
    PromptHook { run, uuid, prompt_id, ending, rewritten }
}

struct ForkStopHooks {
    query: Option<String>,
    query_blocks: Vec<String>,
    rows: Vec<session::TurnRow>,
}

fn fork_query_blocks(turn: &crate::localcmd::LocalTurn, query_blocks: &[String]) -> Vec<String> {
    let mut blocks: Vec<String> = turn.user_lines.iter().map(|line| format!("{line}\n")).collect();
    blocks.push(format!("<{0}>{1}</{0}>\n", turn.stream.tag(), turn.record_text));
    blocks.extend(query_blocks.iter().cloned());
    blocks
}

#[cfg(test)]
mod fork_query_block_tests {
    #[test]
    fn a_forked_commands_stop_hook_rows_reach_the_model_each_as_its_own_block() {
        let turn = crate::localcmd::LocalTurn::forked_command("Fixed it".into(), false, "/triage now", "custom");
        let rows = ["Stop hook feedback:\nfirst".to_string(), "Stop hook feedback:\nsecond".to_string(), "<system-reminder>\nnote\n</system-reminder>".to_string()];
        let blocks = super::fork_query_blocks(&turn, &rows);
        assert_eq!(blocks.len(), turn.user_lines.len() + 1 + rows.len());
        assert_eq!(&blocks[blocks.len() - 3..], &rows);
        assert!(blocks[turn.user_lines.len()].contains("Fixed it"));
    }
}

fn prompt_submit_context(context: &[String]) -> Option<hooks::HookAttachment> {
    (!context.is_empty()).then(|| hooks::HookAttachment {
        attachment: serde_json::json!({
            "type": "hook_additional_context",
            "content": context,
            "hookName": "prompt.submit",
            "toolUseID": format!("hook-{}", uuid::Uuid::new_v4()),
            "hookEvent": "UserPromptSubmit",
        }),
        rendered: Some(format!("prompt.submit hook additional context: {}", context.join("\n"))),
    })
}

#[cfg(test)]
mod prompt_submit_context_tests {
    #[test]
    fn what_a_mod_attaches_at_prompt_submit_stays_in_the_users_turn() {
        assert!(super::prompt_submit_context(&[]).is_none());
        let attached = super::prompt_submit_context(&["first".to_string(), "second".to_string()]).unwrap();
        assert_eq!(attached.attachment["type"], "hook_additional_context");
        assert_eq!(attached.attachment["hookName"], "prompt.submit");
        assert_eq!(attached.attachment["hookEvent"], "UserPromptSubmit");
        assert_eq!(attached.attachment["content"], serde_json::json!(["first", "second"]));
        assert!(attached.attachment.get("level").is_none() && attached.attachment["type"] != "system");
        assert_eq!(attached.rendered.as_deref(), Some("prompt.submit hook additional context: first\nsecond"));
    }
}

async fn fork_dispatch_stop_hooks(rt: &Arc<Runtime>, messages: &[Message], last: Option<&str>) -> ForkStopHooks {
    let mut stop = ForkStopHooks { query: None, query_blocks: Vec::new(), rows: Vec::new() };
    if !rt.hooks.has(HookEvent::Stop) {
        return stop;
    }
    let effort = rt.effort.lock().ok().map(|level| level.clone()).filter(|level| !level.is_empty());
    let mut fields = vec![("stop_hook_active", json!(false))];
    if let Some(text) = last.map(str::trim).filter(|text| !text.is_empty()) {
        fields.push(("last_assistant_message", json!(text)));
    }
    fields.push(("background_tasks", agent::stop_hook_background_tasks(rt)));
    fields.push(("session_crons", agent::stop_hook_session_crons(rt)));
    let payload = agent::hook_payload(rt, "Stop", None, effort.as_deref(), fields);
    let turn = hook_kinds::HookTurn { rt, agent_id: None, messages };
    let run = rt.hooks.run_event_in(HookEvent::Stop, None, &uuid::Uuid::new_v4().to_string(), &payload, Some(&turn)).await;
    let kind = |item: &&hooks::HookAttachment, wanted: &str| item.attachment.get("type").and_then(Value::as_str) == Some(wanted);
    let feedback: Vec<String> = run.blockings.iter().map(|(text, _)| agent::stop_hook_feedback(text)).collect();
    let contexts: Vec<&hooks::HookAttachment> = run.attachments.iter().filter(|item| kind(item, "hook_additional_context")).collect();
    let mut parts = feedback.clone();
    parts.extend(contexts.iter().filter_map(|item| item.rendered.clone()));
    stop.query = (!parts.is_empty()).then(|| parts.join("\n\n"));
    stop.query_blocks = parts;
    stop.rows.extend(run.attachments.iter().filter(|item| kind(item, "hook_system_message")).cloned().map(session::TurnRow::Attachment));
    for (blocking, text) in run.blockings.iter().zip(feedback) {
        let from_goal = run.verdicts.iter().any(|verdict| verdict.from_session && verdict.blocking.as_deref() == Some(blocking.0.as_str()));
        stop.rows.push(session::TurnRow::HookFeedback { text, row_source: if from_goal { "harness" } else { "hook" } });
    }
    stop.rows.extend(contexts.into_iter().cloned().map(session::TurnRow::Attachment));
    let failed: Vec<&str> = run.failed_indexes.iter().filter_map(|index| run.errors.get(*index)).map(String::as_str).collect();
    if !failed.is_empty() {
        stop.rows.push(session::TurnRow::Warning(format!("Stop hook error: {}", failed.join("; "))));
    }
    stop
}

pub(crate) async fn run_expansion_hook(rt: &Arc<Runtime>, name: &str, args: &str, source: &str, prompt_id: Option<&str>) -> Option<PromptHook> {
    if !rt.hooks.has(HookEvent::UserPromptExpansion) {
        return None;
    }
    let uuid = uuid::Uuid::new_v4().to_string();
    let prompt_id = prompt_id.map_or_else(|| uuid::Uuid::new_v4().to_string(), str::to_string);
    let typed = if args.is_empty() { format!("/{name}") } else { format!("/{name} {args}") };
    let payload = agent::hook_payload(rt, "UserPromptExpansion", Some(&prompt_id), None, vec![
        ("expansion_type", json!(if source == "mcp" { "mcp_prompt" } else { "slash_command" })),
        ("command_name", json!(name)),
        ("command_args", json!(args)),
        ("command_source", json!(source)),
        ("prompt", json!(typed)),
    ]);
    let turn = hook_kinds::HookTurn { rt, agent_id: None, messages: &[] };
    let run = rt.hooks
        .run_event_in(HookEvent::UserPromptExpansion, None, &uuid::Uuid::new_v4().to_string(), &payload, Some(&turn))
        .await;
    let ending = if let Some(blocking) = &run.blocking {
        let text = format!("UserPromptExpansion operation blocked by hook:\n{blocking}");
        Some((if run.suppress_original_prompt { text } else { format!("{text}\n\nOriginal prompt: {typed}") }, false))
    } else if run.prevent_continuation {
        Some((match run.stop_reason.as_deref().filter(|reason| !reason.is_empty()) {
            Some(reason) => format!("Operation stopped by hook: {reason}"),
            None => "Operation stopped by hook".to_string(),
        }, true))
    } else {
        None
    };
    let session_id = rt.current_conversation_id().unwrap_or_default();
    let ending = ending.map(|(text, stopped)| (
        json!({
            "type": "system",
            "subtype": "informational",
            "content": text,
            "level": "warning",
            "prevent_continuation": true,
            "uuid": uuid::Uuid::new_v4().to_string(),
            "session_id": session_id,
        }),
        stopped,
    ));
    Some(PromptHook { run, uuid, prompt_id, ending, rewritten: None })
}

fn record_prompt_transcript(
    rt: &Arc<Runtime>,
    prompt: &str,
    content: Option<&transcript::InputContent>,
    image_ids: &[u64],
    image_sources: &[String],
    permission_mode: &str,
    model: &str,
    cwd: &Path,
    sections: &prompt::EnvSections,
    claude_md: &[config::MemoryFile],
    queue_recorded: bool,
    record_memory: bool,
    record_context: bool,
    record_attribution: bool,
    command_query: bool,
    hook: Option<&PromptHook>,
    typed_skill: Option<(&str, &str, &[String], &[String])>,
    mentions: &[file_mentions::FileMention],
    rewrite_notice: Option<&str>,
) {
    let Ok(mut guard) = rt.session.lock() else {
        return;
    };
    let Some(session) = guard.as_mut() else {
        return;
    };
    let first_prompt = !session.recorded_prompt();
    // A command that asks the model already wrote its own user records.
    if !command_query {
        if let Some(hook) = hook {
            session.record.next_prompt_id = Some(hook.prompt_id.clone());
            session.record.next_uuid = Some(hook.uuid.clone());
        }
        let (route_provider, route_cred) = rt.api.request_route();
        if first_prompt && !session.is_resumed() {
            session.record_api_request_route(route_provider, route_cred);
        }
        // The session-start hooks' records open a fresh conversation, after
        // the prompt's queue bookkeeping and before its user row. On resumed
        // sessions, enqueue/dequeue precede `api-request-route` and `user`.
        let start_records = if first_prompt && !session.is_resumed() { hooks::take_session_start_records() } else { Vec::new() };
        let mut queue_recorded = queue_recorded;
        if (!start_records.is_empty() || (first_prompt && session.is_resumed())) && !queue_recorded {
            session.record_enqueue(prompt);
            session.record_dequeue();
            queue_recorded = true;
        }
        if first_prompt && session.is_resumed() {
            session.record_api_request_route(route_provider, route_cred);
            for notice in code_mode::resume::take_held_notices() {
                if let Err(error) = session.record_warning(&notice) {
                    skills::debug_log_line(&format!("Could not record Code Mode resume notice: {error}"));
                }
            }
        }
        for item in start_records {
            session.record_attachment(item.attachment, item.rendered.as_deref(), "system", false);
        }
        // A rewritten prompt's queue records keep the typed text; its row
        // reads the rewrite and says so (`promptRewritten`).
        let rewritten = hook.and_then(|hook| hook.rewritten.as_deref()).filter(|_| typed_skill.is_none());
        if rewritten.is_some() {
            if !queue_recorded {
                session.record_enqueue(prompt);
                session.record_dequeue();
                queue_recorded = true;
            }
            session.record.next_rewritten = true;
        }
        if let Some((command, body, _, notes)) = typed_skill {
            session.record_typed_skill(prompt, command, body, queue_recorded);
            for note in notes {
                session.record_companion_user(note, None);
            }
        } else if let Some(content) = content {
            session.record_user_content(prompt, content, permission_mode, queue_recorded, image_ids);
        } else {
            session.record_user_prompt(rewritten.unwrap_or(prompt), permission_mode, queue_recorded);
        }
    }
    for mention in mentions {
        session.record_attachment_blocks_as(mention.attachment.clone(), mention.rendered_text().as_deref(), "user");
    }
    let fresh = first_prompt && !session.is_resumed();
    if fresh && !command_query {
        record_startup_attachments(rt, session, prompt, model, cwd, sections);
    }
    if let Some((_, _, allowed_tools, _)) = typed_skill {
        session.record_attachment(json!({"type": "command_permissions", "allowedTools": allowed_tools}), None, "system", false);
    }
    if let Some(hook) = hook {
        if let Some((turn, true)) = hook.ending(prompt) {
            // `continue: false`: the prompt stays, the hook's reason follows
            // it as a meta prompt, and the turn ends on the warning.
            session.record_hook_stop_user(&turn.result_text);
            session.record_prompt_ending(&turn.events[0]);
            return;
        }
        let mut notice = rewrite_notice;
        for item in &hook.run.attachments {
            if item.attachment.get("hookName").and_then(Value::as_str) == Some("prompt.submit") {
                record_rewrite_notice(session, notice.take());
            }
            session.record_attachment(item.attachment.clone(), item.rendered.as_deref(), "system", false);
        }
        record_rewrite_notice(session, notice);
    }
    if !image_sources.is_empty() && !command_query {
        session.record_image_companion(image_sources);
    }
    if !first_prompt {
        return;
    }
    if session.is_resumed() {
        return;
    }
    session.record_atis();
    if let Some(memory) = record_memory.then(|| prompt::memory_reminder(claude_md)).flatten() {
        let files = claude_md
            .iter()
            .map(|file| {
                serde_json::json!({
                    "path": file.path,
                    "type": file.kind.as_str(),
                    "content": file.text.trim_end(),
                })
            })
            .collect();
        session.record_attachment(
            transcript::attach_instructions(files),
            Some(&memory),
            "user",
            false,
        );
    }
    if crate::config::bare_session() {
        session::defer_bare_tail(cwd, record_context, sections.date.clone(), record_attribution.then(|| model.to_string()));
        return;
    }
    if record_context {
        session.record_session_context(cwd);
    }
    session.record_attachment(
        turn_reminders::date_record(&sections.date),
        Some(&sections.date),
        "system",
        false,
    );
    if record_attribution {
        session.record_attribution(model, cwd);
    }
}

fn insert_resource_mentions(message: &mut api::Message, mentions: &[crate::mcp::mentions::ResourceMention]) {
    if let api::BillingOrigin::User(Some(start)) = message.billing_origin {
        for (offset, block) in mentions.iter().flat_map(|attached| attached.blocks()).enumerate() {
            message.insert_meta_block(start + offset, api::ContentBlock::text(block));
        }
    }
}

fn insert_agent_mentions(message: &mut api::Message, mentions: &[agent_mentions::AgentMention]) {
    if let api::BillingOrigin::User(Some(start)) = message.billing_origin {
        for (offset, attached) in mentions.iter().enumerate() {
            message.insert_meta_block(start + offset, api::ContentBlock::text(attached.block()));
        }
    }
}

const NO_CONTENT: &str = "(no content)";

pub(crate) fn rewritten_text(text: &str) -> String {
    if text.trim().is_empty() { NO_CONTENT.to_string() } else { text.to_string() }
}

fn rewrite_prompt_blocks(content: &mut transcript::InputContent, text: &str) {
    let transcript::InputContent::Blocks(blocks) = content else {
        *content = transcript::InputContent::Text(rewritten_text(text));
        return;
    };
    let is_text = |block: &api::ContentBlock| matches!(block, api::ContentBlock::Text { .. });
    if text.trim().is_empty() {
        blocks.retain(|block| !is_text(block));
        if blocks.is_empty() {
            *content = transcript::InputContent::Text(NO_CONTENT.to_string());
        }
        return;
    }
    let Some(last) = blocks.iter().rposition(is_text) else {
        blocks.push(api::ContentBlock::text(text));
        return;
    };
    let others = blocks.iter().enumerate()
        .filter_map(|(index, block)| match block {
            api::ContentBlock::Text { text, .. } if index != last => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("\n");
    let rest = (!others.is_empty()).then(|| text.strip_prefix(others.as_str()).and_then(|rest| rest.strip_prefix('\n'))).flatten()
        .filter(|rest| !rest.trim().is_empty());
    if let api::ContentBlock::Text { text: last_text, .. } = &mut blocks[last] {
        *last_text = rest.unwrap_or(text).to_string();
    }
    if rest.is_none() {
        let mut index = 0;
        blocks.retain(|block| {
            let kept = index == last || !is_text(block);
            index += 1;
            kept
        });
    }
}

fn record_rewrite_notice(session: &mut session::Session, notice: Option<&str>) {
    static SAID: Mutex<Vec<String>> = Mutex::new(Vec::new());
    let Some(text) = notice else { return };
    let mut said = SAID.lock().unwrap_or_else(|error| error.into_inner());
    if said.iter().any(|line| line == text) {
        return;
    }
    said.push(text.to_string());
    session.record_system(
        vec![("subtype", json!("informational")), ("content", json!(text)), ("isMeta", json!(false))],
        vec![("level", json!("warning"))],
    );
}

fn record_startup_attachments(
    rt: &Arc<Runtime>,
    session: &mut session::Session,
    prompt: &str,
    model: &str,
    cwd: &Path,
    sections: &prompt::EnvSections,
) {
    let kinds: Vec<&str> = sections.parts().into_iter().map(|(kind, _)| kind).collect();
    record_section_attachments(rt, session, model, cwd, sections, &kinds, false);
    // A `/name` this session does not answer records the fallback before the
    // context attachments: the record carries the listed names and the count.
    if let Some(name) = crate::skills::slash_parts(prompt)
        .map(|(name, _)| name)
        .filter(|name| !name.is_empty())
    {
        if let Some((attachment, text)) = prompt::unknown_command_fallback(name, model, cwd, rt.disable_slash_commands) {
            session.record_attachment(attachment, Some(&text), "user", false);
        }
    }
}

pub(crate) fn record_section_attachments(
    rt: &Runtime,
    session: &mut session::Session,
    model: &str,
    cwd: &Path,
    sections: &prompt::EnvSections,
    kinds: &[&str],
    reannounce: bool,
) {
    let extra_dirs = config::effective_additional_dirs(cwd, &rt.additional_dirs);
    let skills = skills::discover(cwd);
    let commands = commands::dispatchable_commands(cwd);
    let skill_listing = skills::listing(&skills, &commands, model, cwd);
    let parts = sections.parts();
    for wanted in kinds {
        let Some((kind, text)) = parts.iter().find(|(kind, _)| kind == wanted).copied() else {
            continue;
        };
        match kind {
            "sandbox_instructions" => session.record_attachment(
                serde_json::json!({ "type": "sandbox_instructions", "content": text }),
                Some(text),
                "system",
                false,
            ),
            "environment" => session.record_attachment(
                transcript::attach_environment(cwd, &extra_dirs, config::is_git_repo(cwd)),
                Some(text),
                "system",
                false,
            ),
            "model" => session.record_attachment(
                transcript::attach_model(model),
                Some(text),
                "system",
                false,
            ),
            "deferred_tools_delta" => {
                let mut attachment = transcript::attach_deferred_tools(&sections.deferred_tool_names);
                if !sections.loaded_before_summary.is_empty() {
                    attachment["loadedBeforeSummaryNames"] = serde_json::json!(sections.loaded_before_summary);
                }
                if reannounce {
                    if let Some(object) = attachment.as_object_mut() {
                        for key in ["pendingMcpServers", "needsAuthMcpServers", "failedMcpServers"] {
                            object.shift_remove(key);
                        }
                    }
                }
                session.record_attachment(attachment, Some(text), "system", false)
            }
            // The notice rides the deferred-tools attachment, so it is not a
            // second record.
            "mcp_auth" => {}
            "agent_listing_delta" => session.record_attachment(
                transcript::attach_agents(text),
                Some(text),
                "system",
                false,
            ),
            "mcp_instructions_delta" => session.record_attachment(
                sections.mcp_attachment.clone().expect("MCP instructions carry their source blocks"),
                Some(text),
                "system",
                false,
            ),
            "mcp_dropped_tools_delta" => session.record_attachment(
                serde_json::json!({
                    "type": "mcp_dropped_tools_delta",
                    "addedEntries": mcp::schema_norm::unavailable_tools_entries(),
                }),
                Some(text),
                "system",
                false,
            ),
            "skill_listing" => {
                skill_delta::note_initial(&skill_listing.names, &skill_listing.digests);
                session.record_attachment(
                    transcript::attach_skill_listing(
                        skill_listing.content.trim_end(),
                        skill_listing.names.clone(),
                        skill_listing.digests.clone(),
                    ),
                    Some(text),
                    "system",
                    false,
                )
            }
            "auto_mode" => session.record_attachment(
                sections.auto_mode_attachment.clone().unwrap_or_default(),
                Some(text),
                "system",
                false,
            ),
            "language" => session.record_attachment(serde_json::json!({"type":"language","language":config::language_setting(cwd)}), Some(text), "system", false),
            "advisor_tool" => session.record_attachment(serde_json::json!({"type":"advisor_tool","available":true}), Some(text), "system", false),
            "plan_mode" => record_plan_mode(session, sections, text),
            "output_style_reminder" => session.record_attachment(
                sections.style_reminder_attachment.clone().unwrap_or_default(),
                Some(text),
                "system",
                false,
            ),
            "ultrathink_effort" => session.record_attachment(
                serde_json::json!({ "type": "ultrathink_effort" }),
                Some(text),
                "system",
                false,
            ),
            // A peer's message (a meta prompt) skips the per-prompt reminder.
            "total_tokens_reminder" if !session.record.meta_prompt => session.record_attachment(
                transcript::attach_total_tokens(text),
                Some(text),
                "system",
                false,
            ),
            "token_usage" => {
                // "Token usage: {used}/{total}; {remaining} remaining"
                let numbers: Vec<u64> = text
                    .split(|c: char| !c.is_ascii_digit())
                    .filter_map(|part| part.parse().ok())
                    .collect();
                if let [used, total, remaining] = numbers[..] {
                    session.record_attachment(
                        serde_json::json!({ "type": "token_usage", "used": used, "total": total, "remaining": remaining }),
                        Some(text),
                        "system",
                        false,
                    )
                }
            }
            _ => {}
        }
    }
}

async fn init_session_plugins(plugin_dir: &mut Vec<PathBuf>, no_mcp: &[String], urls: &[String], cwd: &Path) -> Result<()> {
    let no_mcp_dirs: Vec<PathBuf> = no_mcp.iter().map(PathBuf::from).collect();
    sdk_control::launch::note_cli_no_mcp(&no_mcp_dirs);
    for dir in no_mcp_dirs {
        if !plugin_dir.contains(&dir) {
            plugin_dir.push(dir);
        }
    }
    let mut roots = plugin_dir.clone();
    if !urls.is_empty() {
        let first = plugin_dir.iter()
            .map(|dir| plugin_market::inline::expanded_len(&config::normalize_lexically(&if dir.is_absolute() { dir.clone() } else { cwd.join(dir) })))
            .sum();
        roots.extend(plugin_market::inline::fetch_urls(urls, first).await);
    }
    skills::init_cli_plugin_dirs(cwd, &roots)
}

async fn run_plugin(rest: &[String], settings: Option<&str>, sources: Option<&str>, bare: bool) -> Result<i32> {
    let sub = rest.first().map(String::as_str).unwrap_or("");
    let arg = rest.get(1).map(String::as_str).unwrap_or("");
    let flag = |name: &str| rest.iter().skip(1).any(|a| a == name);
    // `--cowork`, "Use cowork_plugins directory": any plugin verb that
    // takes it turns the cowork root on before the verb reads any state.
    if flag("--cowork") {
        plugin_market::set_cowork_plugins();
    }
    match sub {
        "marketplace" => run_plugin_marketplace(&rest[1..]),
        "list" => plugin_list::list_plugins(&rest[1..], settings, sources, bare),
        "prune" | "autoremove" => plugin_market::run(sub, &rest[1..]).unwrap_or(Ok(1)),
        "disable" => {
            if !flag("--all") && arg.is_empty() {
                console::cli_error!("Please specify a plugin name or use --all to disable all plugins");
                return Ok(1);
            }
            plugin_market::run("disable", &rest[1..]).unwrap_or(Ok(1))
        }
        "enable" | "uninstall" | "remove" | "install" | "i" | "update" => {
            plugin_market::run(sub, &rest[1..]).unwrap_or(Ok(1))
        }
        "validate" => plugin_validate::validate(&rest[1..]),
        "init" | "new" => plugin_validate::init(&rest[1..]),
        // Any other spelling reaches the hidden commander command: it refuses
        // while hooks modules are offered, else commander parses `plugin`
        // again without it, and `test` is an unknown command.
        "test" => {
            if plugin_validate::hooks_modules_offered() {
                eprintln!("claude plugin test: not run from this spelling. Use `claude plugin test [dir]`, with no options before `plugin`");
                return Ok(1);
            }
            let surface = OptionSurface::parse(subcommand_help("plugin").unwrap_or(""));
            let candidates: Vec<String> = surface.subcommands.into_iter().filter(|name| name != "test").collect();
            let close = suggest_similar("test", &candidates);
            let suggestion = match close.as_slice() {
                [] => String::new(),
                [only] => format!("\n(Did you mean {only}?)"),
                many => format!("\n(Did you mean one of {}?)", many.join(", ")),
            };
            eprintln!("error: unknown command 'test'{suggestion}");
            Ok(1)
        }
        "configure" => plugin_market::configure(&rest[1..]),
        "restore-set-aside" => plugin_restore_set_aside::run(&rest[1..]),
        "details" => plugin_market::details_command(&rest[1..]).await,
        "tag" => Ok(plugin_tag::run_cli(&rest[1..])),
        "eval" => {
            if crate::bg_env::user_delegated_session() {
                eprintln!("`plugin eval` is unavailable in a user delegated session, so nothing was run.");
                return Ok(1);
            }
            Ok(plugin_eval::run(&rest[1..], settings, sources, bare))
        }
        _ => {
            println!("No plugins installed.");
            Ok(0)
        }
    }
}

fn run_plugin_marketplace(args: &[String]) -> Result<i32> {
    let sub = args.first().map(String::as_str).unwrap_or("");
    match sub {
        "list" => plugin_list::list_marketplaces(&args[1..]),
        _ => plugin_market::run_marketplace(sub, &args[1..]).unwrap_or_else(|| {
            println!("No plugins installed.");
            Ok(0)
        }),
    }
}

fn channel_setting(settings: &config::Settings) -> Option<&str> {
    settings.extra.get("autoUpdatesChannel").and_then(serde_json::Value::as_str)
}

fn auto_updates_line(package_manager: Option<&str>, reason: Option<&str>) -> String {
    if package_manager.is_some() {
        return "Managed by package manager".to_string();
    }
    match reason {
        None => "enabled".to_string(),
        Some(source @ ("config" | "security.json" | "no signed release channel")) => format!("disabled ({source})"),
        Some(env) => format!("disabled (set by env: {env})"),
    }
}

fn channel_line(saved: Option<&str>) -> String {
    match saved.filter(|channel| !channel.is_empty() && *channel != "latest") {
        None => "latest".to_string(),
        Some("rc") => "slow".to_string(),
        Some(channel) => channel.to_string(),
    }
}

fn doctor_heading(text: &str) -> String {
    use std::io::IsTerminal;
    let marked = cli_mark(CliGlyph::Warning, text);
    if std::io::stdout().is_terminal() {
        format!("\x1b[33m{marked}\x1b[39m")
    } else {
        marked
    }
}

#[cfg(test)]
mod doctor_line_tests {
    use super::*;

    #[test]
    fn auto_updates_names_the_package_manager_first() {
        assert_eq!(auto_updates_line(Some("homebrew"), Some("config")), "Managed by package manager");
        assert_eq!(auto_updates_line(None, None), "enabled");
        assert_eq!(auto_updates_line(None, Some("config")), "disabled (config)");
        assert_eq!(auto_updates_line(None, Some("security.json")), "disabled (security.json)");
        assert_eq!(
            auto_updates_line(None, Some("DISABLE_AUTOUPDATER")),
            "disabled (set by env: DISABLE_AUTOUPDATER)"
        );
        assert_eq!(
            auto_updates_line(None, Some("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC")),
            "disabled (set by env: CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC)"
        );
    }

    #[test]
    fn channel_shows_rc_as_slow_and_defaults_to_latest() {
        assert_eq!(channel_line(None), "latest");
        assert_eq!(channel_line(Some("")), "latest");
        assert_eq!(channel_line(Some("latest")), "latest");
        assert_eq!(channel_line(Some("stable")), "stable");
        assert_eq!(channel_line(Some("rc")), "slow");
        assert_eq!(channel_line(Some("beta")), "beta");
    }
}

fn remote_control_prefix_refusal(prefix: &[String]) -> Option<String> {
    let options = option_occurrences(prefix, &OptionSurface::main_surface());
    let dropped: Vec<_> = ["tools", "disallowed-tools", "permission-mode", "settings", "managed-settings", "setting-sources"].into_iter()
        .filter(|key| options.iter().any(|(name, _)| name == key || (*key == "disallowed-tools" && name == "disallowedTools"))).collect();
    if dropped.is_empty() {
        return None;
    }
    let (verb, pronoun) = if dropped.len() == 1 { ("is", "it") } else { ("are", "them") };
    let flags = dropped.join("`, `--");
    let mut message = format!("Error: `--{flags}` before `remote-control` {verb} not carried over to the sessions Remote Control starts, so Remote Control refuses to start rather than drop {pronoun} — remove {pronoun}, and give Remote Control's own options after the verb (see `claude remote-control --help`).");
    if dropped.contains(&"permission-mode") {
        message.push_str(" Set the permission mode with `claude remote-control --permission-mode <mode>`.");
    }
    if dropped.contains(&"settings") {
        message.push_str(" Pass settings with `claude remote-control --settings <file>`.");
    }
    Some(message)
}

#[cfg(test)]
mod remote_control_command_tests {
    use super::*;

    #[test]
    fn remote_control_refuses_to_drop_root_policy_flags() {
        let prefix = ["--model", "haiku", "--setting-sources", "user", "--settings={}"].map(str::to_owned);
        assert!(remote_control_prefix_refusal(&prefix[..2]).is_none());
        let refusal = remote_control_prefix_refusal(&prefix).unwrap();
        assert!(refusal.starts_with("Error: `--settings`, `--setting-sources` before `remote-control` are not carried over"));
        assert!(refusal.ends_with("Pass settings with `claude remote-control --settings <file>`."));
    }

    #[test]
    fn inline_tool_lists_leave_the_remote_control_command_visible() {
        let args = ["--tools=Read", "--disallowedTools=Bash", "rc"].map(str::to_owned);
        assert_eq!(root_subcommand_index_for_session(&args, false).0, Some(2));
        assert!(remote_control_prefix_refusal(&args[..2]).unwrap().starts_with("Error: `--tools`, `--disallowed-tools` before"));
        let spaced = ["--tools", "Read", "rc"].map(str::to_owned);
        assert_eq!(root_subcommand_index_for_session(&spaced, false).0, None);
    }

    #[test]
    fn remote_control_and_rc_run_the_hidden_command() {
        for word in ["remote-control", "rc"] {
            let args = vec![word.to_string(), "--name".to_string(), "x".to_string()];
            assert_eq!(root_subcommand_index_for_session(&args, false).0, Some(0), "{word}");
        }
        let commands = crate::bundled_assets::HELP.split("\nCommands:\n").nth(1).expect("root help lists commands");
        assert!(commands.lines().all(|line| {
            let name = line.trim_start().split([' ', '|']).next().unwrap_or("");
            !(line.starts_with("  ") && !line.starts_with("   ") && matches!(name, "remote-control" | "rc"))
        }));
    }
}

async fn run_command(command: Command, settings: Option<&str>, sources: Option<&str>, bare: bool) -> Result<i32> {
    match command {
        Command::Mcp { action } => run_mcp(action).await,
        Command::Doctor { .. } => {
            let cwd = std::env::current_dir()?;
            managed_settings::load_remote(false).await;
            policy_limits::start(false).await;
            let settings = config::load_settings(&cwd, settings, sources, bare);
            let facts = cmd_update::doctor_facts();
            println!("Claude Code doctor\n");
            println!("Running: {} ({VERSION})", facts.installation_type);
            println!("Commit: {}", doctor::commit());
            println!("Platform: {}-{}", crate::platform::node_platform(), crate::platform::node_arch());
            if let Some(manager) = facts.package_manager {
                println!("Package manager: {manager}");
            }
            println!("Path: {}", facts.installation_path);
            if facts.invoked_binary != facts.installation_path {
                println!("Invoked: {}", facts.invoked_binary);
            }
            println!("Config install method: {}", facts.config_install_method);
            println!("Auto-updates: {}", auto_updates_line(facts.package_manager, updater::disabled_reason()));
            println!("Auto-update channel: {}", channel_line(channel_setting(&settings.merged)));
            println!("Last update attempt: {}", updater::last_attempt());
            println!("Managed settings (remote): {}", managed_settings::doctor_line());
            println!("Organization policy: {}", policy_limits::status_line());
            println!("\nAPI connectivity");
            for line in doctor::connectivity(&settings).await {
                println!("{line}");
            }
            let (managed_invalid, managed_notices) = managed_settings::doctor_records();
            let mut invalid = settings_errors::doctor_invalid_lines(&settings_errors::all());
            invalid.extend(managed_invalid);
            let mut notices = managed_notices;
            notices.extend(settings_errors::doctor_status_lines());
            if !invalid.is_empty() {
                println!("\n{}", doctor_heading("Invalid settings"));
                for line in &invalid {
                    println!("{line}");
                }
            }
            if !notices.is_empty() {
                println!();
                for line in &notices {
                    println!("{line}");
                }
            }
            if facts.multiple.len() > 1 {
                println!("\n{}", doctor_heading("Multiple installations found"));
                for (kind, path) in &facts.multiple {
                    println!("- {kind} at {path}");
                }
            }
            println!("\nRemote Control");
            for line in doctor::remote_control().await {
                println!("{line}");
            }
            if facts.warnings.is_empty() {
                println!("\n{}", cli_mark(CliGlyph::Tick, "No installation issues found."));
            } else {
                let plural = if facts.warnings.len() == 1 { "warning" } else { "warnings" };
                println!("\n{}", doctor_heading(&format!("{} {plural} found", facts.warnings.len())));
                for (issue, fix) in &facts.warnings {
                    println!("- {}", issue.replace('`', ""));
                    println!("  Fix: {}", fix.replace('`', ""));
                }
            }
            // The run itself leaves the install record the next one reports.
            let _ = config::seed_feature_cache();
            // Any non-empty value hides the pointer to `/doctor`.
            if !crate::env_registry::js_truthy("DISABLE_DOCTOR_COMMAND") {
                println!("\nFor a full setup checkup that can also fix issues, run /doctor in a Claude Code session on this machine.");
            }
            Ok(0)
        }
        Command::Agents { rest } => {
            if rest_help("agents", &rest) {
                return Ok(0);
            }
            let args = match agentview::parse_args(&rest) {
                Ok(args) => args,
                Err(message) => {
                    eprintln!("{message}");
                    return Ok(1);
                }
            };
            if !args.json {
                if std::io::stdout().is_terminal() {
                    onboarding::ensure_agents_workspace_trust().await?;
                    crate::daemon_client::exit_on_signals();
                    return Ok(fleetview::run(&args));
                }
                eprintln!(
                    "'claude agents' requires an interactive terminal (output is piped or redirected) — use 'claude agents --json' for a machine-readable list."
                );
                return Ok(1);
            }
            Ok(agentview::run(&args))
        }
        Command::Plugin { rest } => {
            oauth::hold_exit_until_deadline(true, None);
            let code = run_plugin(&rest, settings, sources, bare).await;
            settle_held_refresh().await;
            code
        }
        Command::Update { .. } => {
            if updates_disabled() {
                println!("{UPDATES_DISABLED}");
                return Ok(0);
            }
            Ok(cmd_update::run(settings, sources, bare).await)
        }
        Command::Auth { rest } => {
            config::init_global_config();
            match rest.first().map(String::as_str) {
                Some("login") => return auth_login(&rest[1..]).await,
                Some("logout") => return auth_logout(rest[1..].iter().any(|arg| arg == "--json")).await,
                _ => {}
            }
            let cwd = std::env::current_dir()?;
            let settings = config::load_settings(&cwd, None, None, false);
            let helper = settings.merged.api_key_helper.is_some();
            let api_key = std::env::var("ANTHROPIC_API_KEY")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let env_token = std::env::var("CLAUDE_CODE_OAUTH_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let auth_token = std::env::var("ANTHROPIC_AUTH_TOKEN")
                .ok()
                .filter(|v| !v.trim().is_empty());
            let stored = if api_key.is_none() && auth_token.is_none() && !helper {
                oauth::load()
            } else {
                None
            };
            let (method, source): (&str, Option<&str>) = if api_key.is_some() {
                ("api_key", Some("ANTHROPIC_API_KEY"))
            } else if auth_token.is_some() {
                ("oauth_token", Some("ANTHROPIC_AUTH_TOKEN"))
            } else if helper {
                ("api_key_helper", Some("apiKeyHelper"))
            } else if env_token.is_some() {
                ("oauth_token", Some("CLAUDE_CODE_OAUTH_TOKEN"))
            } else if stored.is_some() {
                ("claude.ai", None)
            } else {
                ("none", None)
            };
            let logged_in = method != "none";
            match rest.first().map(String::as_str) {
                Some("status") => {
                    if !logged_in && crate::keychain::read_unavailable() && keychain_tool_starts() {
                        eprintln!("{}", api::CREDENTIAL_READ_FAILED);
                        return Ok(1);
                    }
                    if rest.iter().any(|arg| arg == "--text") {
                        match method {
                            "api_key" => println!("API key: {}", source.unwrap_or("")),
                            "oauth_token" | "api_key_helper" => {
                                println!("Auth token: {}", source.unwrap_or(""))
                            }
                            "claude.ai" => {
                                let account = stored.as_ref();
                                println!(
                                    "Login method: {}",
                                    oauth::plan_label(
                                        account.and_then(|s| s.plan_display_name.as_deref()),
                                        account.and_then(|s| s.subscription_type.as_deref()),
                                    )
                                );
                                if let Some(name) = account.and_then(|s| s.organization_name.as_deref()) {
                                    println!("Organization: {name}");
                                }
                                if let Some(email) = account.and_then(|s| s.email.as_deref()) {
                                    println!("Email: {email}");
                                }
                            }
                            _ => {}
                        }
                        if let Ok(base) = std::env::var("ANTHROPIC_BASE_URL") {
                            if !base.trim().is_empty() {
                                println!("Anthropic base URL: {base}");
                            }
                        }
                        if let Some(proxy) = proxy_from_env() {
                            println!("Proxy: {proxy}");
                        }
                        if let Ok(certs) = std::env::var("NODE_EXTRA_CA_CERTS") {
                            if !certs.is_empty() {
                                println!("Additional CA cert(s): {certs}");
                            }
                        }
                        if let Some(line) = oauth::sign_in_end_line(helper) {
                            println!("{line}");
                        }
                        if !logged_in {
                            println!("Not logged in. Run claude auth login to authenticate.");
                        }
                        oauth::hold_exit_until_deadline(true, None);
                        settle_held_refresh().await;
                        return Ok(if logged_in { 0 } else { 1 });
                    }
                    let cfg_dir = config::config_dir();
                    let mut value = serde_json::json!({
                        "loggedIn": logged_in,
                        "authMethod": method,
                        "apiProvider": "firstParty",
                        "analyticsDisabled": false,
                        "projectsDirectory": cfg_dir.join("projects"),
                        "configDirectory": cfg_dir,
                    });
                    value["loginExpiresAt"] = oauth::login_expires_at(helper).map_or(serde_json::Value::Null, serde_json::Value::String);
                    let pinned = settings.merged.extra.get("forceLoginMethod").is_some_and(|v| !v.is_null())
                        || settings.merged.extra.get("forceLoginOrgUUID").is_some_and(|v| !v.is_null());
                    if tips::provider() == "firstParty" && !pinned {
                        value["consoleProfileSignInOffered"] = serde_json::Value::Bool(true);
                    }
                    if matches!(method, "api_key" | "api_key_helper") {
                        if let Some(source) = source {
                            value["apiKeySource"] = serde_json::Value::String(source.into());
                        }
                    }
                    if method == "claude.ai" {
                        let account = stored.as_ref();
                        let field = |f: fn(&oauth::Stored) -> Option<String>| {
                            account
                                .and_then(f)
                                .map(serde_json::Value::String)
                                .unwrap_or(serde_json::Value::Null)
                        };
                        value["email"] = field(|s| s.email.clone());
                        value["orgId"] = field(|s| s.organization_uuid.clone());
                        value["orgName"] = field(|s| s.organization_name.clone());
                        value["subscriptionType"] = field(|s| s.subscription_type.clone());
                    }
                    println!("{}", serde_json::to_string_pretty(&value)?);
                    oauth::hold_exit_until_deadline(true, None);
                    settle_held_refresh().await;
                    Ok(if logged_in { 0 } else { 1 })
                }
                _ => {
                    let api = ApiClient::from_settings(&settings.merged, None, false)?;
                    if api.has_auth() {
                        println!("Authenticated.");
                        Ok(0)
                    } else {
                        println!("Not authenticated. Set ANTHROPIC_API_KEY or run /login in an interactive session.");
                        Ok(1)
                    }
                }
            }
        }
        Command::Stop { rest } => {
            bg::warn_extra_arguments();
            match rest.first() {
                Some(id) => Ok(bg::stop(id)),
                None => {
                    println!("No background sessions to stop.");
                    Ok(0)
                }
            }
        }
        Command::Logs { rest } => {
            let extras = bg::warn_extra_arguments();
            match rest.first() {
                Some(id) => Ok(bg::logs(id, extras)),
                None => {
                    eprintln!("Usage: claude logs <id|name>");
                    Ok(1)
                }
            }
        }
        Command::Attach { rest } => {
            let extras = bg::warn_extra_arguments();
            match rest.first() {
                Some(id) => Ok(bg::attach(id, extras)),
                None => {
                    eprintln!("Usage: claude attach <id|name>");
                    Ok(1)
                }
            }
        }
        Command::Respawn { rest } => {
            bg::warn_extra_arguments();
            match rest.first() {
                Some(id) => Ok(bg::respawn(id)),
                None => {
                    eprintln!("No background sessions.");
                    Ok(1)
                }
            }
        }
        Command::Rm { rest } => Ok(bg::remove_cli(&rest)),
        // The commander `import` action: reached when the words after
        // `import` are not the `/import` arguments the shortcut accepts.
        Command::Import { .. } => {
            if import_available() {
                console::cli_error!("{IMPORT_USAGE}");
            } else {
                console::cli_error!("{IMPORT_UNAVAILABLE}");
            }
            Ok(1)
        }
        Command::Install { rest } => {
            if updates_disabled() {
                println!("{UPDATES_DISABLED}");
                return Ok(0);
            }
            Ok(cmd_update::install(&rest).await)
        }
        Command::AcceptProgram { rest } => Ok(sandbox_cmd::accept_program(&rest)),
        Command::Purge { rest } => Ok(cmd_purge::run(&rest)),
        Command::Project { rest } => Ok(cmd_purge::run_project(&rest)),
        Command::SetupToken { rest } => {
            if rest_help("setup-token", &rest) {
                return Ok(0);
            }
            Ok(setup_token::run().await)
        }
        Command::Gateway { rest } => {
            if rest_help("gateway", &rest) {
                return Ok(0);
            }
            Ok(gateway::run(&rest).await)
        }
        Command::Ultrareview { rest } => {
            let cwd = std::env::current_dir()?;
            Ok(ultrareview::run(&cwd, &rest).await)
        }
        Command::DesignLogin { rest } => {
            if rest_help("design-login", &rest) {
                return Ok(0);
            }
            Ok(design_login::run(&rest).await)
        }
        Command::ApplyProjectSettings { rest } => Ok(cmd_apply_settings::run(&rest)),
        Command::ImportConversations { rest } => Ok(cmd_import_conversations::run(&rest)),
        Command::AutoMode { rest }
            if rest.first().is_some_and(|word| word == "critique")
                && auto_mode_custom_rules(settings, sources).iter().flatten().any(|rule| rule != AUTO_MODE_SPLICE) =>
        {
            let defaults: Value = serde_json::from_str(crate::bundled_assets::AUTO_MODE_DEFAULTS)?;
            Ok(auto_mode_critique::run(&rest[1..], &auto_mode_custom_rules(settings, sources), &defaults).await)
        }
        Command::AutoMode { rest } => run_auto_mode(&rest, settings, sources),
    }
}

fn run_auto_mode(rest: &[String], settings: Option<&str>, sources: Option<&str>) -> Result<i32> {
    use crate::bundled_assets::AUTO_MODE_DEFAULTS as DEFAULTS;
    let defaults: Value = serde_json::from_str(DEFAULTS)?;
    let args = rest.get(1..).unwrap_or_default();
    match rest.first().map(String::as_str) {
        Some("defaults") => {
            match last_option_value(args, "--label") {
                Some(label) => println!("{}", serde_json::to_string_pretty(&auto_mode_by_label(&defaults, &label))?),
                None => print!("{DEFAULTS}"),
            }
            Ok(0)
        }
        Some("config") => {
            let custom = auto_mode_custom_rules(settings, sources);
            let mut effective = serde_json::Map::new();
            for (index, section) in AUTO_MODE_SECTIONS.iter().enumerate() {
                let shipped = defaults.get(*section).and_then(Value::as_array).cloned().unwrap_or_default();
                effective.insert((*section).into(), Value::Array(with_default_rules(&custom[index], &shipped)));
            }
            println!("{}", serde_json::to_string_pretty(&Value::Object(effective))?);
            Ok(0)
        }
        Some("reset") => auto_mode_reset(args.iter().any(|arg| arg == "-y" || arg == "--yes"), settings),
        Some("critique") if !auto_mode_custom_rules(settings, sources).iter().flatten().any(|rule| rule != AUTO_MODE_SPLICE) => {
            println!(
                "No custom auto mode rules found.\n\nAdd rules to your settings file under autoMode.{{allow, soft_deny, hard_deny, environment}}.\nRun `claude auto-mode defaults` to see the default rules for reference."
            );
            Ok(0)
        }
        _ => {
            rest_help("auto-mode", rest);
            eprintln!("This command is not implemented in this build.");
            Ok(1)
        }
    }
}

const AUTO_MODE_SECTIONS: [&str; 4] = ["allow", "soft_deny", "hard_deny", "environment"];
const AUTO_MODE_SPLICE: &str = "$defaults";

fn emit_code_mode_refusal(reason: &str, asked_in_flag: bool, output_format: OutputFormat, session_id: &str) -> Result<()> {
    let message = code_mode::refusal(reason);
    if output_format == OutputFormat::StreamJson {
        if asked_in_flag {
            output::emit(&serde_json::json!({
                "type": "system",
                "subtype": "notification",
                "key": "code-mode-opt-in",
                "text": message,
                "code_mode_refusal": reason,
                "priority": "high",
                "color": "warning",
                "uuid": Uuid::new_v4().to_string(),
                "session_id": session_id,
            }))?;
        }
    } else if asked_in_flag || output_format != OutputFormat::Json {
        eprintln!("Warning: {message}");
    }
    Ok(())
}

fn announce_code_mode_resume(text: &str, output_format: OutputFormat, is_print: bool, session_id: &str) -> Result<()> {
    code_mode::resume::hold_notice(text);
    if !is_print {
        return Ok(());
    }
    if !matches!(output_format, OutputFormat::Json | OutputFormat::StreamJson) {
        eprintln!("{text}");
    } else if output_format == OutputFormat::StreamJson && matches!(code_mode::state::settled(), code_mode::Settled::On { .. }) {
        output::emit(&serde_json::json!({
            "type": "system",
            "subtype": "notification",
            "key": "code-mode-opt-in",
            "text": text,
            "priority": "medium",
            "uuid": Uuid::new_v4().to_string(),
            "session_id": session_id,
        }))?;
    }
    Ok(())
}

fn fail_account_resume(refused: &str, output_format: OutputFormat, session_id: &str) -> Result<i32> {
    let message = format!("Failed to resume session: {refused}");
    eprintln!("{message}");
    if output_format == OutputFormat::StreamJson {
        output::emit(&output::startup_failure_result(session_id, &message, None))?;
    }
    Ok(1)
}

fn startup_flag_wait(event_logging: bool, growthbook: bool, cache_empty: bool, relaunches: bool, override_ms: Option<u64>) -> Option<std::time::Duration> {
    let telemetry = if event_logging && cache_empty { 1500 } else { 0 };
    let flags = if growthbook && relaunches { override_ms.unwrap_or(3000) } else { 0 };
    let budget = telemetry.max(flags);
    (budget > 0).then(|| std::time::Duration::from_millis(budget))
}

fn fail_worktree_resume(message: &str, reason: &str, output_format: OutputFormat, session_id: &str) -> Result<i32> {
    fail_resume(message, reason, Some(reason), output_format, session_id)
}

/// A print launch that refuses the session it was asked to resume: the
/// message on stderr, and on a stream-json run the error `result` too.
fn fail_resume(message: &str, cause: &str, startup_reason: Option<&str>, output_format: OutputFormat, session_id: &str) -> Result<i32> {
    let message = message.trim_end();
    eprintln!("{message}");
    console::exit_cause(cause);
    if output_format == OutputFormat::StreamJson {
        output::emit(&resume_refusal_result(session_id, message, startup_reason))?;
    }
    Ok(1)
}

#[test]
fn a_print_resume_of_an_ended_conversation_reports_the_reference_result() {
    // 2.1.346, `-p --resume <ended> --output-format=stream-json` (local/em/o_resume.json).
    let reference = r#"{"type":"result","subtype":"error_during_execution","duration_ms":0,"duration_api_ms":0,"is_error":true,"num_turns":0,"stop_reason":null,"session_id":"S","total_cost_usd":0,"usage":{"output_tokens_details":{"thinking_tokens":0},"input_tokens":0,"cache_creation_input_tokens":0,"cache_read_input_tokens":0,"output_tokens":0,"server_tool_use":{"web_search_requests":0,"web_fetch_requests":0},"service_tier":"standard","cache_creation":{"ephemeral_1h_input_tokens":0,"ephemeral_5m_input_tokens":0},"inference_geo":"","iterations":[],"speed":"standard","fallback_credit":null},"modelUsage":{},"permission_denials":[],"uuid":"U","errors":["Claude ended this conversation. Start a new session to continue."],"result_index":0}"#;
    let mut made = resume_refusal_result("S", compact::ended::RESUME_REFUSAL, None);
    made["uuid"] = json!("U");
    assert_eq!(made.to_string(), reference);
}

fn resume_refusal_result(session_id: &str, message: &str, startup_reason: Option<&str>) -> Value {
    let mut result = output::startup_failure_result(session_id, message, None);
    if let (Some(fields), Some(reason)) = (result.as_object_mut(), startup_reason) {
        let index = fields.remove("result_index");
        fields.insert("startup_failure_reason".into(), Value::from(reason));
        if let Some(index) = index {
            fields.insert("result_index".into(), index);
        }
    }
    result
}

fn last_option_value(args: &[String], name: &str) -> Option<String> {
    let mut value = None;
    let mut index = 0;
    while index < args.len() {
        let arg = &args[index];
        if arg == "--" {
            break;
        }
        if arg == name {
            value = args.get(index + 1).cloned();
            index += 1;
        } else if let Some(inline) = arg.strip_prefix(name).and_then(|tail| tail.strip_prefix('=')) {
            value = Some(inline.to_string());
        }
        index += 1;
    }
    value
}

fn auto_mode_by_label(defaults: &Value, prefix: &str) -> Value {
    static BRACKETED: std::sync::LazyLock<regex::Regex> =
        std::sync::LazyLock::new(|| regex::Regex::new(r"\[[^\]]*\]").expect("bracket pattern"));
    let label = |text: &str| {
        let plain = BRACKETED.replace_all(&text.replace('*', ""), "").to_lowercase();
        let head = plain.find([':', '[']).map_or(plain.as_str(), |end| &plain[..end]);
        head.trim_end_matches(session_title::js_space).to_string()
    };
    let wanted = Some(label(prefix)).filter(|own| !own.is_empty()).unwrap_or_else(|| prefix.to_lowercase());
    let mut filtered = serde_json::Map::new();
    for section in AUTO_MODE_SECTIONS {
        let rules = defaults.get(section).and_then(Value::as_array).cloned().unwrap_or_default();
        let kept = rules.into_iter().filter(|rule| rule.as_str().is_some_and(|rule| label(rule).starts_with(&wanted)));
        filtered.insert(section.into(), Value::Array(kept.collect()));
    }
    Value::Object(filtered)
}

fn flag_settings(settings: Option<&str>) -> Option<Value> {
    let settings = settings?;
    let text = if settings.trim_start().starts_with('{') {
        settings.to_string()
    } else {
        std::fs::read_to_string(settings).ok()?
    };
    serde_json::from_str::<Value>(&text).ok().filter(Value::is_object)
}

fn auto_mode_custom_rules(settings: Option<&str>, sources: Option<&str>) -> [Vec<String>; 4] {
    let user_enabled = sources.is_none_or(|sources| sources.split(',').any(|source| source.trim() == "user"));
    let user = user_enabled
        .then(|| std::fs::read_to_string(config::config_dir().join("settings.json")).ok())
        .flatten()
        .and_then(|text| serde_json::from_str::<Value>(&text).ok());
    let mut rules: [Vec<String>; 4] = Default::default();
    for source in [user, flag_settings(settings)].into_iter().flatten() {
        let Some(section) = source.get("autoMode").and_then(Value::as_object) else { continue };
        let lists: Option<Vec<Vec<String>>> = AUTO_MODE_SECTIONS
            .iter()
            .chain(std::iter::once(&"deny"))
            .map(|key| match section.get(*key) {
                None => Some(Vec::new()),
                Some(Value::Array(items)) => items.iter().map(|item| item.as_str().map(str::to_string)).collect(),
                Some(_) => None,
            })
            .collect();
        let Some(lists) = lists else { continue };
        for (index, list) in lists.into_iter().take(AUTO_MODE_SECTIONS.len()).enumerate() {
            rules[index].extend(list);
        }
    }
    rules
}

fn with_default_rules(custom: &[String], shipped: &[Value]) -> Vec<Value> {
    if custom.is_empty() {
        return shipped.to_vec();
    }
    let mut out = Vec::new();
    let mut spliced = false;
    for rule in custom {
        if rule == AUTO_MODE_SPLICE {
            if !spliced {
                out.extend(shipped.iter().cloned());
                spliced = true;
            }
            continue;
        }
        out.push(Value::String(rule.clone()));
    }
    out
}

fn auto_mode_reset(yes: bool, settings: Option<&str>) -> Result<i32> {
    let path = config::config_dir().join("settings.json");
    let shown = path.display().to_string();
    let content = match std::fs::read_to_string(&path) {
        Ok(text) => Some(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            console::cli_error!("Could not read {shown}: {error}");
            return Ok(1);
        }
    };
    let written = content.as_deref().is_some_and(|text| !text.trim().is_empty());
    let parsed = content.as_deref().filter(|_| written).and_then(|text| serde_json::from_str::<Value>(text).ok());
    if written && !parsed.as_ref().is_some_and(Value::is_object) {
        console::cli_error!("The settings file at {shown} contains invalid JSON \u{2014} fix or remove it, then re-run reset.");
        return Ok(1);
    }
    let Some(section) = parsed.as_ref().and_then(|root| root.get("autoMode")) else {
        println!("Auto mode configuration is already at defaults \u{2014} {shown} has no autoMode section.");
        auto_mode_other_sources_note(settings);
        return Ok(0);
    };
    let dropped: Vec<String> = parsed
        .as_ref()
        .and_then(Value::as_object)
        .map(crate::managed_settings::entries_a_write_would_drop)
        .unwrap_or_default();
    let shown_entries = {
        let mut counts: std::collections::BTreeMap<String, usize> = std::collections::BTreeMap::new();
        for key in &dropped {
            *counts.entry(key.clone()).or_default() += 1;
        }
        counts
            .into_iter()
            .map(|(key, count)| if count > 1 { format!("{key} ({count} entries)") } else { key })
            .collect::<Vec<_>>()
    };
    let plural = |count: usize, one: &str, many: &str| if count == 1 { one.to_string() } else { many.to_string() };
    if !dropped.is_empty() && yes {
        console::cli_error!(
            "Not resetting: {shown} also contains {} this version of Claude Code can't read \u{2014} {} \u{2014} and saving the file would delete {} too. Fix or remove {} first, or run the command without --yes to review and confirm.",
            format_args!("{} {}", dropped.len(), plural(dropped.len(), "entry", "entries")),
            shown_entries.join(", "),
            if dropped.len() == 1 { "it" } else { "them" },
            if dropped.len() == 1 { "that entry" } else { "those entries" }
        );
        return Ok(1);
    }
    println!("This resets auto mode to its defaults by removing the autoMode section from {shown}:");
    match section.as_object() {
        Some(object) => {
            for (key, value) in object {
                match value.as_array() {
                    Some(list) => println!("  - {key} ({} {})", list.len(), if list.len() == 1 { "entry" } else { "entries" }),
                    None => println!("  - {key}"),
                }
            }
        }
        None => println!("  - autoMode (unrecognized value)"),
    }
    if !dropped.is_empty() {
        println!(
            "Saving will also delete {} {} this version of Claude Code can't read, because the whole file is rewritten:",
            dropped.len(),
            plural(dropped.len(), "entry", "entries"),
        );
        for entry in &shown_entries {
            println!("  - {entry}");
        }
    }
    if !yes {
        early_input::hand_over();
        if !ask_yes_no("Reset auto mode configuration to defaults?", &mut std::io::stdin().lock(), &mut std::io::stdout()) {
            console::cli_error!("Aborted.");
            return Ok(1);
        }
    }
    if config::transact_user_settings(|object| {
        object.shift_remove("autoMode");
        Ok(())
    })
    .is_err()
    {
        console::cli_error!(
            "Could not write {shown} \u{2014} check file permissions and disk space (run with --debug for the underlying error)."
        );
        return Ok(1);
    }
    println!("Auto mode configuration reset to defaults \u{2014} autoMode section removed from {shown}.");
    println!("Run `claude auto-mode config` to see the effective rules.");
    auto_mode_other_sources_note(settings);
    Ok(0)
}

fn ask_yes_no(question: &str, input: &mut impl std::io::BufRead, output: &mut impl std::io::Write) -> bool {
    let _ = write!(output, "{question} [y/N] ");
    let _ = output.flush();
    let mut answer = String::new();
    if input.read_line(&mut answer).unwrap_or(0) == 0 {
        return false;
    }
    matches!(answer.trim_matches(session_title::js_space).to_lowercase().as_str(), "y" | "yes")
}

#[cfg(test)]
mod ask_yes_no_tests {
    use super::ask_yes_no;

    #[test]
    fn the_reset_prompt_follows_the_review_directly_and_only_y_or_yes_agrees() {
        let mut shown = Vec::new();
        assert!(!ask_yes_no("Reset auto mode configuration to defaults?", &mut "n\n".as_bytes(), &mut shown));
        assert_eq!(String::from_utf8(shown).unwrap(), "Reset auto mode configuration to defaults? [y/N] ");
        assert!(ask_yes_no("Q?", &mut " YES \n".as_bytes(), &mut Vec::new()));
        assert!(ask_yes_no("Q?", &mut "y".as_bytes(), &mut Vec::new()));
        assert!(!ask_yes_no("Q?", &mut "".as_bytes(), &mut Vec::new()));
        assert!(!ask_yes_no("Q?", &mut "yep\n".as_bytes(), &mut Vec::new()));
    }
}

fn auto_mode_other_sources_note(settings: Option<&str>) {
    let flag = flag_settings(settings).is_some_and(|flag| flag.get("autoMode").is_some());
    if flag || crate::managed_settings::resolve().is_some_and(|policy| policy.contains_key("autoMode")) {
        println!("Auto mode rules from managed settings or --settings still apply. Reset only changes your user settings file.");
    }
}

fn has_command_help(rest: &[String], surface: &OptionSurface) -> bool {
    let mut index = 0;
    let mut help = false;
    while index < rest.len() {
        let arg = &rest[index];
        if arg == "--" {
            break;
        }
        if arg == "--help" || arg == "-h" {
            help = true;
            break;
        }
        if let Some(long) = arg.strip_prefix("--") {
            let (flag, inline) = long.split_once('=').map_or((long, false), |(flag, _)| (flag, true));
            if let Some(spec) = surface.specs.get(flag) {
                if !inline && (spec.required || spec.optional)
                    && rest.get(index + 1).is_some_and(|value| spec.required || !value.starts_with('-'))
                {
                    index += 1;
                }
                if spec.variadic && !inline {
                    while rest.get(index + 1).is_some_and(|value| !value.starts_with('-')) {
                        index += 1;
                    }
                }
            }
        } else if arg.starts_with('-') && arg != "-" {
            let chars: Vec<char> = arg.chars().skip(1).collect();
            for (position, ch) in chars.iter().enumerate() {
                if let Some(spec) = surface.shorts.get(ch) {
                    if spec.required || spec.optional {
                        if position + 1 == chars.len()
                            && rest.get(index + 1).is_some_and(|value| spec.required || !value.starts_with('-'))
                        {
                            index += 1;
                        }
                        if spec.variadic {
                            while rest.get(index + 1).is_some_and(|value| !value.starts_with('-')) {
                                index += 1;
                            }
                        }
                        break;
                    }
                }
            }
        }
        index += 1;
    }
    help
}

fn cloud_value_refusal(detail: &str, print_flag: bool, non_interactive: bool) -> Option<String> {
    let trimmed = detail.trim();
    if uuid::Uuid::parse_str(trimmed).is_ok() {
        return Some(format!("Error: \"{trimmed}\" is not a cloud session ID.\nFor a session on this computer, run `claude --resume {trimmed}`. For a cloud session, pass its ID (session_... or cse_...) or its claude.ai/code URL."));
    }
    if !non_interactive || cloud::parse_session_ref(detail).is_some() && print_flag {
        return None;
    }
    Some(if print_flag {
        if detail.is_empty() {
            "Error: --cloud cannot be combined with --print.\nStarting a new cloud session with --cloud is interactive only: drop --print, or drop --cloud to run locally. To message an existing cloud session instead, pass its ID: `claude -p \"message\" --cloud <session-id>` (find IDs at claude.ai/code).".to_string()
        } else {
            format!("Error: --cloud \"{detail}\" is not a cloud session ID or URL.\nWith --print, --cloud sends the prompt to an existing cloud session: pass its ID (session_... or cse_...) or its claude.ai/code URL. To start a new cloud session from a description instead, drop --print.")
        }
    } else if detail.is_empty() {
        "Error: --cloud requires an interactive terminal.\nNon-interactive invocations (piped stdout, --init-only, --sdk-url) run locally and would silently ignore --cloud. Drop --cloud, or run from a TTY.".to_string()
    } else {
        format!("Error: --cloud \"{detail}\" is not a cloud session ID or URL.\nWithout an interactive terminal, --cloud can only send the prompt to an existing cloud session: pass its ID (session_... or cse_...) or its claude.ai/code URL. To start a new cloud session, run from a TTY.")
    })
}

fn rest_help(name: &str, rest: &[String]) -> bool {
    let surface = OptionSurface::parse(subcommand_help(name).unwrap_or(""));
    if !has_command_help(rest, &surface) {
        return false;
    }
    // Re-enter through clap's normal help path so the rendering is identical
    // to `claude <name> --help`.
    if let Ok(exe) = std::env::current_exe() {
        let _ = crate::platform::command(exe).arg(name).arg("--help").status();
    }
    true
}

enum Incoming {
    Code {
        code: String,
        state: String,
        from_browser: bool,
    },
    Eof,
}

fn url_decode(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if i + 2 < bytes.len() => {
                let hex = std::str::from_utf8(&bytes[i + 1..i + 3]).unwrap_or("");
                match u8::from_str_radix(hex, 16) {
                    Ok(byte) => {
                        out.push(byte);
                        i += 3;
                    }
                    Err(_) => {
                        out.push(bytes[i]);
                        i += 1;
                    }
                }
            }
            byte => {
                out.push(byte);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn open_browser(url: &str) {
    crate::platform::opener::spawn_url(url);
}

fn proxy_from_env() -> Option<String> {
    for key in [
        "HTTPS_PROXY",
        "https_proxy",
        "HTTP_PROXY",
        "http_proxy",
        "ALL_PROXY",
        "all_proxy",
    ] {
        if let Ok(value) = std::env::var(key) {
            if !value.trim().is_empty() {
                return Some(value);
            }
        }
    }
    None
}

fn write_http(stream: &mut std::net::TcpStream, status: &str, headers: &str, body: &str) {    use std::io::Write;
    let response = format!(
        "HTTP/1.1 {status}\r\n{headers}content-length: {}\r\nconnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(response.as_bytes());
    let _ = stream.flush();
}

async fn auth_login(args: &[String]) -> Result<i32> {
    let mut console = false;
    let mut claudeai = false;
    let mut sso = false;
    let mut email: Option<String> = None;
    let mut gateway_json = false;
    let mut organization_gateway = false;
    let mut index = 0;
    while index < args.len() {
        match args[index].as_str() {
            "--console" => console = true,
            "--claudeai" => claudeai = true,
            "--sso" => sso = true,
            "--gateway-json" => gateway_json = true,
            "--organization-gateway" => organization_gateway = true,
            "--email" => {
                index += 1;
                email = args.get(index).cloned();
            }
            other if other.starts_with("--email=") => email = Some(other[8..].to_string()),
            _ => {}
        }
        index += 1;
    }
    if organization_gateway {
        use std::io::IsTerminal as _;
        let misuse = oauth::organization_gateway_misuse(
            console || claudeai || sso || email.is_some() || gateway_json,
            std::io::stdin().is_terminal() && std::io::stdout().is_terminal(),
            config::env_set("CLAUDE_CODE_CHILD_SESSION") || config::env_set("CLAUDECODE"),
        );
        if let Some(misuse) = misuse {
            eprintln!("{misuse}");
            return Ok(1);
        }
        println!("Reading your organization's settings\u{2026}");
        crate::gateway_signin::idp::restore();
        if let Some(route) = crate::gateway_signin::idp::active() {
            println!("Sign in to {}. Press Enter to continue.", route.label());
            let mut line = String::new();
            if std::io::stdin().read_line(&mut line)? == 0 { return Ok(1); }
            let (progress, mut events) = tokio::sync::watch::channel(String::new());
            let login = route.login(progress);
            tokio::pin!(login);
            loop {
                tokio::select! {
                    result = &mut login => match result {
                        Ok(()) => { println!("Login successful."); return Ok(0); }
                        Err(message) => { eprintln!("{message}"); return Ok(1); }
                    },
                    Ok(()) = events.changed() => println!("{}", &*events.borrow_and_update()),
                }
            }
        }
        let advice = oauth::organization_sign_in_advice(&oauth::organization_sign_in_blockers());
        let organization = crate::org_state::live_hybrid_organizations().into_iter().next();
        eprintln!("Claude Code can't start the sign-in to your organization's gateway: {}", oauth::organization_gateway_refusal(organization.as_deref(), &advice));
        return Ok(1);
    }
    if console && claudeai {
        eprintln!("Error: --console and --claudeai can't be used together.");
        return Ok(1);
    }
    if gateway_json {
        if console || claudeai || sso || email.is_some() {
            eprintln!("Error: --gateway-json can't be used with --console, --claudeai, --sso, or --email.");
            return Ok(1);
        }
        if let Some(target) = crate::gateway_signin::selection::target() {
            use std::io::IsTerminal as _;
            if std::io::stdin().is_terminal() {
                eprintln!("This command is run by the VS Code extension, not by hand. To sign in from a terminal, run /login in Claude Code.");
                return Ok(1);
            }
            if config::env_flag("CLAUDE_CODE_CHILD_SESSION") == Some(true) || std::env::var_os("CLAUDECODE").is_some_and(|value| !value.is_empty()) {
                eprintln!("Cloud gateway sign-in needs a person to answer its questions, so it cannot run inside a Claude Code session. Sign in from the Claude Code panel in VS Code, or run /login in Claude Code.");
                return Ok(1);
            }
            let abort = async {
                #[cfg(unix)]
                {
                    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).ok();
                    tokio::select! {
                        _ = tokio::signal::ctrl_c() => {}
                        _ = async { if let Some(term) = term.as_mut() { term.recv().await; } else { std::future::pending::<()>().await } } => {}
                    }
                }
                #[cfg(not(unix))]
                let _ = tokio::signal::ctrl_c().await;
            };
            let stdin = tokio::io::BufReader::new(tokio::io::stdin());
            let signed_in = crate::gateway_signin::json_login::run(target, stdin, |line| println!("{line}"), abort).await;
            return Ok(if signed_in { 0 } else { 1 });
        }
        eprintln!("Cloud gateway sign-in isn't available with this machine's settings. If your organization manages this machine's settings, a gateway in your own settings file isn't used.");
        return Ok(1);
    }
    if crate::gateway_signin::selection::required_method().as_deref() == Some("gateway") {
        eprintln!("Managed settings on this machine configure a Cloud gateway sign-in; run interactive /login to authenticate.");
        return Ok(1);
    }
    let _ = config::machine_id();
    let mut endpoints = oauth::endpoints()?;
    if let Some(refresh) = std::env::var("CLAUDE_CODE_OAUTH_REFRESH_TOKEN").ok().filter(|token| !token.is_empty()) {
        return auth_login_with_refresh_token(&endpoints, &refresh).await;
    }
    let login_with_claude_ai = !console;
    if login_with_claude_ai {
        endpoints.also_request_settings_grant();
    }
    let login_method = sso.then_some("sso");

    // The browser callback needs a loopback listener; when it cannot bind the
    // paste flow still works, so failure here is not fatal.
    let listener = std::net::TcpListener::bind(("127.0.0.1", 0)).ok();
    let port = listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|addr| addr.port())
        .unwrap_or(0);

    let manual = oauth::build_auth_url(
        &endpoints,
        &oauth::AuthOptions {
            manual: true,
            port,
            login_with_claude_ai,
            login_hint: email.as_deref(),
            login_method,
            org_uuid: None,
        },
    );
    let callback = listener.as_ref().map(|_| {
        oauth::build_auth_url_with(
            &endpoints,
            &oauth::AuthOptions {
                manual: false,
                port,
                login_with_claude_ai,
                login_hint: email.as_deref(),
                login_method,
                org_uuid: None,
            },
            manual.verifier.clone(),
            manual.state.clone(),
        )
    });

    let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel::<Incoming>();

    {
        use std::io::{BufRead, BufReader, Write};
        print!("Opening browser to sign in\u{2026}\n");
        let link = oauth::sign_in_link(&manual.url);
        let (blue, reset) = if daemon_client::claude_color_level(std::io::stdout().is_terminal()) > 0 {
            ("\x1b[94m", "\x1b[39m")
        } else {
            ("", "")
        };
        print!("If the browser didn't open, visit:\n\x1b]8;;{link}\x07{blue}{link}{reset}\x1b]8;;\x07\n");
        print!("Paste code here if prompted > ");
        let _ = std::io::stdout().flush();

        let has_listener = listener.is_some();
        if let Some(listener) = listener {
            let success_url = if login_with_claude_ai {
                endpoints.claude_ai_success_url.clone()
            } else {
                endpoints.console_success_url.clone()
            };
            let expected_state = manual.state.clone();
            let sender = tx.clone();
            std::thread::spawn(move || {
                for conn in listener.incoming() {
                    let Ok(mut conn) = conn else { continue };
                    let mut reader = BufReader::new(conn.try_clone().expect("clone connection"));
                    let mut request_line = String::new();
                    if reader.read_line(&mut request_line).is_err() {
                        continue;
                    }
                    // Drain the headers so the response can follow on the same socket.
                    loop {
                        let mut line = String::new();
                        match reader.read_line(&mut line) {
                            Ok(0) => break,
                            Ok(_) if line == "\r\n" || line == "\n" => break,
                            Ok(_) => continue,
                            Err(_) => break,
                        }
                    }
                    let target = request_line.split(' ').nth(1).unwrap_or("");
                    let query = target.split_once('?').map(|(_, q)| q).unwrap_or("");
                    let mut code = None;
                    let mut state = None;
                    for pair in query.split('&') {
                        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
                        match key {
                            "code" => code = Some(url_decode(value)),
                            "state" => state = Some(url_decode(value)),
                            _ => {}
                        }
                    }
                    match (code, state) {
                        (Some(code), state) => {
                            if state.as_deref() != Some(expected_state.as_str()) {
                                write_http(&mut conn, "400 Bad Request", "", "Invalid state parameter");
                                continue;
                            }
                            write_http(
                                &mut conn,
                                "302 Found",
                                &format!("location: {success_url}\r\n"),
                                "",
                            );
                            let _ = sender.send(Incoming::Code {
                                code,
                                state: expected_state.clone(),
                                from_browser: true,
                            });
                            break;
                        }
                        (None, _) => {
                            write_http(
                                &mut conn,
                                "400 Bad Request",
                                "",
                                "Authorization code not found",
                            );
                        }
                    }
                }
            });
            open_browser(&callback.as_ref().map(|c| c.url.clone()).unwrap_or_default());
        }

        early_input::hand_over();
        let interactive = std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
        let paste_only = !has_listener && std::io::stdin().is_terminal();
        std::thread::spawn(move || {
            let stdin = std::io::stdin();
            let prompting = stdin.is_terminal();
            let mut line = String::new();
            loop {
                line.clear();
                match stdin.lock().read_line(&mut line) {
                    Ok(0) | Err(_) => {
                        if paste_only || interactive {
                            let _ = tx.send(Incoming::Eof);
                        }
                        break;
                    }
                    Ok(_) => {
                        let (code, state) = match oauth::parse_pasted_code(&line) {
                            Ok(parsed) => parsed,
                            Err(problem) => {
                                if !line.trim().is_empty() || !prompting {
                                    eprintln!("{problem}");
                                }
                                if prompting {
                                    print!("Paste code here if prompted > ");
                                    let _ = std::io::stdout().flush();
                                }
                                continue;
                            }
                        };
                        if interactive {
                            println!("Signing in\u{2026}");
                        }
                        let _ = tx.send(Incoming::Code { code, state, from_browser: false });
                        break;
                    }
                }
            }
        });
    }

    let (code, from_browser) = match rx.recv().await {
        Some(Incoming::Code {
            code, from_browser, ..
        }) => (code, from_browser),
        Some(Incoming::Eof) | None => {
            // Canonical terminals can echo ^D and backspace over it without erasing it.
            if std::io::stdout().is_terminal() {
                print!("\x1b[K");
            }
            print!("\n");
            eprintln!("Couldn't log in: Input ended before a code was pasted. Sign in again and paste the code shown.");
            return Ok(130);
        }
    };

    let redirect_uri = if from_browser {
        format!("http://localhost:{port}/callback")
    } else {
        endpoints.manual_redirect_url.clone()
    };
    let tokens = match oauth::exchange_code(
        &endpoints,
        &code,
        &manual.verifier,
        &manual.state,
        &redirect_uri,
    )
    .await
    {
        Ok(tokens) => tokens,
        Err(error) if !from_browser && oauth::pasted_code_refused(&error) => {
            eprintln!("Couldn't log in: {}", oauth::PASTED_CODE_REFUSED);
            return Ok(1);
        }
        Err(error) => {
            eprintln!("Couldn't log in: {error}");
            return Ok(1);
        }
    };

    let profile = oauth::fetch_profile(&endpoints, &tokens.access_token).await;
    let departing = match oauth::clear_for_sign_in(&endpoints, &tokens, profile.as_ref()).await {
        Ok(departing) => departing,
        Err(refusal) => {
            eprintln!("Couldn't log in: {refusal}");
            return Ok(1);
        }
    };
    if let Err(message) = oauth::save_login(&tokens, profile.as_ref()) {
        eprintln!("Couldn't log in: {message}");
        return Ok(1);
    }
    if let Err(error) = oauth::store_account(profile.as_ref(), &tokens) {
        eprintln!("Couldn't log in: {error}");
        return Ok(1);
    }
    if let Some(roles) = oauth::fetch_roles(&endpoints, &tokens.access_token).await {
        if let Err(error) = oauth::merge_roles(&roles) {
            eprintln!("Couldn't log in: {error}");
            return Ok(1);
        }
    }
    if let Err(error) = oauth::fetch_first_token_date(&endpoints, &tokens.access_token).await {
        eprintln!("Couldn't log in: {error}");
        return Ok(1);
    }
    println!("Login successful.");
    if departing.may_remain {
        eprintln!("{}", oauth::DEPARTING_LOGIN_NOTICE);
    }
    Ok(0)
}

const REFRESH_LOGIN_NOT_SAVED: &str = "Couldn't save your login. If your Mac's keychain is locked, unlock it and log in again.";

async fn auth_login_with_refresh_token(endpoints: &oauth::Endpoints, refresh: &str) -> Result<i32> {
    let scopes: Vec<String> = std::env::var("CLAUDE_CODE_OAUTH_SCOPES")
        .unwrap_or_default()
        .split_whitespace()
        .map(str::to_string)
        .collect();
    if std::env::var("CLAUDE_CODE_OAUTH_SCOPES").unwrap_or_default().is_empty() {
        eprint!("CLAUDE_CODE_OAUTH_SCOPES is required when using CLAUDE_CODE_OAUTH_REFRESH_TOKEN.\nSet it to the space-separated scopes the refresh token was issued with\n(e.g. \"user:inference\" or \"user:profile user:inference user:sessions:claude_code user:mcp_servers\").\n");
        return Ok(1);
    }
    let client = std::env::var("CLAUDE_CODE_OAUTH_CLIENT_ID").ok().filter(|id| !id.is_empty());
    let tokens = match oauth::refresh_token_expiring(endpoints, refresh, &scopes, client.as_deref(), Some(31_536_000)).await {
        Ok(tokens) => tokens,
        Err(error) => {
            eprintln!("Couldn't log in: {error}");
            return Ok(1);
        }
    };
    let profile = oauth::fetch_profile(endpoints, &tokens.access_token).await;
    let departing = match oauth::clear_for_sign_in(endpoints, &tokens, profile.as_ref()).await {
        Ok(departing) => departing,
        Err(refusal) => {
            eprintln!("Couldn't log in: {refusal}");
            return Ok(1);
        }
    };
    if let Err(error) = oauth::store_account(profile.as_ref(), &tokens) {
        eprintln!("Couldn't log in: {error}");
        return Ok(1);
    }
    // The refresh-token login reports any save failure with one sentence.
    if oauth::save_login(&tokens, profile.as_ref()).is_err() {
        eprintln!("Couldn't log in: {REFRESH_LOGIN_NOT_SAVED}");
        return Ok(1);
    }
    if let Some(roles) = oauth::fetch_roles(endpoints, &tokens.access_token).await {
        let _ = oauth::merge_roles(&roles);
    }
    let _ = oauth::fetch_first_token_date(endpoints, &tokens.access_token).await;
    println!("Login successful.");
    if departing.may_remain {
        eprintln!("{}", oauth::DEPARTING_LOGIN_NOTICE);
    }
    Ok(0)
}

fn cli_mark(glyph: CliGlyph, message: &str) -> String {
    cli_mark_or(glyph, message, "")
}

fn cli_mark_or(glyph: CliGlyph, message: &str, old: &str) -> String {
    let terminal = std::io::stdout().is_terminal() && std::io::stderr().is_terminal();
    let linux = std::env::var("TERM").is_ok_and(|term| term == "linux");
    mark_line(glyph, message, old, terminal, linux, terminal_setup::screen_reader())
}

fn cli_success(message: &str) -> String {
    let terminal = std::io::stdout().is_terminal() && std::io::stderr().is_terminal();
    cli_mark(CliGlyph::Tick, &success_wording(message, terminal))
}

fn success_wording(message: &str, terminal: bool) -> String {
    let rest = message.strip_prefix("Successfully ").filter(|_| terminal);
    match rest.and_then(|rest| rest.chars().next().filter(|first| first.is_lowercase()).map(|first| (first, &rest[first.len_utf8()..]))) {
        Some((first, tail)) => format!("{}{tail}", first.to_uppercase()),
        None => message.to_string(),
    }
}

fn mark_line(glyph: CliGlyph, message: &str, old: &str, terminal: bool, linux: bool, screen_reader: bool) -> String {
    if !(terminal && (old.is_empty() || !screen_reader)) {
        return format!("{old}{message}");
    }
    let glyph = match (glyph, linux) {
        (CliGlyph::Tick, false) => "\u{2714}",
        (CliGlyph::Tick, true) => "\u{221a}",
        (CliGlyph::Cross, false) => "\u{2718}",
        (CliGlyph::Cross, true) => "\u{d7}",
        (CliGlyph::Warning, false) => "\u{26a0}",
        (CliGlyph::Warning, true) => "\u{203c}",
    };
    format!("{glyph} {message}")
}

#[derive(Clone, Copy)]
enum CliGlyph {
    Tick,
    Cross,
    Warning,
}

fn mcp_rejected_status(marks: crate::plugin_list::marks::Marks) -> String {
    marks.off("Rejected (see disabledMcpjsonServers in settings)")
}

#[cfg(test)]
mod cli_mark_tests {
    use super::*;

    #[test]
    fn a_terminal_line_takes_its_glyph_and_a_piped_or_spoken_line_keeps_its_words() {
        assert_eq!(mark_line(CliGlyph::Warning, "Multiple installations found", "Warning: ", true, false, false), "\u{26a0} Multiple installations found");
        assert_eq!(mark_line(CliGlyph::Cross, "Couldn't install the update\n", "Error: ", true, false, false), "\u{2718} Couldn't install the update\n");
        assert_eq!(mark_line(CliGlyph::Tick, "Connected", "", true, true, false), "\u{221a} Connected");
        assert_eq!(mark_line(CliGlyph::Warning, "Multiple installations found", "Warning: ", false, false, false), "Warning: Multiple installations found");
        assert_eq!(mark_line(CliGlyph::Tick, "Connected", "", false, false, false), "Connected");
        assert_eq!(mark_line(CliGlyph::Warning, "Multiple installations found", "Warning: ", true, false, true), "Warning: Multiple installations found");
        assert_eq!(mark_line(CliGlyph::Tick, "No installation issues found.", "", true, false, true), "\u{2714} No installation issues found.");
    }

    #[test]
    fn a_terminal_success_drops_successfully() {
        assert_eq!(success_wording("Successfully updated from 1 to version 2", true), "Updated from 1 to version 2");
        assert_eq!(success_wording("Successfully updated from 1 to version 2", false), "Successfully updated from 1 to version 2");
        assert_eq!(success_wording("Successfully Added", true), "Successfully Added");
    }

    #[test]
    fn mcp_get_shows_a_rejected_project_server_with_a_circle_on_a_terminal_and_a_cross_piped() {
        use crate::plugin_list::marks::Marks;
        assert_eq!(mcp_rejected_status(Marks { terminal: true, linux: false }), "\u{25ef} Rejected (see disabledMcpjsonServers in settings)");
        assert_eq!(mcp_rejected_status(Marks { terminal: true, linux: true }), "( ) Rejected (see disabledMcpjsonServers in settings)");
        assert_eq!(mcp_rejected_status(Marks { terminal: false, linux: false }), "\u{2718} Rejected (see disabledMcpjsonServers in settings)");
    }
}

async fn auth_logout(json: bool) -> Result<i32> {
    let _ = config::machine_id();
    let revoke_unconfirmed = match oauth::logout(false).await {
        Ok(logout) => logout.revoke_unconfirmed,
        Err(error) => {
            eprint!("{}", cli_mark(CliGlyph::Cross, &format!("Couldn't log out: {error}\n")));
            return Ok(1);
        }
    };
    let message = if revoke_unconfirmed {
        oauth::revoke_unconfirmed_message()
    } else {
        "Successfully logged out from your Anthropic account.".to_string()
    };
    if json {
        let mut answer = serde_json::Map::new();
        answer.insert("message".into(), Value::String(message));
        if revoke_unconfirmed {
            answer.insert("revokeUrl".into(), Value::String(oauth::claude_code_settings_url()));
        }
        println!("{}", Value::Object(answer));
    } else if revoke_unconfirmed {
        println!("{}", cli_mark(CliGlyph::Warning, &message));
    } else {
        println!("{}", cli_success(&message));
    }
    Ok(0)
}

async fn run_mcp(action: McpCommand) -> Result<i32> {
    let cwd = std::env::current_dir()?;
    // Loading records the settings sources and file errors later reads use.
    config::load_settings(&cwd, None, None, false);
    // Every `mcp` action (other than `serve`, which starts its own session)
    // runs after the global config is seeded, so a refused one still leaves it.
    if !matches!(action, McpCommand::Serve { .. }) {
        config::init_global_config();
    }
    match action {
        McpCommand::Add {
            web,
            name,
            command_or_url,
            args,
            transport,
            env,
            header,
            scope,
            client_id,
            client_secret,
            callback_port,
            xaa,
        } => {
            if web {
                let opts = [(scope.is_some(), "--scope"), (transport.is_some(), "--transport"), (!env.is_empty(), "--env"),
                    (!header.is_empty(), "--header"), (client_id.is_some(), "--client-id"), (client_secret, "--client-secret"),
                    (callback_port.is_some(), "--callback-port"), (xaa, "--xaa"), (!args.is_empty(), "extra arguments")];
                return Ok(mcp::add_web::run(&cwd, &name, &command_or_url, &opts).await);
            }
            // Commander accepts an empty argument; the action refuses it.
            if name.is_empty() {
                console::cli_error!("{}Usage: claude mcp add <name> <command> [args...]", cli_mark_or(CliGlyph::Cross, "Missing a server name.\n", "Error: "));
                return Ok(1);
            }
            if command_or_url.is_empty() {
                console::cli_error!("{}Usage: claude mcp add <name> <command> [args...]", cli_mark_or(CliGlyph::Cross, "Missing a command after the server name.\n", "Error: "));
                return Ok(1);
            }
            let scope = scope.unwrap_or_else(|| "local".into());
            if !valid_mcp_scope(&scope) {
                console::cli_error!("Invalid scope: {scope}. Must be one of: local, user, project, dynamic, enterprise, claudeai, managed, agent");
                return Ok(1);
            }
            let explicit_transport = transport.is_some();
            let kind = match transport.as_deref() {
                Some("streamable-http") => "http".to_string(),
                Some(other) => other.to_string(),
                None => "stdio".to_string(),
            };
            if !matches!(kind.as_str(), "stdio" | "sse" | "http") {
                console::cli_error!("Invalid transport type: {kind}. Must be one of: stdio, sse, http (or streamable-http)");
                return Ok(1);
            }
            if xaa {
                let enabled = crate::env_registry::env_bool("CLAUDE_CODE_ENABLE_XAA");
                if !enabled {
                    console::cli_error!("{}", cli_mark_or(CliGlyph::Cross, "--xaa needs CLAUDE_CODE_ENABLE_XAA=1 in your environment", "Error: "));
                    return Ok(1);
                }
                let mut missing = Vec::new();
                if client_id.as_deref().is_none_or(str::is_empty) {
                    missing.push("--client-id");
                }
                if !client_secret {
                    missing.push("--client-secret");
                }
                if config::skills_settings(&cwd).get("xaaIdp").is_none_or(Value::is_null) {
                    missing.push("'claude mcp xaa setup' (settings.xaaIdp not configured)");
                }
                if !missing.is_empty() {
                    console::cli_error!("{}", cli_mark_or(CliGlyph::Cross, &format!("--xaa needs: {}", missing.join(", ")), "Error: "));
                    return Ok(1);
                }
            }
            // `-H` only describes an HTTP/SSE server: a stdio server drops it
            // unparsed, while HTTP/SSE fails on the first malformed value.
            let headers = if kind == "stdio" || header.is_empty() {
                None
            } else {
                match parse_mcp_headers(&header) {
                    Ok(headers) => Some(headers),
                    Err(message) => {
                        console::cli_error!("{message}");
                        return Ok(1);
                    }
                }
            };
            let client_id = client_id.filter(|id| !id.is_empty());
            let callback_port = callback_port.filter(|port| !port.is_empty());
            let oauth_requested = client_id.is_some()
                || client_secret
                || callback_port.is_some()
                || xaa;
            let looks_like_url = command_or_url.starts_with("http://")
                || command_or_url.starts_with("https://")
                || command_or_url.starts_with("localhost")
                || command_or_url.ends_with("/sse")
                || command_or_url.ends_with("/mcp");
            let shown = if looks_like_url || kind != "stdio" { mcp_display_url(&command_or_url) } else { command_or_url.clone() };
            let entry = if kind == "stdio" {
                if oauth_requested {
                    eprint!("{}", cli_mark_or(CliGlyph::Warning, "--client-id, --client-secret, --callback-port, and --xaa only work with HTTP/SSE servers and are ignored for stdio.\n", "Warning: "));
                }
                if looks_like_url && !explicit_transport {
                    let warning = format!("The command \"{shown}\" looks like a URL, but is treated as a stdio server because --transport wasn't set.\n");
                    eprint!("\n{}", cli_mark_or(CliGlyph::Warning, &warning, "Warning: "));
                    if shell_safe_name(&name) {
                        eprintln!("If this is an HTTP server, use: claude mcp add --transport http {name} {shown}");
                        eprintln!("If this is an SSE server, use: claude mcp add --transport sse {name} {shown}");
                    } else {
                        eprintln!("If this is a remote server, re-run with --transport http (or sse).");
                    }
                }
                // `-e` is parsed after the warnings and fails on the first
                // value without a name or an `=`.
                let env = match parse_mcp_env(&env) {
                    Ok(env) => env,
                    Err(message) => {
                        console::cli_error!("{message}");
                        return Ok(1);
                    }
                };
                json!({ "type": "stdio", "command": command_or_url, "args": args, "env": env })
            } else {
                let mut entry = json!({ "type": kind, "url": command_or_url });
                if let Some(headers) = &headers {
                    entry["headers"] = Value::Object(headers.clone());
                }
                let callback_port = match callback_port.as_deref().map(js_port_number) {
                    Some(Some(port)) => Some(port),
                    Some(None) => {
                        console::cli_error!("{}", cli_mark_or(CliGlyph::Cross, "--callback-port must be a whole number from 1 to 65535", "Error: "));
                        return Ok(1);
                    }
                    None => None,
                };
                if client_id.is_some() || callback_port.is_some() || xaa {
                    let mut oauth = serde_json::Map::new();
                    if let Some(id) = &client_id {
                        oauth.insert("clientId".into(), Value::String(id.clone()));
                    }
                    if let Some(port) = callback_port {
                        oauth.insert("callbackPort".into(), Value::from(port));
                    }
                    if xaa {
                        oauth.insert("xaa".into(), Value::Bool(true));
                    }
                    entry["oauth"] = Value::Object(oauth);
                }
                entry
            };
            let secret = if kind != "stdio" && client_secret && client_id.is_some() {
                match cmd_mcp_client_secret::read() {
                    Ok(secret) => Some(secret),
                    Err(error) => {
                        console::cli_error!("{}", cli_mark(CliGlyph::Cross, &error));
                        return Ok(1);
                    }
                }
            } else {
                None
            };
            if let Some(refusal) = mcp_add_refusal(&cwd, &scope, &name, false)
                .or_else(mcp::policy::add_scope_refusal)
                .or_else(|| mcp::policy::add_refusal(&name, &entry))
                .or_else(|| mcp_add_refusal(&cwd, &scope, &name, true))
            {
                console::cli_error!("{refusal}");
                return Ok(1);
            }
            mcp::add_server(&cwd, &scope, &name, &entry)?;
            if let Some(secret) = &secret {
                if let Err(warning) = cmd_mcp_client_secret::save(&name, &entry, secret) {
                    eprintln!("{}", cli_mark(CliGlyph::Warning, &cmd_mcp_client_secret::save_failure(&warning)));
                }
            }
            if kind == "stdio" {
                let separator = if args.is_empty() { "" } else { " " };
                println!("Added stdio MCP server {name} with command: {shown}{separator}{} to {scope} config", args.join(" "));
            } else {
                let label = if kind == "sse" { "SSE" } else { "HTTP" };
                println!("Added {label} MCP server {name} with URL: {shown} to {scope} config");
                if let Some(headers) = &headers {
                    // The stored headers keep their values; the echo masks
                    // the ones whose names look sensitive.
                    let shown: serde_json::Map<String, Value> = headers
                        .iter()
                        .map(|(key, value)| {
                            let value = if sensitive_header_name(key) { json!("[REDACTED]") } else { value.clone() };
                            (key.clone(), value)
                        })
                        .collect();
                    println!("Headers: {}", serde_json::to_string_pretty(&shown)?);
                }
            }
            print_file_modified(&cwd, &scope);
            Ok(0)
        }
        McpCommand::AddJson { name, json, scope, client_secret } => {
            let scope = scope.unwrap_or_else(|| "local".into());
            if !valid_mcp_scope(&scope) {
                console::cli_error!("Invalid scope: {scope}. Must be one of: local, user, project, dynamic, enterprise, claudeai, managed, agent");
                return Ok(1);
            }
            let json = if json == "-" {
                match mcp::desktop_import::read_json_from_stdin() {
                    Ok(text) => text,
                    Err(error) => {
                        console::cli_error!("{}", cli_mark(CliGlyph::Cross, &error));
                        return Ok(1);
                    }
                }
            } else {
                json
            };
            if let Some(refusal) = mcp_add_refusal(&cwd, &scope, &name, false).or_else(mcp::policy::add_scope_refusal) {
                console::cli_error!("{refusal}");
                return Ok(1);
            }
            let parsed: Value = match serde_json::from_str::<Value>(&json) {
                Ok(value) => value,
                Err(_) => {
                    console::cli_error!("{}", mcp::add_json_invalid(None));
                    return Ok(1);
                }
            };
            if !parsed.is_object() {
                console::cli_error!("{}", mcp::add_json_invalid(Some(&parsed)));
                return Ok(1);
            }
            let remote = matches!(parsed.get("type").and_then(Value::as_str), Some("sse" | "http" | "streamable-http"));
            let secret = if client_secret
                && remote
                && parsed.get("url").is_some_and(Value::is_string)
                && parsed.get("oauth").is_some_and(|oauth| oauth.is_object() && oauth.get("clientId").is_some())
            {
                match cmd_mcp_client_secret::read() {
                    Ok(secret) => Some(secret),
                    Err(error) => {
                        console::cli_error!("{}", cli_mark(CliGlyph::Cross, &error));
                        return Ok(1);
                    }
                }
            } else {
                None
            };
            let kind = match parsed.get("type").and_then(Value::as_str) {
                Some("streamable-http") => "http",
                Some(declared) => declared,
                None => "stdio",
            };
            if serde_json::from_value::<mcp::ServerConfig>(parsed.clone()).is_err() {
                console::cli_error!("{}", mcp::add_json_invalid(Some(&parsed)));
                return Ok(1);
            }
            if let Some(refusal) = mcp::policy::add_refusal(&name, &parsed).or_else(|| mcp_add_refusal(&cwd, &scope, &name, true)) {
                console::cli_error!("{refusal}");
                return Ok(1);
            }
            mcp::add_server(&cwd, &scope, &name, &parsed)?;
            if let (Some(secret), true) = (&secret, remote) {
                let server = json!({"type": if parsed["type"] == "sse" { "sse" } else { "http" }, "url": parsed["url"]});
                if let Err(warning) = cmd_mcp_client_secret::save(&name, &server, secret) {
                    eprintln!("{}", cli_mark(CliGlyph::Warning, &cmd_mcp_client_secret::save_failure(&warning)));
                }
            }
            println!("Added {kind} MCP server {name} to {scope} config");
            Ok(0)
        }
        McpCommand::AddFromClaudeDesktop { scope } => {
            let scope = scope.unwrap_or_else(|| "local".into());
            if !valid_mcp_scope(&scope) {
                console::cli_error!("Invalid scope: {scope}. Must be one of: local, user, project, dynamic, enterprise, claudeai, managed, agent");
                return Ok(1);
            }
            Ok(mcp::desktop_import::run(&cwd, &scope).await)
        }
        McpCommand::Get { name } => {
            let choices = mcp::McpjsonChoices::load(&cwd);
            let loaded = mcp::load_for_get(&cwd, &name, &choices);
            let Some((_, source)) = loaded.order.iter().find(|(key, _)| key == &name) else {
                let mut names = Vec::new();
                let mut pending = false;
                for (key, source) in loaded.order {
                    if source == "project" && !choices.approved(&key) {
                        pending = true;
                    } else {
                        names.push(key);
                    }
                }
                let message = mcp_not_found(&name, &names);
                const APPROVAL: &str = ".mcp.json servers are awaiting approval — run `claude` in this directory to review them.";
                if pending && names.is_empty() {
                    console::cli_error!("No MCP server named \"{name}\". {APPROVAL}");
                } else if pending {
                    console::cli_error!("{message} ({APPROVAL})");
                } else {
                    console::cli_error!("{message}");
                }
                return Ok(1);
            };
            let config = &loaded.servers[&name];
            let scope = if source == "plugin" { "dynamic" } else { source.as_str() };
            // Sections the stored entry does not carry are left out entirely,
            // so the shape is read from the file the server was written to.
            let stored = stored_server(&cwd, scope, &name);
            println!("{name}:");
            println!("  Scope: {}", scope_label(scope));
            let rejected = scope == "project" && choices.disabled.contains(&name);
            let health = if rejected {
                mcp::ServerHealth { status: mcp_rejected_status(crate::plugin_list::marks::Marks::now()), issue: None }
            } else {
                mcp::check_server(&name, config, mcp::policy::Scope::of_source(source)).await
            };
            println!("  Status: {}", health.status);
            if let Some(issue) = &health.issue {
                println!("  Issue: {issue}");
            }
            let stdio = config.transport_name() == "stdio";
            let redacted = stdio && !matches!(scope, "enterprise" | "managed" | "local" | "user" | "project");
            println!("  Type: {}", config.transport_name());
            if let Some(command) = &config.command {
                if stored_present(stored.as_ref(), "command", true) {
                    println!("  Command: {}", if redacted { "stdio" } else { command.as_str() });
                }
            }
            if !config.args.is_empty() && stored_present(stored.as_ref(), "args", true) {
                let joined = if redacted { String::new() } else { config.args.join(" ") };
                if joined.is_empty() {
                    println!("  Args:");
                } else {
                    println!("  Args: {joined}");
                }
            }
            if let Some(url) = &config.url {
                println!("  URL: {}", if scope == "managed" { mcp::managed_url_display(url) } else { url.clone() });
            }
            let env = stdio.then(|| stored_section(stored.as_ref(), "env", &config.env)).flatten();
            if let Some(env) = env {
                println!("  Environment:");
                for (key, value) in env {
                    if redacted || sensitive_header_name(&key) {
                        println!("    {key}=[REDACTED]");
                    } else {
                        println!("    {key}={value}");
                    }
                }
            }
            let headers = (!stdio).then(|| stored_section(stored.as_ref(), "headers", &config.headers)).flatten();
            if let Some(headers) = headers {
                println!("  Headers:");
                for (key, value) in headers {
                    let shown = if scope == "managed" {
                        mcp::ORGANIZATION_VALUE
                    } else if sensitive_header_name(&key) {
                        "[REDACTED]"
                    } else {
                        &value
                    };
                    println!("    {key}: {shown}");
                }
            }
            // `OAuth:` names what the entry configures, never the values.
            if config.url.is_some() && config.transport_name() != "ws" {
                let oauth = config.extra.get("oauth");
                let client_id = oauth.and_then(|oauth| oauth.get("clientId")).is_some_and(|id| id.as_str().is_some_and(|id| !id.is_empty()));
                let callback_port = oauth.and_then(|oauth| oauth.get("callbackPort")).filter(|port| !port.is_null() && port.as_u64() != Some(0));
                if client_id || callback_port.is_some() {
                    let mut parts = Vec::new();
                    if client_id {
                        parts.push("client_id configured".to_string());
                        if mcp_oauth::client_secret_configured(&name, config) {
                            parts.push("client_secret configured".to_string());
                        }
                    }
                    if let Some(port) = callback_port {
                        parts.push(format!("callback_port {port}"));
                    }
                    println!("  OAuth: {}", parts.join(", "));
                }
            }
            if scope == "managed" {
                println!("\nThis server is provided by your organization's managed settings and cannot be removed locally.");
            } else if scope == "enterprise" {
                println!("\nTo remove this server, edit {}", mcp::enterprise_config_path().display());
            } else if scope != "dynamic" {
                println!("\nTo remove this server, run: claude mcp remove {name} -s {scope}");
            }
            Ok(0)
        }
        McpCommand::List { .. } => {
            let loaded = mcp::load_inner(&cwd, &[]);
            if mcp::policy::local_servers_disabled() {
                eprintln!("{}", cli_mark(CliGlyph::Warning, mcp::policy::LOCAL_SERVERS_BLOCKED));
            }
            if loaded.servers.is_empty() {
                println!("No MCP servers configured. Use `claude mcp add` to add a server.");
                for line in mcp::diagnostics_lines(&cwd) {
                    println!("{line}");
                }
                return Ok(0);
            }
            println!("Checking MCP server health…\n");
            let checks = futures_util::future::join_all(loaded.order.iter().map(|(name, source)| {
                let config = &loaded.servers[name];
                async move { (name, source, config, mcp::check_server(name, config, mcp::policy::Scope::of_source(source)).await) }
            })).await;
            for (name, source, config, health) in checks {
                let detail = match (&config.url, config.transport_name().as_str()) {
                    (Some(url), kind @ ("http" | "sse" | "ws")) => {
                        let url = if source == "managed" { mcp::managed_url_display(url) } else { url.clone() };
                        format!("{url} ({})", kind.to_uppercase())
                    }
                    _ => describe_server(config),
                };
                let line = match &health.issue {
                    Some(issue) => format!("{} — {issue}", health.status),
                    None => health.status.clone(),
                };
                println!("{name}: {detail} - {line}");
            }
            for line in mcp::diagnostics_lines(&cwd) {
                println!("{line}");
            }
            Ok(0)
        }
        McpCommand::Remove { name, scope } => {
            // Without `-s` the server is looked up in the three writable
            // scopes; it must be in exactly one.
            let explicit = scope.is_some();
            let scope = match scope {
                Some(scope) => {
                    if !valid_mcp_scope(&scope) {
                        console::cli_error!("Invalid scope: {scope}. Must be one of: local, user, project, dynamic, enterprise, claudeai, managed, agent");
                        return Ok(1);
                    }
                    let missing = match scope.as_str() {
                        "project" => format!("No MCP server named \"{name}\" in .mcp.json"),
                        "user" | "local" => format!("No MCP server named \"{name}\" in {scope} scope"),
                        _ => {
                            console::cli_error!("Cannot remove MCP server from scope: {scope}");
                            return Ok(1);
                        }
                    };
                    if !scope_servers(&cwd, &scope).contains_key(&name) {
                        console::cli_error!("{}", mcp::remove_not_found(&name, missing));
                        return Ok(1);
                    }
                    scope
                }
                None => {
                    let found: Vec<&str> = ["local", "project", "user"]
                        .into_iter()
                        .filter(|scope| scope_servers(&cwd, scope).contains_key(&name))
                        .collect();
                    match found.as_slice() {
                        [] => {
                            let mut names: Vec<String> = Vec::new();
                            for scope in ["local", "project", "user"] {
                                for key in scope_servers(&cwd, scope).into_keys() {
                                    if !names.contains(&key) {
                                        names.push(key);
                                    }
                                }
                            }
                            console::cli_error!("{}", mcp::remove_not_found(&name, mcp_not_found(&name, &names)));
                            return Ok(1);
                        }
                        [only] => (*only).to_string(),
                        several => {
                            eprintln!("MCP server \"{name}\" exists in multiple scopes:");
                            for scope in several {
                                eprintln!("  - {} ({})", scope_label(scope), scope_file_text(&cwd, scope));
                            }
                            if shell_safe_name(&name) {
                                eprintln!("\nTo remove from a specific scope, use:");
                                for scope in several {
                                    eprintln!("  claude mcp remove {name} -s {scope}");
                                }
                            } else {
                                eprintln!("\nSpecify a scope with -s to remove from a specific one.");
                            }
                            return Ok(1);
                        }
                    }
                }
            };
            mcp::remove_server(&cwd, &scope, &name)?;
            if explicit {
                println!("Removed MCP server {name} from {scope} config");
            } else {
                println!("Removed MCP server \"{name}\" from {scope} config");
            }
            print_file_modified(&cwd, &scope);
            Ok(0)
        }
        McpCommand::ResetProjectChoices => {
            let key = config::project_config_key(&cwd);
            config::transact_global_raw(|root| {
                if let Some(project) = root
                    .get_mut("projects")
                    .and_then(Value::as_object_mut)
                    .and_then(|projects| projects.get_mut(&key))
                    .and_then(Value::as_object_mut)
                {
                    project.remove("enabledMcpjsonServers");
                    project.remove("disabledMcpjsonServers");
                    project.remove("enableAllProjectMcpServers");
                }
                Ok(())
            })?;
            if config::local_settings_file(&cwd).is_file() {
                for key in ["enabledMcpjsonServers", "disabledMcpjsonServers", "enableAllProjectMcpServers"] {
                    config::set_local_path(&cwd, &[key], None);
                }
            }
            println!(
                "{}",
                cli_mark(CliGlyph::Tick, "Project-scoped (.mcp.json) server approvals and rejections stored for this project have been reset.")
            );
            for line in mcp::reset_choices_disclosure(&cwd) {
                println!("{line}");
            }
            Ok(0)
        }
        McpCommand::Login { name, rest } => Ok(mcp_login::login(&name, &rest).await),
        McpCommand::Logout { name } => Ok(mcp_login::logout(&name).await),
        McpCommand::Serve { rest } => Ok(mcp_serve::run(&rest).await),
        McpCommand::Xaa { rest } => Ok(mcp_login::xaa::run(&rest).await),
    }
}

/// Whether `security` can be started at all. A keychain read that failed
/// only because the tool is missing or denied (a sandbox) found no login
/// ("Not logged in"); one that ran and failed (a locked keychain, a timeout)
/// is a credential store that could not be read. Asked only after a read failed.
fn keychain_tool_starts() -> bool {
    security_started(&crate::keychain::security(&["help"], None))
}

fn security_started(run: &crate::keychain::Run) -> bool {
    run.exit.is_some() || run.timed_out || run.signalled
}


fn describe_command(config: &mcp::ServerConfig) -> String {
    match &config.command {
        Some(command) if config.args.is_empty() => command.clone(),
        Some(command) => format!("{command} {}", config.args.join(" ")),
        None => config.args.join(" "),
    }
}

const MCP_SCOPES: &[&str] = &[
    "local",
    "user",
    "project",
    "dynamic",
    "enterprise",
    "claudeai",
    "managed",
    "agent",
];

fn valid_mcp_scope(scope: &str) -> bool {
    MCP_SCOPES.contains(&scope)
}

fn parse_mcp_headers(values: &[String]) -> Result<serde_json::Map<String, Value>, String> {
    let mut headers = serde_json::Map::new();
    for value in values {
        let Some((name, rest)) = value.split_once(':') else {
            return Err(format!("Invalid header format: \"{value}\". Expected format: \"Header-Name: value\""));
        };
        let name = name.trim_matches(session_title::js_space);
        if name.is_empty() {
            return Err(format!("Invalid header: \"{value}\". Header name cannot be empty."));
        }
        let rest = rest.trim_matches(session_title::js_space);
        headers.insert(name.to_string(), Value::String(rest.to_string()));
    }
    Ok(headers)
}

fn shell_safe_name(name: &str) -> bool {
    let mut chars = name.chars();
    chars.next().is_some_and(|first| first.is_ascii_alphanumeric() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | '@' | '-'))
}

fn mcp_display_url(text: &str) -> String {
    if let Ok(url) = reqwest::Url::parse(text) {
        if url.host_str().is_some_and(|host| !host.is_empty()) {
            let tail = format!(
                "{}{}{}",
                url.path(),
                url.query().map_or(String::new(), |query| format!("?{query}")),
                url.fragment().map_or(String::new(), |fragment| format!("#{fragment}")),
            );
            if (!url.username().is_empty() || url.password().is_some()) && tail.contains('@') {
                return "[redacted URL]".into();
            }
            let mut shown = url;
            let _ = shown.set_username("");
            let _ = shown.set_password(None);
            shown.set_query(None);
            shown.set_fragment(None);
            let shown = shown.as_str();
            return shown.strip_suffix('/').unwrap_or(shown).to_string();
        }
    }
    let cut = text.find(['?', '#']).map_or(text, |end| &text[..end]);
    cut.rfind('@').map_or(cut, |at| &cut[at + 1..]).to_string()
}

fn js_port_number(text: &str) -> Option<u64> {
    static EXPONENT: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(r"^[+-]?(\d+(\.\d*)?|\.\d+)[eE][+-]?\d+$").expect("exponent pattern")
    });
    let text = text.trim_matches(session_title::js_space);
    let grouped = |text: &str| -> Option<String> {
        let unsigned = text.strip_prefix(['+', '-']).unwrap_or(text);
        let lead = unsigned.chars().take_while(char::is_ascii_digit).count();
        if !(1..=3).contains(&lead) {
            return None;
        }
        let separator = unsigned[lead..].chars().next().filter(|c| matches!(*c, '_' | ',' | '\u{a0}' | '\u{202f}' | ' '))?;
        let groups = unsigned[lead..].split(separator).skip(1);
        let mut count = 0;
        for group in groups {
            if group.len() != 3 || !group.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            count += 1;
        }
        (count > 0).then(|| text.chars().filter(|c| !matches!(*c, '_' | ',' | '\u{a0}' | '\u{202f}' | ' ')).collect())
    };
    let parse_int = |text: &str| -> Option<f64> {
        let (sign, unsigned) = match text.strip_prefix('-') {
            Some(rest) => (-1.0, rest),
            None => (1.0, text.strip_prefix('+').unwrap_or(text)),
        };
        let digits: String = unsigned.chars().take_while(char::is_ascii_digit).collect();
        digits.parse::<f64>().ok().map(|value| sign * value)
    };
    let short = text.encode_utf16().count() <= 32;
    let value = (if short && EXPONENT.is_match(text) {
        text.parse::<f64>().ok().filter(|value| value.fract() == 0.0)
    } else if let Some(plain) = short.then(|| grouped(text)).flatten() {
        parse_int(&plain)
    } else {
        parse_int(text)
    })?;
    (value.is_finite() && value.fract() == 0.0 && value > 0.0 && value <= 65535.0).then_some(value as u64)
}

fn parse_mcp_env(values: &[String]) -> Result<serde_json::Map<String, Value>, String> {
    let mut env = serde_json::Map::new();
    for value in values {
        match value.split_once('=') {
            Some((name, rest)) if !name.is_empty() => {
                env.insert(name.to_string(), Value::String(rest.to_string()));
            }
            _ => {
                return Err(format!(
                    "Invalid environment variable format: {value}, environment variables should be added as: -e KEY1=value1 -e KEY2=value2"
                ))
            }
        }
    }
    Ok(env)
}

fn sensitive_header_name(name: &str) -> bool {
    static SENSITIVE: std::sync::LazyLock<regex::Regex> = std::sync::LazyLock::new(|| {
        regex::Regex::new(
            r"(?i-u)api[_-]?key|secret|token|password|passwd|credential|bearer|authorization|auth[_-]?header|memory[_-]?request[_-]?mac|cookie|session[_-]?(?:id|key)|connection[_-]?string|(?:private|ssh|encryption|signing|access|deploy|master|license)[_-]?key|client[_-]?secret",
        )
        .expect("sensitive header pattern")
    });
    let ignorable = |c: char| {
        matches!(
            c,
            '\u{ad}' | '\u{34f}' | '\u{61c}' | '\u{115f}' | '\u{1160}' | '\u{17b4}' | '\u{17b5}'
                | '\u{180b}'..='\u{180f}' | '\u{200b}'..='\u{200f}' | '\u{202a}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{2800}' | '\u{3164}' | '\u{fe00}'..='\u{fe0f}'
                | '\u{ffa0}' | '\u{fff0}'..='\u{fffb}' | '\u{feff}' | '\u{600}'..='\u{605}'
                | '\u{6dd}' | '\u{70f}' | '\u{890}' | '\u{891}' | '\u{8e2}' | '\u{e0000}'..='\u{e0fff}'
        )
    };
    let visible: String = name.chars().filter(|&c| !ignorable(c)).collect();
    SENSITIVE.is_match(&visible)
}

fn scope_servers(cwd: &Path, scope: &str) -> BTreeMap<String, Value> {
    let Some(root) = read_json_file(&mcp::scope_path(cwd, scope)) else {
        return BTreeMap::new();
    };
    let servers = if scope == "local" {
        root.get("projects")
            .and_then(|projects| projects.get(config::project_config_key(cwd)))
            .and_then(|project| project.get("mcpServers"))
    } else {
        root.get("mcpServers")
    };
    servers
        .and_then(Value::as_object)
        .map(|map| map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

fn stored_server(cwd: &Path, scope: &str, name: &str) -> Option<Value> {
    if scope == "managed" {
        return mcp::managed_server(name);
    }
    if scope == "enterprise" {
        return mcp::enterprise_server(name);
    }
    scope_servers(cwd, scope).get(name).cloned()
}

fn stored_present(stored: Option<&Value>, key: &str, fallback: bool) -> bool {
    stored.map_or(fallback, |raw| raw.get(key).is_some())
}

fn stored_section(
    stored: Option<&Value>,
    key: &str,
    fallback: &BTreeMap<String, String>,
) -> Option<Vec<(String, String)>> {
    match stored {
        Some(raw) => raw.get(key).and_then(Value::as_object).filter(|map| !map.is_empty()).map(|map| {
            map.iter()
                .map(|(k, v)| (k.clone(), v.as_str().map(str::to_string).unwrap_or_else(|| v.to_string())))
                .collect()
        }),
        None => (!fallback.is_empty()).then(|| {
            fallback
                .iter()
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        }),
    }
}

fn describe_server(config: &mcp::ServerConfig) -> String {
    config
        .url
        .clone()
        .unwrap_or_else(|| describe_command(config))
}

fn scope_label(scope: &str) -> &'static str {
    match scope {
        "project" => "Project config (shared via .mcp.json)",
        "user" => "User config (available in all your projects)",
        "managed" => "Managed settings (provided by your organization)",
        "enterprise" => "Enterprise config (managed by your organization)",
        "dynamic" => "Dynamic config (from command line)",
        _ => "Local config (private to you in this project)",
    }
}

fn mcp_add_refusal(cwd: &Path, scope: &str, name: &str, name_checked: bool) -> Option<String> {
    if !name_checked {
        return name
            .bytes()
            .any(|byte| !(byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')))
            .then(|| format!("Invalid name {name}. Names can only contain letters, numbers, hyphens, and underscores."));
    }
    match scope {
        "project" | "user" | "local" if scope_servers(cwd, scope).contains_key(name) => Some(if scope == "project" {
            format!("MCP server {name} already exists in .mcp.json")
        } else {
            format!("MCP server {name} already exists in {scope} config")
        }),
        "project" | "user" | "local" => None,
        other => Some(format!("Cannot add MCP server to scope: {other}")),
    }
}

fn scope_file_text(cwd: &Path, scope: &str) -> String {
    let path = mcp::scope_path(cwd, scope);
    if scope == "local" {
        format!("{} [project: {}]", path.display(), cwd.display())
    } else {
        path.display().to_string()
    }
}

fn print_file_modified(cwd: &Path, scope: &str) {
    println!("File modified: {}", scope_file_text(cwd, scope));
}

fn mcp_not_found(name: &str, configured: &[String]) -> String {
    let target: Vec<_> = name.chars().collect();
    let closest = configured.iter()
        .map(|candidate| (suggestion::distance(&target, candidate.chars(), 2, true), candidate))
        .filter(|(distance, _)| *distance <= 2)
        .min();
    if let Some((_, candidate)) = closest {
        return format!("No MCP server named \"{name}\". Did you mean \"{candidate}\"? Run `claude mcp list` to see all.");
    }
    if configured.is_empty() {
        return format!("No MCP server named \"{name}\". Run `claude mcp add` to add one.");
    }
    const SHOWN: usize = 8;
    let mut names: Vec<_> = configured.iter().map(String::as_str).collect();
    let more = if names.len() > SHOWN {
        names.select_nth_unstable(SHOWN);
        names.truncate(SHOWN);
        format!(" (and {} more \u{2014} run `claude mcp list` to see all)", configured.len() - SHOWN)
    } else {
        String::new()
    };
    names.sort_unstable();
    format!("No MCP server named \"{name}\". Configured servers: {}{more}", names.join(", "))
}

#[cfg(test)]
mod subcommand_edge_tests {
    use super::*;

    fn args(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| word.to_string()).collect()
    }

    #[test]
    fn mcp_xaa_reaches_its_handler_only_behind_the_gate() {
        let words = args(&["mcp", "xaa", "show"]);
        assert_eq!(mcp_xaa_argv(&words, false), ["mcp", "xaa", "show"]);
        assert_eq!(mcp_xaa_argv(&words, true), ["mcp", MCP_XAA_COMMAND, "show"]);
        assert_eq!(mcp_xaa_argv(&args(&["mcp", "add", "xaa", "cmd"]), true), ["mcp", "add", "xaa", "cmd"]);
        let parsed = Cli::try_parse_from(["claude", "mcp", MCP_XAA_COMMAND, "setup", "--issuer", "https://idp.example"]).unwrap();
        assert!(matches!(
            parsed.command,
            Some(Command::Mcp { action: McpCommand::Xaa { ref rest } }) if rest == &args(&["setup", "--issuer", "https://idp.example"])
        ));
        assert!(Cli::try_parse_from(["claude", "mcp", "xaa", "show"]).is_err());
    }


    #[test]
    fn a_keychain_tool_that_never_started_is_no_login_rather_than_an_unreadable_store() {
        let run = |exit: Option<i32>, timed_out: bool, signalled: bool| crate::keychain::Run { exit, timed_out, signalled, stdout: String::new(), stderr: String::new() };
        assert!(!security_started(&run(None, false, false)));
        assert!(security_started(&run(Some(36), false, false)));
        assert!(security_started(&run(None, true, false)));
        assert!(security_started(&run(None, false, true)));
    }

    #[test]
    fn eval_targets_are_operands_not_unknown_commands() {
        let surface = OptionSurface::parse(include_str!("../assets/subhelp/plugin_eval.txt"));
        assert!(surface.operands);
        assert!(surface.subcommands.iter().any(|name| name == "init"));
        assert!(!OptionSurface::parse(include_str!("../assets/mcp_help.txt")).operands);
    }


    #[test]
    fn plugin_eval_init_help_selects_the_leaf_with_trailing_options() {
        let argv = args(&["plugin", "eval", "init", "--help", "--model", "haiku"]);
        let help = deeper_help(&argv[..2], &argv[2]).unwrap();
        assert!(has_command_help(&argv[3..], &OptionSurface::parse(help)));
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("assets/subhelp/plugin_eval_init.txt");
        assert_eq!(help.as_bytes(), std::fs::read(path).unwrap());
    }

    #[test]
    fn cloud_setup_flag_is_not_a_prompt_or_a_prompt_option_value() {
        let surface = OptionSurface::main_surface();
        let setup = |words: &[&str]| option_occurrences(&args(words), &surface).iter().any(|(name, _)| name == "run-setup-script");
        assert!(setup(&["-p", "--run-setup-script"]));
        assert!(!setup(&["--", "--run-setup-script"]));
        assert!(!setup(&["--system-prompt", "--run-setup-script"]));
    }

    #[test]
    fn import_shortcut_takes_only_option_prefixes_and_import_words() {
        let split = |words: &[&str]| {
            let words = args(words);
            import_shortcut(&words).map(|(prefix, rest)| (prefix.to_vec(), rest.to_vec()))
        };
        assert_eq!(split(&["import"]), Some((vec![], vec![])));
        assert_eq!(split(&["--model", "haiku", "import", "codex", "--yes=abc"]), Some((args(&["--model", "haiku"]), args(&["codex", "--yes=abc"]))));
        assert_eq!(split(&["--model", "haiku", "import"]), None);
        assert_eq!(split(&["hello", "import", "codex"]), None);
        assert_eq!(split(&["--help", "import"]), None);
        assert_eq!(split(&["import", "foo"]), None);
    }

    #[test]
    fn callback_ports_follow_the_reference_number_reading() {
        assert_eq!(js_port_number(" 8080 "), Some(8080));
        assert_eq!(js_port_number("8e3"), Some(8000));
        assert_eq!(js_port_number("8.5e1"), Some(85));
        assert_eq!(js_port_number("8,080"), Some(8080));
        assert_eq!(js_port_number("8080abc"), Some(8080));
        assert_eq!(js_port_number("1.5e0"), None);
        assert_eq!(js_port_number("8,08"), Some(8));
        assert_eq!(js_port_number("0"), None);
        assert_eq!(js_port_number("65536"), None);
        assert_eq!(js_port_number("abc"), None);
    }

    #[test]
    fn not_found_suggests_within_two_edits_then_lists_eight() {
        let names = args(&["linear", "github"]);
        assert_eq!(
            mcp_not_found("githb", &names),
            "No MCP server named \"githb\". Did you mean \"github\"? Run `claude mcp list` to see all."
        );
        assert!(mcp_not_found("abc", &args(&["acc", "aac"])).contains("Did you mean \"aac\"?"));
        let many: Vec<String> = (0..10).rev().map(|n| format!("server-{n:02}")).collect();
        assert_eq!(
            mcp_not_found("zzzzzzzz", &many),
            "No MCP server named \"zzzzzzzz\". Configured servers: server-00, server-01, server-02, server-03, server-04, server-05, server-06, server-07 (and 2 more \u{2014} run `claude mcp list` to see all)"
        );
    }

    #[test]
    fn default_rules_splice_once_and_fill_empty_sections() {
        let shipped = vec![json!("A"), json!("B")];
        assert_eq!(with_default_rules(&[], &shipped), shipped);
        let custom = args(&["x", "$defaults", "y", "$defaults"]);
        assert_eq!(with_default_rules(&custom, &shipped), vec![json!("x"), json!("A"), json!("B"), json!("y")]);
    }

    #[test]
    fn label_filter_reads_the_label_before_colon_or_bracket() {
        let defaults = json!({
            "allow": ["Git Push [scoped]: push", "**Gitlab** thing: x", "Other: y"],
            "soft_deny": [],
            "hard_deny": [],
            "environment": [],
        });
        let kept = auto_mode_by_label(&defaults, "GIT");
        assert_eq!(kept["allow"], json!(["Git Push [scoped]: push", "**Gitlab** thing: x"]));
        assert_eq!(auto_mode_by_label(&defaults, "git push: anything")["allow"], json!(["Git Push [scoped]: push"]));
    }
}

#[allow(dead_code)]
fn read_json_file(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    serde_json::from_str(&text).ok()
}

#[allow(dead_code)]
fn btree_servers(value: &Value) -> BTreeMap<String, Value> {
    value
        .get("mcpServers")
        .and_then(|v| v.as_object())
        .map(|map| map.iter().map(|(k, v)| (k.clone(), v.clone())).collect())
        .unwrap_or_default()
}

#[cfg(test)]
mod print_wind_down_tests {
    use super::*;

    #[test]
    fn a_one_shot_run_stops_its_background_work_at_the_ceiling() {
        let dir = std::env::temp_dir().join(format!("print-wind-down-{}", uuid::Uuid::new_v4().simple()));
        std::fs::create_dir_all(&dir).unwrap();
        let rt = Arc::new(Runtime::for_test(&dir));
        let cfg = PrintConfig {
            format: OutputFormat::Text, include_partial: false, verbose: false, include_hook_events: false,
            max_budget_usd: None, max_turns: None, session_id: "test".into(), model: "claude-haiku-5-5".into(), init_model: None,
            cwd: dir.clone(), additional_dirs: Vec::new(), permission_mode: "default".into(), auth_source: "none".into(),
            mcp_servers: Vec::new(), print_init: false, bare: false, announced_tools: Vec::new(), hold_result: true,
            stream_input: false, origin: None, output_style: "default".into(), local: None, inventory: None,
            disable_slash_commands: false,
        };
        let wait = |ceiling: Option<std::time::Duration>| {
            let id = format!("r{}", uuid::Uuid::new_v4().simple());
            rt.task_started(crate::tools::TaskInfo {
                task_id: id.clone(), run_id: "run".into(), description: "cloud".into(),
                task_type: "remote_agent".into(), subagent_type: None,
            });
            let ender = {
                let rt = rt.clone();
                std::thread::spawn(move || {
                    std::thread::sleep(std::time::Duration::from_millis(300));
                    rt.task_finished(&id);
                })
            };
            let mut swept = false;
            let mut host = HostWatch::new(false);
            let mut announced = std::collections::HashSet::new();
            tokio::runtime::Builder::new_current_thread().enable_all().build().unwrap().block_on(wait_for_tasks(
                &rt, &cfg, ceiling, std::time::Instant::now(), false, &mut swept, &mut host, &mut announced,
            ));
            ender.join().unwrap();
            assert!(rt.running_tasks().is_empty(), "the wait lasts until the work has ended");
            swept
        };
        assert!(wait(Some(std::time::Duration::from_millis(10))));
        assert!(!wait(None), "a ceiling of 0 waits indefinitely");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
