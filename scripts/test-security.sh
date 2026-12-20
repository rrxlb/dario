#!/usr/bin/env bash
# Run from the repository root. Extra arguments are Cargo options, e.g. --release.
set -euo pipefail

# Scope the temporary profile to the test process. Cargo and compiler
# wrappers still need their normal home directories to locate the toolchain.
if [[ ${1:-} == --run ]]; then
  shift
  sandbox=$(mktemp -d "${TMPDIR:-/tmp}/dario-security.XXXXXXXX")
  trap 'rm -rf -- "$sandbox"' EXIT
  mkdir -p "$sandbox/cfg" "$sandbox/xdg"

  # Keep the real profile and provider settings out of this run.
  unset ANTHROPIC_API_KEY ANTHROPIC_AUTH_TOKEN ANTHROPIC_BASE_URL ANTHROPIC_CUSTOM_HEADERS
  unset CLAUDE_CODE_OAUTH_TOKEN CLAUDE_CODE_OAUTH_REFRESH_TOKEN CLAUDE_SECURESTORAGE_CONFIG_DIR
  unset DARIO_ALLOW_PLAINTEXT_CREDENTIALS
  export HOME="$sandbox" USERPROFILE="$sandbox"
  export CLAUDE_CONFIG_DIR="$sandbox/cfg" XDG_CONFIG_HOME="$sandbox/xdg"

  # Only the dedicated Linux CI lane requests a fresh network namespace.
  # Drop privileges before starting any repository code inside it.
  if [[ ${DARIO_TEST_ISOLATED:-0} == 1 ]]; then
    sudo -n unshare --net -- /bin/bash -ceu '
      ip link set lo up
      exec setpriv --reuid="$1" --regid="$2" --clear-groups --no-new-privs \
        /usr/bin/python3 -I -B "$3" "$4" --trace
    ' bash "$(id -u)" "$(id -g)" "$PWD/tests/security/network.py" "$(realpath "$1")"
  fi

  "$@"
  exit
fi

# Reuse the native Apple Silicon test executable built in a separate job.
# Keep one filter list and the same isolated profile for both entry points.
if [[ ${1:-} == --binary ]]; then
  [[ $# == 2 && -x "$2" ]] || { echo "Expected one executable test binary" >&2; exit 2; }
  suite=(bash scripts/test-security.sh --run "$2")
else
  suite=(cargo test --locked --bin claude "$@"
    --config 'target."cfg(all())".runner=["bash","scripts/test-security.sh","--run"]' --)
fi

# The credential store cache and several sign-in stubs are process-wide.
"${suite[@]}" --test-threads=1 \
  api::security::properties:: \
  api::credential_origin:: \
  api::custom_headers_tests:: \
  api::custom_headers_helper:: \
  api::stream_drain_tests::skip_auth_defers_tier_checks_until_bedrock_refuses_twice \
  api::stream_drain_tests::telemetry_off_announces_a_long_retry_before_sleeping \
  api::sdk_log:: \
  api::lane::tests:: \
  config::settings_guards:: \
  config::project_env:: \
  skills::install_probe_tests::a_kept_install_probe_gives_way_to_each_change_it_was_read_from \
  config::global_root_shared_tests:: \
  permissions::write_guard::tests::claude_folder_and_settings_are_guarded_but_worktrees_are_not \
  sandbox::tests::the_known_credential_stores_stay_hidden_unless_a_trusted_preset_turns_the_list_off \
  mcp::task_store::tests::redirected_task_records_are_refused \
  sandbox::network::tests::the_deny_list_wins_and_strict_mode_never_asks \
  doctor_line_tests:: \
  security_settings:: \
  privacy:: \
  tui::upload_consent:: \
  execution_policy:: \
  keychain:: \
  mcp_oauth:: \
  oauth::tests:: \
  gateway_signin::tests:: \
  startup_fetch::tests::connector_notice \
  http_custom_credentials_ \
  cross_origin_redirect_cannot_ \
  configured_get_redirects_keep_secrets_on_origin_only \
  reader_runs_only_after_sandbox_verification \
  updater::tests:: \
  cmd_update::tests::github \
  release_verify::tests:: \
  api_key_approval_uses_the_whole_key \
  wif::tests:: \
  gateway_discovery_rejects_a_different_port_before_connecting
