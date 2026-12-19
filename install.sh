#!/bin/sh
# Installer for dario (claude-rust native Rust build) on macOS and Linux.
#
# Usage:
#   sh install.sh --local target/release/claude --no-alias-claude
#
# Options (or env vars):
#   --dir <path>          Install directory (default: ~/.local/bin; env: DARIO_INSTALL_DIR)
#   --alias-claude        Also link 'claude' -> 'dario' without prompting (env: DARIO_ALIAS_CLAUDE=1)
#   --no-alias-claude     Do not prompt to link 'claude' (env: DARIO_ALIAS_CLAUDE=0)
#   --local <binary>      Install a trusted local binary (required unless uninstalling)
#   --uninstall           Remove dario (and restore backed-up claude if linked by us)
#   -h, --help            Show this help

set -eu

BIN_NAME="dario"
ALIAS_NAME="claude"
INSTALL_DIR="${DARIO_INSTALL_DIR:-$HOME/.local/bin}"
ALIAS_CLAUDE="${DARIO_ALIAS_CLAUDE:-ask}"
LOCAL_BIN=""
UNINSTALL=0

say() { printf '%s\n' "$*"; }
err() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Install $BIN_NAME (native Rust build of Claude Code) to \$HOME/.local/bin/$BIN_NAME.

Usage:
  sh install.sh --local <binary> [options]
  sh install.sh --uninstall [--dir <path>]

Options:
  --dir <path>          Install directory (default: \$HOME/.local/bin)
  --alias-claude        Also launch $BIN_NAME when running '$ALIAS_NAME' (replaces Claude Code)
  --no-alias-claude     Install '$BIN_NAME' only; skip the '$ALIAS_NAME' prompt
  --local <binary>      Install a trusted local binary
  --uninstall           Uninstall '$BIN_NAME' and restore any backed-up '$ALIAS_NAME'
  -h, --help            Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version|--version=*)
      err "Remote installation is disabled. Build from source and use --local <binary>." ;;
    --dir)
      [ "$#" -ge 2 ] || err "--dir requires a value"
      INSTALL_DIR="$2"; shift 2 ;;
    --dir=*)
      INSTALL_DIR="${1#*=}"; shift ;;
    --alias-claude)
      ALIAS_CLAUDE="1"; shift ;;
    --no-alias-claude)
      ALIAS_CLAUDE="0"; shift ;;
    --local)
      [ "$#" -ge 2 ] || err "--local requires a path"
      [ -n "$2" ] || err "--local requires a path"
      LOCAL_BIN="$2"; shift 2 ;;
    --local=*)
      LOCAL_BIN="${1#*=}"; [ -n "$LOCAL_BIN" ] || err "--local requires a path"; shift ;;
    --uninstall)
      UNINSTALL=1; shift ;;
    -h|--help)
      usage; exit 0 ;;
    *)
      err "unknown option: $1 (run with --help)" ;;
  esac
done

case "$ALIAS_CLAUDE" in
  1|true|yes|y|Y) ALIAS_CLAUDE="1" ;;
  0|false|no|n|N) ALIAS_CLAUDE="0" ;;
  ask|"") ALIAS_CLAUDE="ask" ;;
  *) err "invalid DARIO_ALIAS_CLAUDE value: $ALIAS_CLAUDE (use 1, 0, or ask)" ;;
esac

points_to_dario() {
  link_path="$1"
  dario_path="$2"
  [ -L "$link_path" ] || return 1
  target=$(readlink "$link_path" 2>/dev/null || true)
  [ "$target" = "$dario_path" ] || [ "$target" = "$BIN_NAME" ] || [ "$target" = "./$BIN_NAME" ]
}

do_uninstall() {
  dario_path="$INSTALL_DIR/$BIN_NAME"
  alias_path="$INSTALL_DIR/$ALIAS_NAME"
  backup_path="$INSTALL_DIR/$ALIAS_NAME.claude-code.bak"

  if [ -e "$dario_path" ] || [ -L "$dario_path" ]; then
    rm -f "$dario_path"
    say "Removed $dario_path"
  else
    say "$dario_path is not installed."
  fi

  if points_to_dario "$alias_path" "$dario_path"; then
    rm -f "$alias_path"
    say "Removed $alias_path symlink."
    if [ -e "$backup_path" ] || [ -L "$backup_path" ]; then
      mv "$backup_path" "$alias_path"
      say "Restored original $ALIAS_NAME from $backup_path"
    fi
  fi
}

if [ "$UNINSTALL" -eq 1 ]; then
  do_uninstall
  exit 0
fi

[ -n "$LOCAL_BIN" ] || err "Remote installation is disabled. Build from source and use --local <binary>."
[ -f "$LOCAL_BIN" ] && [ -s "$LOCAL_BIN" ] || err "local binary missing or empty: $LOCAL_BIN"

# Keep staging private and on the destination filesystem for atomic rename.
mkdir -p "$INSTALL_DIR"
DEST="$INSTALL_DIR/$BIN_NAME"
[ ! -d "$DEST" ] || err "install destination is a directory: $DEST"
TMP_DIR=$(mktemp -d "$INSTALL_DIR/.dario-install.XXXXXXXX")
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT
trap 'exit 1' INT TERM
STAGE="$TMP_DIR/$BIN_NAME"

cp "$LOCAL_BIN" "$STAGE"
chmod 755 "$STAGE"
mv -f "$STAGE" "$DEST"
say "Installed $BIN_NAME from $LOCAL_BIN -> $DEST"

# Optional: also install 'claude' symlink pointing to 'dario' (replaces Claude Code).
find_existing_claude() {
  IFS=:
  for dir in $PATH; do
    [ -n "$dir" ] || dir="."
    cand="$dir/$ALIAS_NAME"
    if [ -x "$cand" ] || [ -L "$cand" ]; then
      printf '%s' "$cand"
      return 0
    fi
  done
  return 1
}

EXISTING_CLAUDE=$(find_existing_claude || true)
ALIAS_DEST="$INSTALL_DIR/$ALIAS_NAME"
BACKUP_DEST="$INSTALL_DIR/$ALIAS_NAME.claude-code.bak"

WANT_ALIAS=0
if [ "$ALIAS_CLAUDE" = "1" ]; then
  WANT_ALIAS=1
elif [ "$ALIAS_CLAUDE" = "0" ]; then
  WANT_ALIAS=0
else
  # Ask interactively when a terminal is reachable (even under `curl ... | sh`).
  TTY_IN=""
  if [ -t 0 ]; then
    TTY_IN="/dev/stdin"
  elif [ -r /dev/tty ] && [ -w /dev/tty ]; then
    TTY_IN="/dev/tty"
  fi

  if [ -n "$TTY_IN" ]; then
    say ""
    if [ -n "$EXISTING_CLAUDE" ] && ! points_to_dario "$EXISTING_CLAUDE" "$DEST"; then
      say "Existing '$ALIAS_NAME' found at: $EXISTING_CLAUDE"
    fi
    printf "Also launch %s when you run '%s'? (replaces Claude Code) [y/N]: " "$BIN_NAME" "$ALIAS_NAME" > /dev/tty 2>/dev/null || \
      printf "Also launch %s when you run '%s'? (replaces Claude Code) [y/N]: " "$BIN_NAME" "$ALIAS_NAME"
    REPLY=""
    if IFS= read -r REPLY < "$TTY_IN"; then
      case "$REPLY" in
        y|Y|yes|YES|Yes) WANT_ALIAS=1 ;;
        *)               WANT_ALIAS=0 ;;
      esac
    fi
  else
    say "Tip: re-run with --alias-claude if you also want '$ALIAS_NAME' to launch $BIN_NAME."
  fi
fi

if [ "$WANT_ALIAS" -eq 1 ]; then
  if [ -e "$ALIAS_DEST" ] || [ -L "$ALIAS_DEST" ]; then
    if ! points_to_dario "$ALIAS_DEST" "$DEST"; then
      mv -f "$ALIAS_DEST" "$BACKUP_DEST"
      say "Backed up existing $ALIAS_DEST -> $BACKUP_DEST"
    fi
  fi
  ln -sf "$BIN_NAME" "$ALIAS_DEST"
  say "Linked $ALIAS_DEST -> $DEST (running '$ALIAS_NAME' now launches $BIN_NAME)"

  # Warn if another 'claude' appears earlier in PATH than INSTALL_DIR.
  FIRST_CLAUDE=$(find_existing_claude || true)
  if [ -n "$FIRST_CLAUDE" ] && [ "$FIRST_CLAUDE" != "$ALIAS_DEST" ]; then
    say "Note: '$FIRST_CLAUDE' appears before '$INSTALL_DIR' in your PATH."
    say "      Put '$INSTALL_DIR' first in PATH so '$ALIAS_NAME' resolves to $BIN_NAME:"
    say "        export PATH=\"$INSTALL_DIR:\$PATH\""
  fi
  say "Undo anytime: sh install.sh --uninstall (or: rm -f \"$ALIAS_DEST\")"
fi

# PATH hint if INSTALL_DIR is not on PATH.
case ":$PATH:" in
  *":$INSTALL_DIR:"*) ;;
  *)
    say ""
    say "Add $INSTALL_DIR to your PATH to run '$BIN_NAME':"
    say "  export PATH=\"$INSTALL_DIR:\$PATH\""
    ;;
esac

say ""
say "Done. Run '$BIN_NAME' to start."
