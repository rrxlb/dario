#!/bin/sh
# Installer for dario (claude-rust native Rust build) on macOS and Linux.
#
# Usage:
#   sh install.sh --local target/release/claude --no-alias-claude
#
# Options (or env vars):
#   --version <tag>       Release tag to install (default: latest; env: DARIO_VERSION)
#   --dir <path>          Install directory (default: ~/.local/bin; env: DARIO_INSTALL_DIR)
#   --alias-claude        Also link 'claude' -> 'dario' without prompting (env: DARIO_ALIAS_CLAUDE=1)
#   --no-alias-claude     Do not prompt to link 'claude' (env: DARIO_ALIAS_CLAUDE=0)
#   --local <binary>      Install from a local binary file instead of downloading
#   --uninstall           Remove dario (and restore backed-up claude if linked by us)
#   -h, --help            Show this help

set -eu

REPO="${DARIO_REPO:-rrxlb/dario}"
BIN_NAME="dario"
ALIAS_NAME="claude"
INSTALL_DIR="${DARIO_INSTALL_DIR:-$HOME/.local/bin}"
VERSION="${DARIO_VERSION:-latest}"
ALIAS_CLAUDE="${DARIO_ALIAS_CLAUDE:-ask}"
LOCAL_BIN=""
UNINSTALL=0

say() { printf '%s\n' "$*"; }
err() { printf 'error: %s\n' "$*" >&2; exit 1; }

usage() {
  cat <<EOF
Install $BIN_NAME (native Rust build of Claude Code) to \$HOME/.local/bin/$BIN_NAME.

Usage:
  sh install.sh [options]

Options:
  --version <tag>       Release tag (e.g. v2.1.337) or "latest" (default: latest)
  --dir <path>          Install directory (default: \$HOME/.local/bin)
  --alias-claude        Also launch $BIN_NAME when running '$ALIAS_NAME' (replaces Claude Code)
  --no-alias-claude     Install '$BIN_NAME' only; skip the '$ALIAS_NAME' prompt
  --local <binary>      Install from a local binary path instead of GitHub Releases
  --uninstall           Uninstall '$BIN_NAME' and restore any backed-up '$ALIAS_NAME'
  -h, --help            Show this help
EOF
}

while [ "$#" -gt 0 ]; do
  case "$1" in
    --version)
      [ "$#" -ge 2 ] || err "--version requires a value"
      VERSION="$2"; shift 2 ;;
    --version=*)
      VERSION="${1#*=}"; shift ;;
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

detect_platform() {
  os=$(uname -s)
  arch=$(uname -m)

  case "$os" in
    Darwin) os_key="darwin" ;;
    Linux)  os_key="linux" ;;
    *)      err "unsupported OS: $os (use install.ps1 on Windows)" ;;
  esac

  case "$arch" in
    arm64|aarch64) arch_key="arm64" ;;
    x86_64|amd64)  arch_key="x64" ;;
    *)             err "unsupported architecture: $arch" ;;
  esac

  if [ "$os_key" = "linux" ]; then
    # Detect musl (Alpine, Void musl, static containers) vs glibc.
    is_musl=0
    if [ -f /etc/alpine-release ]; then
      is_musl=1
    elif command -v ldd >/dev/null 2>&1; then
      if ldd --version 2>&1 | grep -qi musl; then
        is_musl=1
      fi
    elif [ ! -e /lib/ld-linux-x86-64.so.2 ] && [ ! -e /lib/ld-linux-aarch64.so.1 ] && [ ! -e /lib64/ld-linux-x86-64.so.2 ]; then
      is_musl=1
    fi
    if [ "$is_musl" -eq 1 ]; then
      printf '%s-%s-musl' "$os_key" "$arch_key"
      return
    fi
  fi

  printf '%s-%s' "$os_key" "$arch_key"
}

sha256_file() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  elif command -v openssl >/dev/null 2>&1; then
    openssl dgst -sha256 "$1" | awk '{print $NF}'
  else
    err "need sha256sum, shasum, or openssl to verify download checksum"
  fi
}

fetch() {
  url="$1"
  out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fLsS --retry 3 --retry-delay 1 -o "$out" "$url"
  elif command -v wget >/dev/null 2>&1; then
    wget -qO "$out" "$url"
  else
    err "need curl or wget to download $url"
  fi
}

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

# Keep staging private and on the destination filesystem for atomic rename.
mkdir -p "$INSTALL_DIR"
DEST="$INSTALL_DIR/$BIN_NAME"
[ ! -d "$DEST" ] || err "install destination is a directory: $DEST"
TMP_DIR=$(mktemp -d "$INSTALL_DIR/.dario-install.XXXXXXXX")
cleanup() { rm -rf "$TMP_DIR"; }
trap cleanup EXIT
trap 'exit 1' INT TERM
STAGE="$TMP_DIR/$BIN_NAME"

if [ -n "$LOCAL_BIN" ]; then
  [ -f "$LOCAL_BIN" ] || err "local binary not found: $LOCAL_BIN"
  cp "$LOCAL_BIN" "$STAGE"
  chmod 755 "$STAGE"
  mv -f "$STAGE" "$DEST"
  say "Installed $BIN_NAME from $LOCAL_BIN -> $DEST"
else
  PLATFORM=$(detect_platform)
  ASSET="claude-$PLATFORM"
  if [ "$VERSION" = "latest" ]; then
    BASE_URL="https://github.com/$REPO/releases/latest/download"
  else
    case "$VERSION" in
      v*) TAG="$VERSION" ;;
      *)  TAG="v$VERSION" ;;
    esac
    BASE_URL="https://github.com/$REPO/releases/download/$TAG"
  fi

  say "Installing $BIN_NAME ($PLATFORM, $VERSION) -> $DEST"

  SUMS_FILE="$TMP_DIR/SHA256SUMS"
  fetch "$BASE_URL/SHA256SUMS" "$SUMS_FILE" || err "failed to fetch $BASE_URL/SHA256SUMS"

  USE_ZST=0
  if command -v zstd >/dev/null 2>&1 && grep -q "  $ASSET.zst$" "$SUMS_FILE"; then
    USE_ZST=1
  fi

  if [ "$USE_ZST" -eq 1 ]; then
    DL_NAME="$ASSET.zst"
  else
    DL_NAME="$ASSET"
  fi

  EXPECTED_SHA=$(awk -v f="$DL_NAME" '$2 == f {print $1; exit}' "$SUMS_FILE")
  [ -n "$EXPECTED_SHA" ] || err "no checksum for $DL_NAME in SHA256SUMS"

  DL_FILE="$TMP_DIR/$DL_NAME"
  fetch "$BASE_URL/$DL_NAME" "$DL_FILE" || err "failed to download $BASE_URL/$DL_NAME"

  ACTUAL_SHA=$(sha256_file "$DL_FILE")
  [ "$ACTUAL_SHA" = "$EXPECTED_SHA" ] || err "checksum mismatch for $DL_NAME (expected $EXPECTED_SHA, got $ACTUAL_SHA)"

  if [ "$USE_ZST" -eq 1 ]; then
    zstd -dq -o "$STAGE" "$DL_FILE"
  else
    mv "$DL_FILE" "$STAGE"
  fi
  chmod 755 "$STAGE"
  mv -f "$STAGE" "$DEST"
  say "Installed $BIN_NAME -> $DEST (sha256 verified)"
fi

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
