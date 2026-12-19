#!/usr/bin/env bash
# Exercise the documented local installation path without touching the real PATH.
set -euo pipefail
root=$(mktemp -d "${TMPDIR:-/tmp}/dario-install-test.XXXXXXXX")
trap 'rm -rf -- "$root"' EXIT
dir="$root/local bin [test]"
mkdir "$dir"
export DARIO_ALIAS_CLAUDE=1

case "$(uname -s)" in
  MINGW*|MSYS*)
    ext=.exe
    installer=(pwsh.exe -NoProfile -NonInteractive -File ./install.ps1 -Dir "$(cygpath -aw "$dir")" -NoPathUpdate)
    local_args=(-NoAliasClaude -Local)
    uninstall=-Uninstall
    ;;
  *)
    ext=
    installer=(sh install.sh --dir "$dir")
    local_args=(--no-alias-claude --local)
    uninstall=--uninstall
    ;;
esac

alias_path="$dir/claude$ext"
dest="$dir/dario$ext"
printf 'original' > "$alias_path"
printf 'first' > "$root/first$ext"
printf 'second' > "$root/second$ext"
"${installer[@]}" "${local_args[@]}" "$root/first$ext"
cmp "$root/first$ext" "$dest"
# Neither legacy environment overrides nor CLI flags can fetch unsigned binaries.
if DARIO_REPO=example/untrusted DARIO_VERSION=latest "${installer[@]}" 2>/dev/null; then
  echo "Installer accepted a remote source" >&2
  exit 1
fi
: > "$root/empty$ext"
if "${installer[@]}" "${local_args[@]}" "$root/empty$ext" 2>/dev/null; then
  echo "Installer accepted an empty binary" >&2
  exit 1
fi
cmp "$root/first$ext" "$dest"
[[ $(cat "$alias_path") == original ]]
if "${installer[@]}" "${local_args[@]}" "$root/missing$ext" 2>/dev/null; then
  echo "Installer accepted a missing binary" >&2
  exit 1
fi
cmp "$root/first$ext" "$dest"
"${installer[@]}" "${local_args[@]}" "$root/second$ext"
cmp "$root/second$ext" "$dest"
[[ $(cat "$alias_path") == original ]]
"${installer[@]}" "$uninstall"
[[ ! -e $dest && $(cat "$alias_path") == original ]]
