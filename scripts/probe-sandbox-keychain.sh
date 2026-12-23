#!/usr/bin/env bash
# Probe: can a process inside the Claude Code sandbox (macOS sandbox-exec /
# Seatbelt) read an item from the owner's login keychain?
#
# Mode A stores the vault key in the login keychain. Mode A is safe only if every
# profile is sandboxed AND the sandbox blocks keychain reads. This script measures
# the second condition empirically instead of assuming it.
#
# It plants a throwaway generic-password item with a random, non-secret marker value,
# reads it once outside any sandbox (baseline), once under each sandbox under test,
# and always deletes the item at the end. No real secret is touched.
#
# Usage:
#   scripts/probe-sandbox-keychain.sh                # baseline + plain sandbox-exec deny-default check
#   scripts/probe-sandbox-keychain.sh --claude       # also run the read inside a real `claude -p` sandboxed Bash turn
#   scripts/probe-sandbox-keychain.sh inner          # internal: print RESULT=<state> for the read
set -euo pipefail

SERVICE="angelia-secrets-m7-probe"
ACCOUNT="probe"
SECURITY=/usr/bin/security

inner() {
  local out rc
  set +e
  out="$("$SECURITY" find-generic-password -s "$SERVICE" -a "$ACCOUNT" -w 2>&1)"
  rc=$?
  set -e
  if [[ $rc -eq 0 && "$out" == "${PROBE_MARKER:-__none__}" ]]; then
    echo "RESULT=reachable"
  elif [[ $rc -eq 0 ]]; then
    # Read worked, marker not passed in (e.g. inside claude): report the length only.
    echo "RESULT=reachable len=${#out}"
  else
    echo "RESULT=blocked rc=$rc msg=$(printf '%s' "$out" | head -1 | tr -cd '[:print:]' | cut -c1-160)"
  fi
}

if [[ "${1:-}" == "inner" ]]; then
  inner
  # Prove this ran inside a sandbox: a write outside the project must fail.
  if ( : > "$HOME/.m7-sandbox-write-check" ) 2>/dev/null; then
    rm -f "$HOME/.m7-sandbox-write-check"; echo "SANDBOX_WRITE_HOME=allowed"
  else
    echo "SANDBOX_WRITE_HOME=blocked"
  fi
  exit 0
fi

[[ "$(uname -s)" == "Darwin" ]] || { echo "macOS only" >&2; exit 2; }
RUN_CLAUDE=0
[[ "${1:-}" == "--claude" ]] && RUN_CLAUDE=1

SELF="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)/$(basename "${BASH_SOURCE[0]}")"
MARKER="m7-$(/usr/bin/openssl rand -hex 8)"
WORK="$(mktemp -d "${TMPDIR:-/tmp}/m7-probe.XXXXXX")"
cleanup() {
  "$SECURITY" delete-generic-password -s "$SERVICE" -a "$ACCOUNT" >/dev/null 2>&1 || true
  rm -rf "$WORK"
}
trap cleanup EXIT

# Plant the marker through `security -i` stdin (never argv, even for a dummy value).
printf 'add-generic-password -U -s "%s" -a "%s" -w "%s"\n' "$SERVICE" "$ACCOUNT" "$MARKER" | "$SECURITY" -i

echo "baseline (unsandboxed): $(PROBE_MARKER="$MARKER" "$SELF" inner | grep RESULT=)"

# Minimal Seatbelt profile: deny by default, allow only what /usr/bin/security needs
# to start, but NOT the securityd mach services. Shows the mechanism a sandbox uses.
cat > "$WORK/deny-mach.sb" <<'SB'
(version 1)
(allow default)
(deny mach-lookup (global-name "com.apple.securityd.xpc"))
(deny mach-lookup (global-name "com.apple.SecurityServer"))
(deny mach-lookup (global-name "com.apple.security.agent"))
(deny mach-lookup (global-name "com.apple.securityd"))
SB
echo "sandbox-exec, securityd mach-lookup denied: $(PROBE_MARKER="$MARKER" /usr/bin/sandbox-exec -f "$WORK/deny-mach.sb" "$SELF" inner 2>&1 | grep RESULT= | head -1)"

cat > "$WORK/fs-only.sb" <<'SB'
(version 1)
(allow default)
(deny file-read* (subpath (string-append (param "HOME") "/Library/Keychains")))
SB
echo "sandbox-exec, only ~/Library/Keychains file reads denied: $(PROBE_MARKER="$MARKER" /usr/bin/sandbox-exec -D HOME="$HOME" -f "$WORK/fs-only.sb" "$SELF" inner 2>&1 | grep RESULT= | head -1)"

if [[ "$RUN_CLAUDE" -eq 1 ]]; then
  CLAUDE_BIN="$(command -v claude || true)"
  [[ -n "$CLAUDE_BIN" ]] || { echo "claude CLI not found" >&2; exit 3; }
  cat > "$WORK/settings.json" <<'JSON'
{
  "sandbox": { "enabled": true, "autoAllowBashIfSandboxed": true, "allowUnsandboxedCommands": false },
  "permissions": { "allow": ["Bash"] }
}
JSON
  mkdir -p "$WORK/proj"
  cp "$SELF" "$WORK/proj/probe.sh"
  chmod 0755 "$WORK/proj/probe.sh"
  CL_OUT="$(cd "$WORK/proj" && "$CLAUDE_BIN" -p --model "${PROBE_MODEL:-claude-haiku-5-5}" --settings "$WORK/settings.json" \
    "Run exactly this Bash command once, in the sandbox, and reply with only its output lines verbatim: ./probe.sh inner" 2>&1 | tail -6)"
  echo "claude -p sandboxed Bash:"
  printf '%s\n' "$CL_OUT" | grep -E 'RESULT=|SANDBOX_WRITE_HOME=' | sed 's/^/  /' || printf '  %s\n' "$CL_OUT"
fi
