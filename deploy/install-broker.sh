#!/bin/bash
# Linux installer for the Angelia Secrets Broker (Mode C). macOS runs Mode A only
# (mode: "local", no installer).
#
# Hardening: the body is one compound command (bash parses it all before running
# any of it); as root, PATH is fixed and python3 is /usr/bin/python3; the source tree is
# snapshotted once (no symlinks, O_NOFOLLOW) and never read again; parents are created
# with explicit modes, not the umask; every existing parent must be root-owned and not
# group/world writable; node must sit on a root-owned path.
{
set -euo pipefail
umask 077
if [[ "$EUID" -eq 0 ]]; then
  export PATH=/usr/sbin:/usr/bin:/sbin:/bin
  unset BASH_ENV ENV CDPATH PYTHONPATH PYTHONHOME NODE_OPTIONS NODE_PATH
fi

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
SOURCE_DIR="$(cd "$SCRIPT_DIR/.." && pwd -P)"

if [[ "$(uname -s)" == "Darwin" ]]; then
  printf 'install-broker error: %s\n' 'the separate-user broker is Linux only; macOS runs Mode A (plugins.secrets.config.mode: "local"), nothing to install' >&2
  exit 1
fi

PREFIX=""
INSTALL_DIR="/opt/angelia-secrets"
ETC_DIR="/etc/angelia-secrets"
STATE_DIR="/var/lib/angelia-secrets"
BIN_DIR="/usr/local/bin"
NODE_BIN=""
ANGELIA_USER="angelia"
AGENT_GROUP="angelia"
BROKER_USER="angelia-secrets"
RUNNER_USER="angelia-secrets-run"
ORIGIN_GROUP="angelia-origin"
DAEMON_UNIT="angelia.service"
INSTALL_DAEMON=0
LOGIN_BROWSER=0
UNINSTALL_LOGIN=0
LOGIN_USER=""
CHROME_BIN=""
DRY_RUN=0
SKIP_SYSTEMD=0
ENABLE_UNITS=0
ALLOW_NONROOT=0

usage() {
  cat <<'EOF'
Usage: install-broker.sh [OPTIONS]

Idempotently installs the 3-boundary Angelia Secrets Broker (`angelia-secrets`)
and pinned config/script layout on Linux. macOS runs Mode A only and refuses this
installer.

Options:
  --source <dir>         Source repository directory (default: repo root)
  --prefix <dir>         Target rootfs prefix for isolated/test installs (default: /)
  --install-dir <path>   Broker install directory (default: /opt/angelia-secrets)
  --etc-dir <path>       Policy & pinned scripts directory (default: /etc/angelia-secrets)
  --state-dir <path>     Broker private 0700 state directory (default: /var/lib/angelia-secrets)
  --bin-dir <path>       Admin wrapper bin directory (default: /usr/local/bin)
  --node-bin <path>      Path to Node.js >=24.7.0 binary (default: /usr/bin/node)
  --angelia-user <user>  Angelia daemon OS user (default: angelia)
  --agent-group <group>  Group allowed to connect to agent.sock (default: angelia)
  --broker-user <user>   Broker OS user (default: angelia-secrets)
  --runner-user <user>   3rd unprivileged script-runner OS user (default: angelia-secrets-run)
  --origin-group <group> Shared group for turn-origin.sock (default: angelia-origin)
  --daemon-unit <unit>   Angelia system systemd unit name (default: angelia.service)
  --daemon               Also install the Angelia daemon as a system unit (not started). Refuses when
                         /usr/bin/angelia or /etc/angelia/routing.yaml is missing or not safe with root
  --login-browser        Also install the login browser service (needs Google Chrome from the .deb).
                         A later run keeps it up to date without this option.
  --login-user <user>    Login browser OS user (default: angelia-login-browser)
  --chrome-bin <path>    Chrome program (default: /opt/google/chrome/chrome)
  --uninstall-login-browser
                         Remove the login browser service and its user, and do nothing else
  --dry-run              Print planned actions without writing files or modifying users
  --skip-systemd         Do not invoke systemd-tmpfiles or systemctl
  --enable               Enable and start sockets and service via systemctl
  --allow-nonroot        Permit unprivileged install ONLY when --prefix <dir> is set
  -h, --help             Show this help
EOF
}

die() {
  printf 'install-broker error: %s\n' "$*" >&2
  exit 1
}

validate_unix_name() {
  local val="$1"
  local label="$2"
  if [[ ! "$val" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; then
    die "invalid $label name: $val"
  fi
  if [[ "$val" == "root" || "$val" == "wheel" || "$val" == "nobody" || "$val" == "nogroup" ]]; then
    die "forbidden $label name: $val"
  fi
}

validate_unit_name() {
  local val="$1"
  if [[ -z "$val" || "$val" == -* || "$val" == .* || "$val" == *".."* || "$val" == */* ]]; then
    die "invalid --daemon-unit: $val"
  fi
  if [[ ! "$val" =~ ^[a-zA-Z0-9@_.-]+$ ]]; then
    die "invalid --daemon-unit characters: $val"
  fi
}

validate_abs_path() {
  local val="$1"
  local label="$2"
  if [[ -z "$val" || "${val:0:1}" != "/" ]]; then
    die "$label must be an absolute path: $val"
  fi
  if [[ "$val" == *$'\n'* || "$val" == *$'\r'* ]]; then
    die "$label contains newline characters"
  fi
  if [[ ! "$val" =~ ^/[A-Za-z0-9/_.,+@=-]+$ ]] && [[ "$val" != "/" ]]; then
    die "$label contains unsafe characters: $val"
  fi
  if [[ "$val" =~ (^|/)\.\.(/|$) ]]; then
    die "$label must not contain '..' segments: $val"
  fi
  if [[ "$val" != "/" && "$val" == */ ]]; then
    die "$label must not end with a trailing slash: $val"
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --source) [[ $# -ge 2 ]] || die "--source requires a value"; SOURCE_DIR="$2"; shift 2 ;;
    --prefix) [[ $# -ge 2 ]] || die "--prefix requires a value"; PREFIX="$2"; shift 2 ;;
    --install-dir) [[ $# -ge 2 ]] || die "--install-dir requires a value"; INSTALL_DIR="$2"; shift 2 ;;
    --etc-dir) [[ $# -ge 2 ]] || die "--etc-dir requires a value"; ETC_DIR="$2"; shift 2 ;;
    --state-dir) [[ $# -ge 2 ]] || die "--state-dir requires a value"; STATE_DIR="$2"; shift 2 ;;
    --bin-dir) [[ $# -ge 2 ]] || die "--bin-dir requires a value"; BIN_DIR="$2"; shift 2 ;;
    --node-bin) [[ $# -ge 2 ]] || die "--node-bin requires a value"; NODE_BIN="$2"; shift 2 ;;
    --angelia-user) [[ $# -ge 2 ]] || die "--angelia-user requires a value"; ANGELIA_USER="$2"; shift 2 ;;
    --agent-group) [[ $# -ge 2 ]] || die "--agent-group requires a value"; AGENT_GROUP="$2"; shift 2 ;;
    --broker-user) [[ $# -ge 2 ]] || die "--broker-user requires a value"; BROKER_USER="$2"; shift 2 ;;
    --runner-user) [[ $# -ge 2 ]] || die "--runner-user requires a value"; RUNNER_USER="$2"; shift 2 ;;
    --origin-group) [[ $# -ge 2 ]] || die "--origin-group requires a value"; ORIGIN_GROUP="$2"; shift 2 ;;
    --daemon-unit) [[ $# -ge 2 ]] || die "--daemon-unit requires a value"; DAEMON_UNIT="$2"; shift 2 ;;
    --daemon) INSTALL_DAEMON=1; shift ;;
    --login-browser) LOGIN_BROWSER=1; shift ;;
    --login-user) [[ $# -ge 2 ]] || die "--login-user requires a value"; LOGIN_USER="$2"; shift 2 ;;
    --chrome-bin) [[ $# -ge 2 ]] || die "--chrome-bin requires a value"; CHROME_BIN="$2"; shift 2 ;;
    --uninstall-login-browser) UNINSTALL_LOGIN=1; shift ;;
    --dry-run) DRY_RUN=1; shift ;;
    --skip-systemd) SKIP_SYSTEMD=1; shift ;;
    --enable) ENABLE_UNITS=1; shift ;;
    --allow-nonroot) ALLOW_NONROOT=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) die "unknown argument: $1" ;;
  esac
done

validate_abs_path "$SOURCE_DIR" "--source"
[[ -d "$SOURCE_DIR" && ! -L "$SOURCE_DIR" ]] || die "--source is not a real directory: $SOURCE_DIR"

if [[ -n "$PREFIX" ]]; then
  validate_abs_path "$PREFIX" "--prefix"
  if [[ "$PREFIX" == "/" ]]; then
    PREFIX=""
  fi
fi

if [[ "$ALLOW_NONROOT" -eq 1 && -z "$PREFIX" ]]; then
  die "--allow-nonroot requires a non-root --prefix <dir>"
fi

validate_abs_path "$INSTALL_DIR" "--install-dir"
validate_abs_path "$ETC_DIR" "--etc-dir"
validate_abs_path "$STATE_DIR" "--state-dir"
validate_abs_path "$BIN_DIR" "--bin-dir"
validate_unix_name "$ANGELIA_USER" "--angelia-user"
validate_unix_name "$AGENT_GROUP" "--agent-group"
validate_unix_name "$BROKER_USER" "--broker-user"
validate_unix_name "$RUNNER_USER" "--runner-user"
validate_unix_name "$ORIGIN_GROUP" "--origin-group"
validate_unit_name "$DAEMON_UNIT" "--daemon-unit"

# Enforce strict 3-boundary separation across users and groups.
if [[ "$ANGELIA_USER" == "$BROKER_USER" || "$ANGELIA_USER" == "$RUNNER_USER" || "$BROKER_USER" == "$RUNNER_USER" ]]; then
  die "angelia-user, broker-user, and runner-user must be three distinct OS accounts"
fi
if [[ "$ORIGIN_GROUP" == "$BROKER_USER" || "$ORIGIN_GROUP" == "$RUNNER_USER" || "$ORIGIN_GROUP" == "$ANGELIA_USER" || "$ORIGIN_GROUP" == "$AGENT_GROUP" ]]; then
  die "origin-group ($ORIGIN_GROUP) must be a dedicated group distinct from agent, broker, and runner users/groups"
fi
if [[ "$BROKER_USER" == "$AGENT_GROUP" || "$RUNNER_USER" == "$AGENT_GROUP" ]]; then
  die "agent-group ($AGENT_GROUP) must differ from the broker and runner users (their groups could reach agent.sock)"
fi

# The login browser: an earlier install keeps its user and its Chrome, and is renewed with the broker.
LOGIN_UNIT_FILE="$PREFIX/etc/systemd/system/angelia-login-browser.service"
LOGIN_SOCKET_FILE="$PREFIX/etc/systemd/system/angelia-login-browser.socket"
LOGIN_SESSION_SOCKET_FILE="$PREFIX/etc/systemd/system/angelia-login-session.socket"
LOGIN_ASKED="$LOGIN_BROWSER"
LOGIN_COMMENT="Angelia login browser"
if [[ -f "$LOGIN_UNIT_FILE" && ! -L "$LOGIN_UNIT_FILE" ]]; then
  installed_user="$(sed -n 's/^User=//p' "$LOGIN_UNIT_FILE")"
  if [[ -n "$LOGIN_USER" && "$LOGIN_USER" != "$installed_user" ]]; then
    die "the login browser is installed for user $installed_user; run --uninstall-login-browser first"
  fi
  LOGIN_USER="$installed_user"
  [[ -n "$CHROME_BIN" ]] || CHROME_BIN="$(sed -n 's/^Environment=ANGELIA_LOGIN_CHROME=//p' "$LOGIN_UNIT_FILE")"
  [[ "$UNINSTALL_LOGIN" -eq 1 ]] || LOGIN_BROWSER=1
fi
[[ -n "$LOGIN_USER" ]] || LOGIN_USER="angelia-login-browser"
[[ -n "$CHROME_BIN" ]] || CHROME_BIN="/opt/google/chrome/chrome"
validate_unix_name "$LOGIN_USER" "--login-user"
validate_abs_path "$CHROME_BIN" "--chrome-bin"
for other in "$ANGELIA_USER" "$AGENT_GROUP" "$BROKER_USER" "$RUNNER_USER" "$ORIGIN_GROUP"; do
  [[ "$LOGIN_USER" != "$other" ]] || die "login-user ($LOGIN_USER) must be its own account"
done

OS_NAME="$(uname -s)"
if [[ "$OS_NAME" != "Linux" ]]; then
  die "unsupported operating system: $OS_NAME"
fi

if [[ "$UNINSTALL_LOGIN" -eq 1 ]]; then
  # Before the checks of node and the source: a removal needs neither.
  say_or_run() {
    if [[ "$DRY_RUN" -eq 1 ]]; then printf '[dry-run] %s\n' "$*"; else "$@"; fi
  }
  if [[ "$DRY_RUN" -eq 0 && "$(id -u)" -ne 0 && "$ALLOW_NONROOT" -eq 0 ]]; then
    die "must run as root (use sudo), or pass --dry-run"
  fi
  # Accounts have no prefix: root would delete the real one.
  [[ "$(id -u)" -ne 0 || -z "$PREFIX" ]] || die "--prefix is for unprivileged test installs; run it without sudo"
  if [[ "$SKIP_SYSTEMD" -eq 0 && -z "$PREFIX" ]]; then
    # An install that stopped half way can have left only one of the two files.
    [[ ! -e "$LOGIN_SOCKET_FILE" ]] || say_or_run systemctl disable --now angelia-login-browser.socket
    [[ ! -e "$LOGIN_SESSION_SOCKET_FILE" ]] || say_or_run systemctl disable --now angelia-login-session.socket
    [[ ! -e "$LOGIN_UNIT_FILE" ]] || say_or_run systemctl stop angelia-login-browser.service
  fi
  # Only an account with this installer's own mark: one that was there before stays.
  login_account="$(getent passwd "$LOGIN_USER" || true)"
  if [[ -n "$login_account" && "$(cut -d: -f5,6 <<<"$login_account")" == "$LOGIN_COMMENT:/nonexistent" ]]; then
    say_or_run userdel "$LOGIN_USER"
  elif [[ -n "$login_account" ]]; then
    printf 'The account %s was not made by this installer, so it stays.\n' "$LOGIN_USER"
  fi
  say_or_run rm -f "$LOGIN_UNIT_FILE" "$LOGIN_SOCKET_FILE" "$LOGIN_SESSION_SOCKET_FILE"
  if [[ "$SKIP_SYSTEMD" -eq 0 && -z "$PREFIX" ]]; then
    say_or_run systemctl daemon-reload
  fi
  [[ ! -d "$LOGIN_UNIT_FILE.d" ]] || printf 'Your own settings stay in %s.\n' "$LOGIN_UNIT_FILE.d"
  printf 'The login browser is not installed (any more). Chrome and the broker are unchanged.\n'
  exit 0
fi

if [[ -z "$NODE_BIN" ]]; then
  if [[ -x /usr/bin/node ]]; then
    NODE_BIN="/usr/bin/node"
  else
    NODE_BIN="$(command -v node || true)"
  fi
fi
[[ -n "$NODE_BIN" ]] || die "node executable not found (install Node.js >=24.7.0 or pass --node-bin)"
validate_abs_path "$NODE_BIN" "--node-bin"
[[ -x "$NODE_BIN" ]] || die "--node-bin is not executable: $NODE_BIN"
if [[ "$(id -u)" -eq 0 ]]; then
  # Root runs this node and the broker unit execs it: refuse anything a non-root user
  # could swap (nvm/home installs, group/world-writable dirs, symlink chains).
  NODE_BIN="$(/usr/bin/python3 -I - "$NODE_BIN" <<'PY'
import os, stat, sys
real = os.path.realpath(sys.argv[1])
cur = '/'
for part in [p for p in real.split('/') if p]:
    st = os.lstat(cur)
    if st.st_uid != 0 or st.st_mode & 0o022:
        raise SystemExit(f"--node-bin path component is not root-owned or is group/world writable: {cur}")
    cur = os.path.join(cur, part)
st = os.lstat(cur)
if not stat.S_ISREG(st.st_mode) or st.st_uid != 0 or st.st_mode & 0o022:
    raise SystemExit(f"--node-bin must be a root-owned regular file, not group/world writable: {cur}")
print(real)
PY
)" || die "--node-bin is not on a root-owned path (install Node.js system-wide, e.g. /usr/bin/node)"
fi

"$NODE_BIN" -e 'const [M, m] = process.versions.node.split(".").map(Number); if (M < 24 || (M === 24 && m < 7)) { console.error("Node.js >= 24.7.0 required, found " + process.versions.node); process.exit(1); }'

if [[ "$(id -u)" -eq 0 ]]; then
  PY=/usr/bin/python3
else
  PY="$(command -v python3 || true)"
fi
[[ -n "$PY" && -x "$PY" ]] || die "python3 is required for broker SO_PEERCRED and cgroup setup"
python3() { "$PY" -I "$@"; }
if [[ "$DRY_RUN" -eq 0 ]]; then
  if ! command -v setpriv >/dev/null 2>&1 && [[ ! -x /usr/bin/setpriv ]] && [[ ! -x /bin/setpriv ]]; then
    die "setpriv is required on Linux for 3rd-UID capability stripping"
  fi
fi

CURRENT_UID="$(id -u)"
if [[ "$DRY_RUN" -eq 0 && "$CURRENT_UID" -ne 0 && "$ALLOW_NONROOT" -eq 0 ]]; then
  die "must run as root (use sudo), or pass --dry-run / --prefix <dir> --allow-nonroot"
fi
# --prefix is for unprivileged test installs: as root it would need the real accounts for
# chown yet skip host checks. Refuse instead of half-working.
[[ "$CURRENT_UID" -ne 0 || -z "$PREFIX" ]] || die "--prefix is for unprivileged test installs; run it without sudo"

for req in package.json bin/angelia-secrets-broker.mjs bin/angelia-secrets-admin.mjs src vendor deploy/linux/angelia-secrets.service deploy/linux/angelia-secrets-agent.socket deploy/linux/angelia-secrets-admin.socket deploy/linux/angelia-secrets-tmpfiles.conf deploy/linux/angelia-daemon.service.example deploy/linux/angelia-daemon.sh deploy/linux/policy.example.yaml bin/angelia-login-browser.mjs deploy/linux/angelia-login-browser.service deploy/linux/angelia-login-browser.socket deploy/linux/angelia-login-session.socket; do
  [[ -e "$SOURCE_DIR/$req" ]] || die "missing required source file/dir: $SOURCE_DIR/$req"
done

# Root never builds from a tree a non-root user can change (an agent turn could edit the
# checkout before the owner runs sudo). Clone the release as root first.
REQUIRE_ROOT_SRC=0
if [[ "$CURRENT_UID" -eq 0 ]]; then
  REQUIRE_ROOT_SRC=1
  python3 - "$SOURCE_DIR" "${BASH_SOURCE[0]}" <<'PY' || die "--source and this installer must be root-owned, not group/world writable, on a root-owned path (sudo git clone into e.g. /opt/src/angelia-plugin-secrets)"
import os, sys
for p in sys.argv[1:]:
    real = os.path.realpath(p)
    cur = '/'
    for part in [x for x in real.split('/') if x] + [None]:
        st = os.lstat(cur)
        if st.st_uid != 0 or st.st_mode & 0o022:
            raise SystemExit(f"not root-owned or group/world writable: {cur}")
        if part is None:
            break
        cur = os.path.join(cur, part)
PY
fi

# Snapshot the source once (no symlinks, O_NOFOLLOW reads) into a private temp dir;
# everything below reads only the snapshot, so a later swap in the checkout cannot reach root.
if [[ "$CURRENT_UID" -eq 0 ]]; then
  WORK="$(mktemp -d /var/tmp/angelia-secrets-install.XXXXXX)"
else
  WORK="$(mktemp -d "${TMPDIR:-/tmp}/angelia-secrets-install.XXXXXX")"
fi
NEW_TREE=""
OLD_TREE=""
# shellcheck disable=SC2317,SC2329 # run by the EXIT trap below (SC2317 in shellcheck <0.10, SC2329 later)
cleanup() {
  rm -rf "$WORK"
  [[ -z "$NEW_TREE" || ! -d "$NEW_TREE" ]] || rm -rf "$NEW_TREE"
  [[ -z "$OLD_TREE" || ! -d "$OLD_TREE" ]] || rm -rf "$OLD_TREE"
}
trap cleanup EXIT
chmod 0700 "$WORK"
python3 - "$SOURCE_DIR" "$WORK/src" "$REQUIRE_ROOT_SRC" <<'PY'
import os, stat, sys
src_root, dst_root, require_root = sys.argv[1], sys.argv[2], sys.argv[3] == '1'
ITEMS = ['package.json', 'bin', 'src', 'vendor', 'deploy/linux']
def copy_tree(s, t):
    st = os.lstat(s)
    if stat.S_ISLNK(st.st_mode):
        raise SystemExit(f"refusing source symlink: {s}")
    if require_root and (st.st_uid != 0 or st.st_mode & 0o022):
        raise SystemExit(f"refusing source entry not root-owned or group/world writable: {s}")
    if stat.S_ISDIR(st.st_mode):
        os.mkdir(t, 0o700)
        for e in sorted(os.listdir(s)):
            copy_tree(os.path.join(s, e), os.path.join(t, e))
        return
    if not stat.S_ISREG(st.st_mode):
        raise SystemExit(f"refusing special source file: {s}")
    fd = os.open(s, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise SystemExit(f"refusing non-regular source file: {s}")
        out = os.open(t, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        try:
            while True:
                b = os.read(fd, 1 << 20)
                if not b:
                    break
                os.write(out, b)
        finally:
            os.close(out)
    finally:
        os.close(fd)
os.mkdir(dst_root, 0o700)
for rel in ITEMS:
    os.makedirs(os.path.join(dst_root, os.path.dirname(rel)), mode=0o700, exist_ok=True)
    copy_tree(os.path.join(src_root, rel), os.path.join(dst_root, rel))
PY
SOURCE_DIR="$WORK/src"

dest_path() {
  local rel="$1"
  if [[ -z "$PREFIX" ]]; then
    printf '%s' "$rel"
  else
    printf '%s%s' "$PREFIX" "$rel"
  fi
}

check_no_symlinks_to() {
  local target="$1"
  python3 - "$PREFIX" "$target" <<'PY'
import os, sys

prefix = sys.argv[1]
target = sys.argv[2]

if prefix:
    if os.path.islink(prefix):
        raise SystemExit(f"refusing symlink at prefix: {prefix}")
    cur = prefix
    rel = os.path.relpath(target, prefix)
    if rel == '..' or rel.startswith('../'):
        raise SystemExit(f"target {target} escapes prefix {prefix}")
    parts = [p for p in rel.split(os.sep) if p and p != '.']
else:
    cur = '/'
    parts = [p for p in target.split(os.sep) if p and p != '.']

if os.path.lexists(cur) and os.path.islink(cur):
    raise SystemExit(f"refusing symlink at root: {cur}")

for part in parts:
    cur = os.path.join(cur, part)
    if os.path.lexists(cur) and os.path.islink(cur):
        raise SystemExit(f"refusing symbolic link at destination path: {cur}")
PY
}

ensure_dir_mode() {
  local target="$1"
  local mode="$2"
  local owner_spec="$3"
  local keep_existing="${4:-0}"
  local existed=0
  [[ -d "$target" && ! -L "$target" ]] && existed=1
  check_no_symlinks_to "$target"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] install -d -m %s %s && chown %s %s\n' "$mode" "$target" "$owner_spec" "$target"
    return 0
  fi
  python3 - "$PREFIX" "$target" "$CURRENT_UID" "$keep_existing" <<'PY'
import os, stat, sys

prefix, target, uid, keep = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4] == '1'
trusted = {0} if not prefix else {0, uid}
cur = prefix if prefix else '/'
rel = os.path.relpath(target, cur)
parts = [p for p in rel.split(os.sep) if p and p != '.']
for i, part in enumerate(parts):
    cur = os.path.join(cur, part)
    if os.path.lexists(cur):
        st = os.lstat(cur)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"refusing existing non-directory or symlink path: {cur}")
        if i < len(parts) - 1 or keep:
            if st.st_uid not in trusted:
                raise SystemExit(f"refusing path component not owned by root: {cur} (uid {st.st_uid})")
            if st.st_mode & 0o022:
                raise SystemExit(f"refusing group/world-writable path component: {cur}")
    else:
        # Explicit mode: umask 077 would leave a new parent 0700 and untraversable.
        os.mkdir(cur, 0o700)
        os.chmod(cur, 0o755)
PY
  # An existing system directory (/usr/local/bin, /etc/systemd/system, ...) is vetted above,
  # never re-moded or re-owned.
  [[ "$keep_existing" -eq 1 && "$existed" -eq 1 ]] && return 0
  chmod "$mode" "$target"
  safe_chown "$owner_spec" "$target"
}

safe_chown() {
  local spec="$1"
  local target="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] chown %s %s\n' "$spec" "$target"
    return 0
  fi
  local chown_bin
  chown_bin="$(command -v chown 2>/dev/null || true)"
  if [[ "$CURRENT_UID" -eq 0 ]] || { [[ -n "$chown_bin" && "$chown_bin" != "/usr/bin/chown" && "$chown_bin" != "/bin/chown" ]]; }; then
    chown "$spec" "$target"
  fi
}

safe_chown_recursive() {
  local spec="$1"
  local target="$2"
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] chown -R %s %s\n' "$spec" "$target"
    return 0
  fi
  local chown_bin
  chown_bin="$(command -v chown 2>/dev/null || true)"
  if [[ "$CURRENT_UID" -eq 0 ]] || { [[ -n "$chown_bin" && "$chown_bin" != "/usr/bin/chown" && "$chown_bin" != "/bin/chown" ]]; }; then
    chown -hR "$spec" "$target"
  fi
}

run_cmd() {
  if [[ "$DRY_RUN" -eq 1 ]]; then
    printf '[dry-run] %s\n' "$*"
  else
    "$@"
  fi
}

# Preflight: every existing directory on the way to what this installer writes must already
# be trusted, so a refusal happens before the first change, not halfway through.
if [[ "$DRY_RUN" -eq 0 ]]; then
  TOOL_DIR="$BIN_DIR"
  [[ "$INSTALL_DAEMON" -eq 0 ]] || TOOL_DIR=/usr/local/sbin # angelia-daemon
  python3 - "$PREFIX" "$CURRENT_UID" "$(dest_path "$(dirname "$INSTALL_DIR")")" "$(dest_path "$BIN_DIR")" "$(dest_path "$TOOL_DIR")" \
    "$(dest_path "$(dirname "$ETC_DIR")")" "$(dest_path "$(dirname "$STATE_DIR")")" \
    "$(dest_path /etc/systemd/system)" "$(dest_path /etc/tmpfiles.d)" <<'PY' || die "preflight failed: fix the directory above (or pass --bin-dir /usr/sbin), then rerun"
import os, stat, sys
prefix, uid, targets = sys.argv[1], int(sys.argv[2]), sys.argv[3:]
trusted = {0} if not prefix else {0, uid}
start = prefix or '/'
for t in targets:
    parts = [p for p in os.path.relpath(t, start).split('/') if p and p != '.']
    comps = [start] + [os.path.join(start, *parts[:i + 1]) for i in range(len(parts))]
    for c in comps:
        if not os.path.lexists(c):
            break
        st = os.lstat(c)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise SystemExit(f"preflight: symlink or non-directory: {c}")
        if st.st_uid not in trusted or st.st_mode & 0o022:
            raise SystemExit(f"preflight: not root-owned or group/world writable: {c}")
PY
fi

# The daemon's unit: the broker trusts the process of this unit, so its program and its table must be out of
# the agents' reach. Checked before the first change.
DAEMON_DEST="$PREFIX/etc/systemd/system/$DAEMON_UNIT"
if [[ "$INSTALL_DAEMON" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
  python3 - "$PREFIX" "$CURRENT_UID" "$DAEMON_UNIT" "$NODE_BIN" <<'PY' || die "nothing was changed. The guide docs/linux-guide.md has the commands that put Angelia and the routing table in place"
import glob, os, re, sys
prefix, uid, unit, node = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
trusted = {0} if not prefix else {0, uid}
top = os.path.realpath(prefix) if prefix else '/'
def check(p):
    """Each folder and each link on the way, and the file: only root may change them."""
    todo, cur, links = [x for x in p.split('/') if x], top, 0
    while True:
        st = os.lstat(cur)
        if st.st_uid not in trusted or st.st_mode & 0o022:
            raise SystemExit(f"another user than root can change it: {cur}")
        if not todo:
            break
        part = todo.pop(0)
        if part == '..':
            cur = os.path.dirname(cur) if cur != top else top
            continue
        nxt = os.path.join(cur, part)
        if not os.path.lexists(nxt):
            raise SystemExit(f"not found: {p}")
        if os.path.islink(nxt):
            links += 1
            if links > 20 or os.lstat(nxt).st_uid not in trusted:
                raise SystemExit(f"a link that another user than root can change: {nxt}")
            target = os.readlink(nxt)
            todo = [x for x in target.split('/') if x and x != '.'] + todo
            if target.startswith('/'):
                cur = top
            continue
        cur = nxt
    if not os.path.isfile(cur):
        raise SystemExit(f"not a file: {p}")
check('/usr/bin/angelia')
check('/etc/angelia/routing.yaml')
if not prefix:
    check(node)
for base in ['/etc/systemd/system', '/etc/systemd/system.control', '/run/systemd/system', '/run/systemd/system.control', '/run/systemd/transient', '/usr/local/lib/systemd/system', '/usr/lib/systemd/system']:
    for f in sorted(glob.glob(f"{prefix}{base}/{unit}.d/*.conf")):
        check(f[len(prefix):])
        with open(f) as h:
            bad = re.search(r'^\s*(Exec\w*|Environment\w*|PassEnvironment|UnsetEnvironment|User|Group|SupplementaryGroups|Root\w+|\w*Paths|PrivateTmp|TemporaryFileSystem|ProtectSystem|NotifyAccess|NoNewPrivileges)\s*=', h.read(), re.M)
        if bad:
            raise SystemExit(f"{f[len(prefix):]} sets {bad[1]}: take that line out (a program in a home folder goes into the routing table, as bin)")
PY
  if [[ -e "$DAEMON_DEST" ]] && ! grep -q '^Description=Angelia daemon (Mode C)$' "$DAEMON_DEST"; then
    die "nothing was changed: $DAEMON_DEST is a unit that this installer did not make; move it away first"
  fi
fi

# The angelia user must exist before any account or file is created.
if [[ "$DRY_RUN" -eq 0 ]] && ! id -u "$ANGELIA_USER" >/dev/null 2>&1; then
  die "angelia user does not exist: $ANGELIA_USER (create it first, or pass --angelia-user <existing user>)"
fi

# The agent group gates agent.sock: on a real install it must exist and hold the angelia user.
if [[ "$CURRENT_UID" -eq 0 && -z "$PREFIX" && "$DRY_RUN" -eq 0 ]]; then
  getent group "$AGENT_GROUP" >/dev/null 2>&1 || die "agent-group does not exist: $AGENT_GROUP (pass --agent-group <the angelia user's group>)"
  id -nG "$ANGELIA_USER" | tr ' ' '\n' | grep -x "$AGENT_GROUP" >/dev/null || die "angelia user $ANGELIA_USER is not in agent-group $AGENT_GROUP"
fi

# An older policy keeps its vault in the old format. Nothing here changes a policy or a vault, so say it.
say_old_vault() {
  # shellcheck disable=SC2016
  local code='const [src, file, shown, newVault] = process.argv.slice(1); const m = await import(`${src}/src/setup/old-vault.mjs`); const note = m.oldVaultNote({ file, shown, newVault, builtin: true }); if (note) console.log(`\n${note}`);'
  "$NODE_BIN" --input-type=module -e "$code" -- "$SOURCE_DIR" "$(dest_path "$ETC_DIR/policy.yaml")" "$ETC_DIR/policy.yaml" "$STATE_DIR/vault.kdbx" || true
}

LOGIN_LEFT_STOPPED=0
stop_login_browser() {
  systemctl disable --now angelia-login-browser.socket || true
  systemctl disable --now angelia-login-session.socket || true
  systemctl stop angelia-login-browser.service || true
}
# The login browser, before the first change: a Chrome that only root can change, and an account of its own.
if [[ "$LOGIN_BROWSER" -eq 1 && "$DRY_RUN" -eq 0 ]]; then
  chrome_args=(--check-chrome "$CHROME_BIN")
  [[ -z "$PREFIX" ]] || chrome_args+=(--root "$PREFIX")
  if ! "$NODE_BIN" "$SOURCE_DIR/bin/angelia-login-browser.mjs" "${chrome_args[@]}" >/dev/null; then
    [[ "$LOGIN_ASKED" -eq 0 ]] || die "nothing was changed: fix Chrome as shown above, then run this again"
    # Only the broker was asked for: Chrome must not hold back its update.
    LOGIN_BROWSER=0
    LOGIN_LEFT_STOPPED=1
    printf 'WARNING: Chrome is not safe (see above). The broker is updated; the login browser is stopped.\n' >&2
    if [[ "$SKIP_SYSTEMD" -eq 0 && -z "$PREFIX" ]]; then stop_login_browser; fi
  fi
  if [[ "$LOGIN_BROWSER" -eq 1 ]] && [[ -z "$PREFIX" ]] && id -u "$LOGIN_USER" >/dev/null 2>&1; then
    [[ "$(id -u "$LOGIN_USER")" -ne 0 && "$(id -nG "$LOGIN_USER")" == "$LOGIN_USER" ]] || die "login-user $LOGIN_USER must be in its own group only"
  fi
fi

# 1. OS groups & users (3-boundary model; never adds angelia to broker or broker to angelia).
ANGELIA_USER_EXISTS=0
if ! getent group "$ORIGIN_GROUP" >/dev/null 2>&1; then
  run_cmd groupadd --system "$ORIGIN_GROUP"
fi

if ! id -u "$BROKER_USER" >/dev/null 2>&1; then
  run_cmd useradd --system --home-dir "$STATE_DIR" --no-create-home --shell /usr/sbin/nologin --user-group "$BROKER_USER"
fi
run_cmd usermod -aG "$ORIGIN_GROUP" "$BROKER_USER"

if ! id -u "$RUNNER_USER" >/dev/null 2>&1; then
  run_cmd useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --user-group "$RUNNER_USER"
fi

if [[ "$LOGIN_BROWSER" -eq 1 ]] && ! id -u "$LOGIN_USER" >/dev/null 2>&1; then
  run_cmd useradd --system --home-dir /nonexistent --no-create-home --shell /usr/sbin/nologin --comment "$LOGIN_COMMENT" --user-group "$LOGIN_USER"
fi

if id -u "$ANGELIA_USER" >/dev/null 2>&1; then
  ANGELIA_USER_EXISTS=1
  run_cmd usermod -aG "$ORIGIN_GROUP" "$ANGELIA_USER"
fi

# Home directory of the angelia user, from the account database (not a /home/<user> guess).
ANGELIA_HOME="$(getent passwd "$ANGELIA_USER" 2>/dev/null | cut -d: -f6 || true)"
[[ -n "$ANGELIA_HOME" ]] || ANGELIA_HOME="/home/$ANGELIA_USER"
validate_abs_path "$ANGELIA_HOME" "angelia home"

DEST_INSTALL="$(dest_path "$INSTALL_DIR")"
DEST_ETC="$(dest_path "$ETC_DIR")"
DEST_SCRIPTS="$(dest_path "$ETC_DIR/scripts")"
DEST_POLICY="$(dest_path "$ETC_DIR/policy.yaml")"
DEST_DAEMON_EX="$(dest_path "$ETC_DIR/angelia-daemon.service.example")"
DEST_STATE="$(dest_path "$STATE_DIR")"
DEST_BIN="$(dest_path "$BIN_DIR")"
DEST_ADMIN_WRAPPER="$(dest_path "$BIN_DIR/angelia-secrets-admin")"
DEST_AGENT_WRAPPER="$(dest_path "$BIN_DIR/angelia-secrets")"
DEST_SYSTEMD_DIR="$(dest_path "/etc/systemd/system")"
DEST_TMPFILES_DIR="$(dest_path "/etc/tmpfiles.d")"

# 2. Root-owned broker code install (/opt/angelia-secrets): built aside, swapped in with rename(2),
#    so a broker that starts mid-upgrade never loads a half-copied tree.
check_no_symlinks_to "$DEST_INSTALL"
ensure_dir_mode "$(dirname "$DEST_INSTALL")" 0755 "root:root" 1

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '[dry-run] install runtime payload (package.json, bin/, src/, vendor/, deploy/linux/) to %s (root:root, 0755/0644, bin/*.mjs 0755)\n' "$DEST_INSTALL"
else
  NEW_TREE="$(mktemp -d "$DEST_INSTALL.new.XXXXXX")"
  python3 - "$SOURCE_DIR" "$NEW_TREE" <<'PY'
import os, shutil, sys
src_root, dst_root = sys.argv[1], sys.argv[2]
for rel in ['package.json', 'bin', 'src', 'vendor', os.path.join('deploy', 'linux')]:
    s = os.path.join(src_root, rel)
    d = os.path.join(dst_root, rel)
    os.makedirs(os.path.dirname(d), mode=0o755, exist_ok=True)
    if os.path.isdir(s):
        shutil.copytree(s, d, symlinks=True)
    else:
        shutil.copyfile(s, d, follow_symlinks=False)
for cur_dir, dirs, files in os.walk(dst_root):
    os.chmod(cur_dir, 0o755)
    for f in files:
        p = os.path.join(cur_dir, f)
        if os.path.relpath(cur_dir, dst_root) == 'bin' and f.endswith('.mjs'):
            os.chmod(p, 0o755)
        else:
            os.chmod(p, 0o644)
PY
  safe_chown_recursive "root:root" "$NEW_TREE"
  if [[ -L "$DEST_INSTALL" ]]; then die "refusing symlink at $DEST_INSTALL"; fi
  if [[ -e "$DEST_INSTALL" ]]; then
    [[ -d "$DEST_INSTALL" ]] || die "refusing non-directory at $DEST_INSTALL"
    OLD_TREE="$(mktemp -d "$DEST_INSTALL.old.XXXXXX")"
    mv "$DEST_INSTALL" "$OLD_TREE/tree"
    if ! mv "$NEW_TREE" "$DEST_INSTALL"; then
      if mv "$OLD_TREE/tree" "$DEST_INSTALL"; then
        die "could not move the new tree into place; the old install was restored"
      fi
      keep="$OLD_TREE"; OLD_TREE=""
      die "could not move the new tree into place AND could not restore the old one; the old tree is kept at $keep/tree"
    fi
    NEW_TREE=""
    rm -rf "$OLD_TREE"
    OLD_TREE=""
  else
    mv "$NEW_TREE" "$DEST_INSTALL"
    NEW_TREE=""
  fi
fi

# 3. Root-owned admin CLI wrapper (/usr/local/bin/angelia-secrets-admin)
check_no_symlinks_to "$DEST_ADMIN_WRAPPER"
ensure_dir_mode "$DEST_BIN" 0755 "root:root" 1
if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '[dry-run] write wrapper %s -> %s %s/bin/angelia-secrets-admin.mjs\n' "$DEST_ADMIN_WRAPPER" "$NODE_BIN" "$INSTALL_DIR"
else
  TMP_WRAPPER="$(mktemp "$DEST_BIN/.angelia-secrets-admin.tmp.XXXXXX")"
  cat > "$TMP_WRAPPER" <<EOF
#!/bin/sh
set -eu
exec /usr/bin/env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin ANGELIA_SECRETS_ADMIN_SOCKET=/run/angelia-secrets/admin.sock "$NODE_BIN" "$INSTALL_DIR/bin/angelia-secrets-admin.mjs" "\$@"
EOF
  chmod 0755 "$TMP_WRAPPER"
  safe_chown "root:root" "$TMP_WRAPPER"
  mv -f "$TMP_WRAPPER" "$DEST_ADMIN_WRAPPER"
fi

# The agent's command. It keeps the caller's environment: "angelia call" needs the token of the chat.
check_no_symlinks_to "$DEST_AGENT_WRAPPER"
if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '[dry-run] write wrapper %s -> %s %s/bin/angelia-secrets.mjs\n' "$DEST_AGENT_WRAPPER" "$NODE_BIN" "$INSTALL_DIR"
else
  TMP_WRAPPER="$(mktemp "$DEST_BIN/.angelia-secrets.tmp.XXXXXX")"
  cat > "$TMP_WRAPPER" <<EOF
#!/bin/sh
exec "$NODE_BIN" "$INSTALL_DIR/bin/angelia-secrets.mjs" "\$@"
EOF
  chmod 0755 "$TMP_WRAPPER"
  safe_chown "root:root" "$TMP_WRAPPER"
  mv -f "$TMP_WRAPPER" "$DEST_AGENT_WRAPPER"
fi

# 4. Root-owned /etc/angelia-secrets & scripts (0750 root:broker-user)
ensure_dir_mode "$DEST_ETC" 0750 "root:$BROKER_USER"
ensure_dir_mode "$DEST_SCRIPTS" 0750 "root:$BROKER_USER"

# 5. Private broker state directory (/var/lib/angelia-secrets, 0700 broker:broker)
ensure_dir_mode "$DEST_STATE" 0700 "$BROKER_USER:$BROKER_USER"

# 6. Render policy, systemd units, tmpfiles, and daemon example cleanly without symlinks
check_no_symlinks_to "$DEST_POLICY"
check_no_symlinks_to "$DEST_DAEMON_EX"
ensure_dir_mode "$DEST_SYSTEMD_DIR" 0755 "root:root" 1
ensure_dir_mode "$DEST_TMPFILES_DIR" 0755 "root:root" 1

UNIT_AGENT_DEST="$DEST_SYSTEMD_DIR/angelia-secrets-agent.socket"
UNIT_ADMIN_DEST="$DEST_SYSTEMD_DIR/angelia-secrets-admin.socket"
UNIT_SVC_DEST="$DEST_SYSTEMD_DIR/angelia-secrets.service"
TMPFILES_DEST="$DEST_TMPFILES_DIR/angelia-secrets.conf"
check_no_symlinks_to "$UNIT_AGENT_DEST"
check_no_symlinks_to "$UNIT_ADMIN_DEST"
check_no_symlinks_to "$UNIT_SVC_DEST"
check_no_symlinks_to "$TMPFILES_DEST"
check_no_symlinks_to "$LOGIN_UNIT_FILE"
check_no_symlinks_to "$LOGIN_SOCKET_FILE"
check_no_symlinks_to "$LOGIN_SESSION_SOCKET_FILE"

if [[ "$DRY_RUN" -eq 1 ]]; then
  printf '[dry-run] render and install systemd units to %s, tmpfiles to %s, policy (if absent) to %s\n' "$DEST_SYSTEMD_DIR" "$TMPFILES_DEST" "$DEST_POLICY"
else
  RENDER_STAGE="$WORK/render"
  mkdir -m 0700 "$RENDER_STAGE"

  python3 - "$SOURCE_DIR" "$RENDER_STAGE" "$INSTALL_DIR" "$ETC_DIR" "$STATE_DIR" "$NODE_BIN" "$ANGELIA_USER" "$AGENT_GROUP" "$BROKER_USER" "$RUNNER_USER" "$ORIGIN_GROUP" "$DAEMON_UNIT" "$ANGELIA_HOME" <<'PY'
import os, sys

(
    _script,
    src_dir,
    out_dir,
    install_dir,
    etc_dir,
    state_dir,
    node_bin,
    angelia_user,
    agent_group,
    broker_user,
    runner_user,
    origin_group,
    daemon_unit,
    angelia_home,
) = sys.argv

def read_src(rel):
    with open(os.path.join(src_dir, 'deploy', 'linux', rel), 'r', encoding='utf-8') as f:
        return f.read()

def write_out(rel, text):
    with open(os.path.join(out_dir, rel), 'w', encoding='utf-8') as f:
        f.write(text)

# 1. agent socket
agent_lines = []
for line in read_src('angelia-secrets-agent.socket').splitlines(True):
    if line.startswith('SocketUser='):
        agent_lines.append(f'SocketUser={broker_user}\n')
    elif line.startswith('SocketGroup='):
        agent_lines.append(f'SocketGroup={agent_group}\n')
    else:
        agent_lines.append(line)
write_out('angelia-secrets-agent.socket', ''.join(agent_lines))

# 2. admin socket
write_out('angelia-secrets-admin.socket', read_src('angelia-secrets-admin.socket'))

# 3. broker service
svc_lines = []
is_var_lib = state_dir.startswith('/var/lib/') and '/' not in state_dir[len('/var/lib/'):]
state_subdir = state_dir[len('/var/lib/'):] if is_var_lib else None
for line in read_src('angelia-secrets.service').splitlines(True):
    if line.startswith('User='):
        svc_lines.append(f'User={broker_user}\n')
    elif line.startswith('Group='):
        svc_lines.append(f'Group={broker_user}\n')
    elif line.startswith('SupplementaryGroups='):
        svc_lines.append(f'SupplementaryGroups={origin_group}\n')
    elif line.startswith('StateDirectory='):
        if state_subdir:
            svc_lines.append(f'StateDirectory={state_subdir}\n')
    elif line.startswith('StateDirectoryMode='):
        if state_subdir:
            svc_lines.append(line)
        else:
            svc_lines.append(f'ReadWritePaths={state_dir}\n')
    elif line.startswith('Environment=ANGELIA_SECRETS_POLICY='):
        svc_lines.append(f'Environment=ANGELIA_SECRETS_POLICY={etc_dir}/policy.yaml\n')
    elif line.startswith('Environment=ANGELIA_SECRETS_STATE_DIR='):
        svc_lines.append(f'Environment=ANGELIA_SECRETS_STATE_DIR={state_dir}\n')
    elif line.startswith('ExecStart='):
        svc_lines.append(f'ExecStart={node_bin} {install_dir}/bin/angelia-secrets-broker.mjs\n')
    elif line.startswith('ExecStopPost='):
        svc_lines.append(f'ExecStopPost=-{node_bin} {install_dir}/bin/angelia-secrets-broker.mjs --remove-serve\n')
    elif line.startswith('ReadOnlyPaths='):
        svc_lines.append(f'ReadOnlyPaths={install_dir} {etc_dir}\n')
    elif line.startswith('BindPaths='):
        svc_lines.append(f'BindPaths=-{angelia_home}/.angelia\n')
    else:
        svc_lines.append(line)
write_out('angelia-secrets.service', ''.join(svc_lines))

# 4. tmpfiles.d
tmpfiles = (
    'd /run/angelia-secrets 0755 root root -\n'
    f'd /run/angelia-origin 0750 {angelia_user} {origin_group} -\n'
)
write_out('angelia-secrets-tmpfiles.conf', tmpfiles)

# 5. daemon example unit
daemon_home = angelia_home
daemon_lines = []
for line in read_src('angelia-daemon.service.example').splitlines(True):
    if line.startswith('User='):
        daemon_lines.append(f'User={angelia_user}\n')
    elif line.startswith('Group='):
        daemon_lines.append(f'Group={agent_group}\n')
    elif line.startswith('SupplementaryGroups='):
        daemon_lines.append(f'SupplementaryGroups={origin_group}\n')
    elif line.startswith('WorkingDirectory='):
        daemon_lines.append(f'WorkingDirectory={daemon_home}/.angelia\n')
    elif line.startswith('Environment=HOME='):
        daemon_lines.append(f'Environment=HOME={daemon_home}\n')
    elif line.startswith('Environment=ANGELIA_STATE_DIR='):
        daemon_lines.append(f'Environment=ANGELIA_STATE_DIR={daemon_home}/.angelia\n')
    elif line.startswith('Environment=PATH='):
        daemon_lines.append(line)  # never a folder of the angelia user
    elif line.startswith('ReadWritePaths='):
        daemon_lines.append(f'ReadWritePaths={daemon_home} /run/angelia-origin\n')
    elif line.startswith('ExecStart='):
        daemon_lines.append(f'ExecStart={node_bin} /usr/bin/angelia daemon /etc/angelia/routing.yaml\n')
    elif line.startswith('ExecStartPre=') or line.startswith('Environment=TMUX_TMPDIR=') or line.startswith('InaccessiblePaths='):
        daemon_lines.append(line.replace('/home/angelia', daemon_home))
    elif line.startswith('StandardOutput=') or line.startswith('StandardError='):
        # journal: systemd opens append: paths as root, and the home is the agent's to edit.
        daemon_lines.append(line.split('=', 1)[0] + '=journal\n')
    else:
        daemon_lines.append(line)
write_out('angelia-daemon.service.example', ''.join(daemon_lines))
write_out('angelia-daemon.sh', read_src('angelia-daemon.sh')
    .replace('\nANGELIA_USER=angelia\n', f'\nANGELIA_USER={angelia_user}\n').replace('\nANGELIA_HOME=/home/angelia\n', f'\nANGELIA_HOME={daemon_home}\n')
    .replace('\nUNIT=angelia.service\n', f'\nUNIT={daemon_unit}\n'))

# 6. starter policy.yaml
policy_lines = []
for line in read_src('policy.example.yaml').splitlines(True):
    if line.startswith('angelia_user:'):
        policy_lines.append(f'angelia_user: {angelia_user}\n')
    elif line == '  - /home/angelia/.angelia/workspace\n':
        policy_lines.append(f'  - {daemon_home}/.angelia/workspace\n')
    elif line == '  path: /var/lib/angelia-secrets/vault.kdbx\n':
        policy_lines.append(f'  path: {state_dir}/vault.kdbx\n')
    elif line == '  uid_user: angelia-secrets-run\n':
        policy_lines.append(f'  uid_user: {runner_user}\n')
    elif line == '  daemon_systemd_unit: angelia.service\n':
        policy_lines.append(f'  daemon_systemd_unit: {daemon_unit}\n')
    elif line == '  agent_group: angelia\n':
        policy_lines.append(f'  agent_group: {agent_group}\n')
    else:
        policy_lines.append(line)
write_out('policy.example.yaml', ''.join(policy_lines))
PY

  if [[ "$LOGIN_BROWSER" -eq 1 ]]; then
    python3 - "$SOURCE_DIR" "$RENDER_STAGE" "$INSTALL_DIR" "$ETC_DIR" "$STATE_DIR" "$NODE_BIN" "$BROKER_USER" "$LOGIN_USER" "$CHROME_BIN" "$PREFIX" "$ANGELIA_USER" <<'PY'
import ipaddress, os, subprocess, sys
src, out, install_dir, etc_dir, state_dir, node_bin, broker_user, login_user, chrome, prefix, agent_user = sys.argv[1:]
RULES = {
    'User=': f'User={login_user}',
    'Group=': f'Group={login_user}',
    'Environment=ANGELIA_LOGIN_AGENT_USER=': f'Environment=ANGELIA_LOGIN_AGENT_USER={agent_user}',
    'Environment=ANGELIA_LOGIN_BROKER_USER=': f'Environment=ANGELIA_LOGIN_BROKER_USER={broker_user}',
    'Environment=ANGELIA_LOGIN_CHROME=': f'Environment=ANGELIA_LOGIN_CHROME={chrome}',
    'ExecStart=': f'ExecStart={node_bin} {install_dir}/bin/angelia-login-browser.mjs',
    'InaccessiblePaths=': f'InaccessiblePaths=-{etc_dir} -{state_dir} -/run/angelia-origin -/run/dbus -/run/tailscale',
}
# This server's own addresses: a service that listens on all of them must not answer a web page.
try:
    shown = subprocess.run(['ip', '-o', 'addr', 'show', 'scope', 'global'], capture_output=True, text=True, check=True).stdout
    own = sorted({str(ipaddress.ip_interface(line.split()[3]).ip) for line in shown.splitlines()})
except (OSError, subprocess.CalledProcessError, IndexError, ValueError):
    own = []
    print('WARNING: could not read this server\'s addresses ("ip addr"). A web page in the login browser can reach its public address.', file=sys.stderr)
# The DNS servers that the unit will ask: the same file as in its BindReadOnlyPaths= line.
PRIVATE = [ipaddress.ip_network(n) for n in ('10.0.0.0/8', '172.16.0.0/12', '192.168.0.0/16', '100.64.0.0/10', 'fc00::/7')]
dns = []
for path in ('/run/systemd/resolve/resolv.conf', '/etc/resolv.conf'):
    try:
        with open(prefix + path, encoding='utf-8', errors='replace') as f:
            words = [line.split() for line in f]
    except OSError:
        continue
    for w in words:
        if len(w) > 1 and w[0] == 'nameserver':
            try:
                dns.append(ipaddress.ip_address(w[1].split('%')[0]))
            except ValueError:
                pass
    break
# Never this server itself (all its services would open) or link-local (a cloud's metadata service).
blocked = sorted({str(a) for a in dns if a.is_loopback or a.is_link_local or str(a) in own})
allowed = sorted({str(a) for a in dns if any(a in n for n in PRIVATE)} - set(blocked))
if allowed:
    print(f"Note: pages in the login browser can reach every port of the DNS server {', '.join(allowed)} (a private address that DNS needs).")
if blocked:
    print(f"WARNING: the login browser does not use these DNS servers, because they are this server itself or link-local: {', '.join(blocked)}", file=sys.stderr)
for name in ('angelia-login-browser.service', 'angelia-login-browser.socket', 'angelia-login-session.socket'):
    RULES['SocketUser='] = f"SocketUser={agent_user if 'session' in name else broker_user}"
    with open(os.path.join(src, 'deploy', 'linux', name), encoding='utf-8') as f:
        lines = f.read().splitlines()
    with open(os.path.join(out, name), 'w', encoding='utf-8') as f:
        for line in lines:
            f.write(next((v for k, v in RULES.items() if line.startswith(k)), line) + '\n')
            if own and line.startswith('IPAddressDeny=localhost'):
                f.write(f"IPAddressDeny={' '.join(own)}\n")
            if allowed and line.startswith('IPAddressDeny=10.'):
                f.write(f"IPAddressAllow={' '.join(allowed)}\n")
PY
  fi

  install_file_safe() {
    local src_file="$1"
    local dst_file="$2"
    local mode="$3"
    local owner="$4"
    check_no_symlinks_to "$dst_file"
    local tmp_f
    tmp_f="$(mktemp "$(dirname "$dst_file")/.tmp.XXXXXX")"
    cp "$src_file" "$tmp_f"
    chmod "$mode" "$tmp_f"
    safe_chown "$owner" "$tmp_f"
    mv -f "$tmp_f" "$dst_file"
  }

  install_file_safe "$RENDER_STAGE/angelia-secrets-agent.socket" "$UNIT_AGENT_DEST" 0644 "root:root"
  install_file_safe "$RENDER_STAGE/angelia-secrets-admin.socket" "$UNIT_ADMIN_DEST" 0644 "root:root"
  install_file_safe "$RENDER_STAGE/angelia-secrets.service" "$UNIT_SVC_DEST" 0644 "root:root"
  install_file_safe "$RENDER_STAGE/angelia-secrets-tmpfiles.conf" "$TMPFILES_DEST" 0644 "root:root"
  install_file_safe "$RENDER_STAGE/angelia-daemon.service.example" "$DEST_DAEMON_EX" 0644 "root:root"
  if [[ "$INSTALL_DAEMON" -eq 1 ]]; then
    install_file_safe "$RENDER_STAGE/angelia-daemon.service.example" "$DAEMON_DEST" 0644 "root:root"
    ensure_dir_mode "$(dest_path /usr/local/sbin)" 0755 "root:root" 1
    install_file_safe "$RENDER_STAGE/angelia-daemon.sh" "$(dest_path /usr/local/sbin/angelia-daemon)" 0755 "root:root"
  fi

  if [[ "$LOGIN_BROWSER" -eq 1 ]]; then
    install_file_safe "$RENDER_STAGE/angelia-login-browser.socket" "$LOGIN_SOCKET_FILE" 0644 "root:root"
    install_file_safe "$RENDER_STAGE/angelia-login-session.socket" "$LOGIN_SESSION_SOCKET_FILE" 0644 "root:root"
    install_file_safe "$RENDER_STAGE/angelia-login-browser.service" "$LOGIN_UNIT_FILE" 0644 "root:root"
  fi

  if [[ ! -e "$DEST_POLICY" ]]; then
    install_file_safe "$RENDER_STAGE/policy.example.yaml" "$DEST_POLICY" 0640 "root:$BROKER_USER"
  else
    [[ -f "$DEST_POLICY" && ! -L "$DEST_POLICY" ]] || die "existing policy path is not a safe regular file: $DEST_POLICY"
    chmod 0640 "$DEST_POLICY"
    safe_chown "root:$BROKER_USER" "$DEST_POLICY"
  fi
fi

# 7. Reload systemd / tmpfiles
if [[ "$DRY_RUN" -eq 0 && "$SKIP_SYSTEMD" -eq 0 && -z "$PREFIX" ]]; then
  if command -v systemd-tmpfiles >/dev/null 2>&1; then
    systemd-tmpfiles --create /etc/tmpfiles.d/angelia-secrets.conf
  fi
  if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload
    if [[ "$ENABLE_UNITS" -eq 1 ]]; then
      systemctl enable --now angelia-secrets-agent.socket angelia-secrets-admin.socket angelia-secrets.service
    fi
    # Upgrade: a running broker keeps the old code until it restarts.
    systemctl try-restart angelia-secrets.service || true
    if [[ "$LOGIN_BROWSER" -eq 1 ]]; then
      systemctl try-restart angelia-login-browser.service || true
      if [[ "$ENABLE_UNITS" -eq 1 ]]; then
        systemctl enable --now angelia-login-browser.socket angelia-login-session.socket
      fi
      if systemctl is-active --quiet angelia-login-browser.socket; then
        check_login_browser() {
          # As the broker's user, the only one that may ask.
          setpriv --reuid="$BROKER_USER" --regid="$BROKER_USER" --clear-groups --inh-caps=-all --no-new-privs \
            "$NODE_BIN" "$INSTALL_DIR/bin/angelia-login-browser.mjs" --check-service
        }
        # 20: a protection is missing. Anything else can pass by itself (DNS, load), so ask twice.
        check_code=0
        check_login_browser || check_code=$?
        if [[ "$check_code" -ne 0 && "$check_code" -ne 20 ]]; then
          sleep 5
          check_code=0
          check_login_browser || check_code=$?
        fi
        if [[ "$check_code" -eq 20 ]]; then
          stop_login_browser
          LOGIN_LEFT_STOPPED=1
          printf 'WARNING: The broker is installed. The login browser failed its check (see above), so it is stopped.\n' >&2
        elif [[ "$check_code" -ne 0 ]]; then
          printf 'WARNING: The broker is installed. The login browser failed its check twice (see above). It stays on, but logins can fail.\n' >&2
        fi
        [[ "$check_code" -eq 0 || "$LOGIN_ASKED" -eq 0 ]] || { say_old_vault; exit 1; }
      fi
    fi
  fi
elif [[ "$DRY_RUN" -eq 1 && "$SKIP_SYSTEMD" -eq 0 ]]; then
  printf '[dry-run] systemd-tmpfiles --create /etc/tmpfiles.d/angelia-secrets.conf\n'
  printf '[dry-run] systemctl daemon-reload\n'
  if [[ "$ENABLE_UNITS" -eq 1 ]]; then
    printf '[dry-run] systemctl enable --now angelia-secrets-agent.socket angelia-secrets-admin.socket angelia-secrets.service\n'
    [[ "$LOGIN_BROWSER" -eq 0 ]] || printf '[dry-run] systemctl enable --now angelia-login-browser.socket angelia-login-session.socket\n'
  fi
fi

if [[ "$ANGELIA_USER_EXISTS" -eq 0 ]]; then
  printf '\nNote: OS user "%s" did not exist yet; after creating it, run: usermod -aG %s %s\n' "$ANGELIA_USER" "$ORIGIN_GROUP" "$ANGELIA_USER"
fi

cat <<EOF

Angelia Secrets Broker installation finished:
  Broker code:     $DEST_INSTALL (root:root)
  Admin CLI:       $DEST_ADMIN_WRAPPER
  Agent CLI:       $DEST_AGENT_WRAPPER
  Policy & scripts:$DEST_ETC (0750 root:$BROKER_USER)
  State dir:       $DEST_STATE (0700 $BROKER_USER:$BROKER_USER)
  Users / groups:  angelia=$ANGELIA_USER, broker=$BROKER_USER, runner=$RUNNER_USER, agent_group=$AGENT_GROUP, origin_group=$ORIGIN_GROUP

Next steps:
  1. Edit $ETC_DIR/policy.yaml with your owners, pinned scripts (0750 root:$BROKER_USER), profiles, and vault settings.
  2. Configure Angelia routing.yaml with:
       turn_origin.socket.path: /run/angelia-origin/turn-origin.sock
       turn_origin.socket.group: $ORIGIN_GROUP
       plugins.secrets.config.mode: broker
       plugins.secrets.config.agent_socket: /run/angelia-secrets/agent.sock
  3. Run $ANGELIA_USER under a root-owned system unit: install-broker.sh --daemon installs $DAEMON_UNIT (see docs/linux-guide.md),
     so \`systemctl show -p ActiveState -p MainPID $DAEMON_UNIT\` and SupplementaryGroups=$ORIGIN_GROUP work across UIDs.
  4. Apply & start:
       sudo systemd-tmpfiles --create /etc/tmpfiles.d/angelia-secrets.conf
       sudo systemctl daemon-reload
       sudo systemctl enable --now angelia-secrets-agent.socket angelia-secrets-admin.socket angelia-secrets.service
  5. Verify UID boundary & health:
       sudo -u $ANGELIA_USER ls $STATE_DIR     # must say: Permission denied
       sudo angelia-secrets-admin status
       sudo -u $ANGELIA_USER angelia check-config
EOF
if [[ "$LOGIN_LEFT_STOPPED" -eq 1 ]]; then
  cat <<EOF

Login browser: STOPPED, see the warning above. Repair it, then run:
  sudo $SCRIPT_DIR/install-broker.sh --login-browser --enable
EOF
elif [[ "$LOGIN_BROWSER" -eq 1 ]]; then
  cat <<EOF

Login browser: user $LOGIN_USER, Chrome $CHROME_BIN
  Use:    the policy needs the action web-login (builtin: login-browser), and a profile with allow_actions: [web-login].
          A new policy file has the action. Guide: docs/linux-guide.md
  Start:  sudo systemctl enable --now angelia-login-browser.socket angelia-login-session.socket   (done already with --enable)
  Remove: sudo $SCRIPT_DIR/install-broker.sh --uninstall-login-browser
EOF
fi
say_old_vault
exit 0
}
