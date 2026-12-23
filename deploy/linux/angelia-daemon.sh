#!/bin/bash
# Moves Angelia's daemon to the system service, and back. install-broker.sh --daemon installs this as
# /usr/local/sbin/angelia-daemon and fills in the four values. For root only.
set -euo pipefail
ANGELIA_USER=angelia
ANGELIA_HOME=/home/angelia
UNIT=angelia.service
KEPT=/etc/angelia/user-units
WAIT_SECONDS="${ANGELIA_DAEMON_WAIT:-20}"

die() { echo "angelia-daemon: $*" >&2; exit 1; }
[[ "$(id -u)" -eq 0 ]] || die "run this as root"

# A command as the daemon's user, with the paths of the new service. It never gets root's own terminal: a
# program of that user could type into it. At a terminal it gets a new one, else a session without one.
run() {
  local uid as=(setsid --wait runuser -u "$ANGELIA_USER")
  uid="$(id -u "$ANGELIA_USER")"
  [[ ! -t 0 || ! -t 1 ]] || as=(runuser --pty -u "$ANGELIA_USER")
  (cd "$ANGELIA_HOME" && "${as[@]}" -- env -i HOME="$ANGELIA_HOME" USER="$ANGELIA_USER" LOGNAME="$ANGELIA_USER" LANG=C.UTF-8 TERM="${TERM:-dumb}" \
    PATH=/usr/local/bin:/usr/bin:/bin XDG_RUNTIME_DIR="/run/user/$uid" ANGELIA_STATE_DIR="$ANGELIA_HOME/.angelia" \
    ANGELIA_CONFIG=/etc/angelia/routing.yaml TMUX_TMPDIR="$ANGELIA_HOME/.angelia/tui" "$@")
}

back() {
  systemctl disable --now "$UNIT" || true
  ! systemctl is-active --quiet "$UNIT" || die "$UNIT still runs; look at: systemctl status $UNIT"
  if [[ ! -s "$KEPT" ]]; then
    echo "The system service is off. No old user units are noted, so nothing else was started."
    return 0
  fi
  local u
  while read -r u; do run systemctl --user enable --now "$u" < /dev/null || echo "angelia-daemon: could not start $u" >&2; done < "$KEPT"
  if grep -q '^angelia\.job\.' "$KEPT"; then
    run env PATH="$ANGELIA_HOME/.local/bin:/usr/local/bin:/usr/bin:/bin" ANGELIA_CONFIG="$ANGELIA_HOME/.angelia/workspace/routing.yaml" angelia jobs install < /dev/null \
      || echo "angelia-daemon: the job timers were not made again; run: angelia jobs install" >&2
  fi
  if grep -qx 'angelia\.service' "$KEPT"; then
    sleep "$WAIT_SECONDS"
    run systemctl --user is-active --quiet angelia.service < /dev/null \
      || die "the system service is off, but the old user service does not run. Look at $ANGELIA_HOME/.angelia/daemon.out, then run: angelia-daemon off"
    echo "Angelia runs as the old user service again. It keeps the last table that you accepted, until you accept the one in the home:"
    echo "  angelia-daemon run env ANGELIA_CONFIG=$ANGELIA_HOME/.angelia/workspace/routing.yaml angelia accept"
  else
    echo "The system service is off, and the old user units are on again."
  fi
  rm -f "$KEPT"
}

case "${1:-}" in
  run)
    shift
    [[ $# -gt 0 ]] || die "usage: angelia-daemon run <command> [arguments]"
    run "$@"
    ;;
  on)
    [[ -f "/etc/systemd/system/$UNIT" ]] || die "no $UNIT; run install-broker.sh --daemon first"
    run angelia check-config || die "nothing was changed: correct /etc/angelia/routing.yaml first"
    [[ "$(run angelia accept --check)" == *"nothing new to accept"* ]] || die "nothing was changed: accept the routing table first (angelia-daemon run angelia accept)"
    # Only Angelia's own units. Your other units stay as they are.
    units=""
    [[ ! -d "/run/user/$(id -u "$ANGELIA_USER")" ]] || units="$({ run systemctl --user list-unit-files --state=enabled --no-legend --plain angelia.service angelia-watchdog.timer 'angelia.job.*.timer' < /dev/null || true; } | cut -d' ' -f1)" # exit 1: none
    if [[ -n "$units" ]]; then
      printf '%s\n' "$units" | sort -u - "$([[ -f "$KEPT" ]] && echo "$KEPT" || echo /dev/null)" > "$KEPT.new"
      mv "$KEPT.new" "$KEPT"
      while read -r u; do run systemctl --user disable --now "$u" < /dev/null || true; done <<< "$units" # the check below decides
    fi
    # The old tmux server is in /tmp, where agents can reach it. Its sessions start again with the next message.
    run env -u TMUX_TMPDIR tmux -L angelia kill-server < /dev/null 2> /dev/null || true
    systemctl reset-failed "$UNIT" 2> /dev/null || true
    systemctl enable "$UNIT"
    systemctl restart "$UNIT" || true
    sleep "$WAIT_SECONDS"
    # A second daemon cannot start while another one holds this file.
    main="$(systemctl show -P MainPID "$UNIT" || true)"
    pid="$(run timeout 5 head -c 20 "$ANGELIA_HOME/.angelia/daemon.pid" < /dev/null | tr -cd 0-9 || true)"
    if ! systemctl is-active --quiet "$UNIT" || [[ "$(systemctl show -P NRestarts "$UNIT")" != 0 || "${main:-0}" == 0 || "$pid" != "$main" ]]; then
      journalctl -u "$UNIT" -n 20 --no-pager -o cat >&2 || true
      echo "angelia-daemon: $UNIT does not run well (its process: ${main:-none}, the daemon that holds daemon.pid: ${pid:-none}); going back" >&2
      back >&2
      exit 1
    fi
    if [[ -f "$KEPT" ]] && grep -q '^angelia\.job\.' "$KEPT"; then
      run angelia jobs install < /dev/null || echo "angelia-daemon: the job timers were not made; run: angelia-daemon run angelia jobs install" >&2
    fi
    echo "Angelia runs as the system service $UNIT."
    ;;
  off) back ;;
  *) die "usage: angelia-daemon on | off | run <command> [arguments]" ;;
esac
