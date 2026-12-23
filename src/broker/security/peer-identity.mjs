import { spawn } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { requireBrokerPython3 } from './python-path.mjs';

// Hardening: the daemon is identified by its process, not by a PID and
// not by time. A process identity is "<platform>:<pid>:<generation>", where the generation is
// fixed for the life of one process and differs for any later process that gets the same PID:
// - Linux: the start time in clock ticks since boot (/proc/<pid>/stat field 22). For a peer it
// is read only while the peer's pidfd (SO_PEERPIDFD, Linux 6.5+) shows the connecting
// process still alive with that PID, so it is the generation of the process that connected.
// - macOS (Mode A only, the plugin's own-listener check): p_idversion from the audit token,
// task_info(TASK_AUDIT_TOKEN) for a live PID; the peercred helper in approvals.mjs reads
// LOCAL_PEERTOKEN. The broker's accepted-socket identity stays Linux only.
// It does not depend on the wall clock, so a clock step changes nothing. Any failure fails closed.

export const PEER_IDENTITY_PY = [
  'import json, os, socket, struct, sys',
  'def out(d):',
  '    print(json.dumps(d)); sys.exit(0)',
  'sock = socket.socket(fileno=os.dup(3))',
  'try:',
  '    if sys.platform.startswith("linux"):',
  '        pid, uid, gid = struct.unpack("3i", sock.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))',
  '        try:',
  '            pidfd = sock.getsockopt(socket.SOL_SOCKET, 77)',
  '        except OSError as e:',
  '            out({"ok": False, "error": f"SO_PEERPIDFD unavailable (needs Linux 6.5+): {e}"})',
  '        def live_pid():',
  '            with open(f"/proc/self/fdinfo/{pidfd}") as f:',
  '                for line in f:',
  '                    if line.startswith("Pid:"):',
  '                        return int(line.split()[1])',
  '            return -1',
  '        if live_pid() != pid:',
  '            out({"ok": False, "error": "the process that made this connection has exited"})',
  '        with open(f"/proc/{pid}/stat") as f:',
  '            st = f.read()',
  '        ticks = int(st[st.rindex(")") + 2:].split(" ")[19])',
  '        if live_pid() != pid:',
  '            out({"ok": False, "error": "the process that made this connection has exited"})',
  '        os.close(pidfd)',
  '        out({"ok": True, "pid": pid, "uid": uid, "gid": gid, "identity": f"linux:{pid}:{ticks}"})',
  '    out({"ok": False, "error": f"unsupported platform: {sys.platform}"})',
  'finally:',
  '    sock.detach()',
].join('\n');

const DARWIN_PID_IDENTITY_PY = [
  'import ctypes, json, sys',
  'libc = ctypes.CDLL("/usr/lib/libSystem.B.dylib")',
  'pid = int(sys.argv[1])',
  'me = ctypes.c_uint.in_dll(libc, "mach_task_self_").value',
  'name = ctypes.c_uint(0)',
  'kr = libc.task_name_for_pid(me, pid, ctypes.byref(name))',
  'if kr != 0:',
  '    print(json.dumps({"ok": False, "error": f"task_name_for_pid({pid}) failed: {kr}"})); sys.exit(0)',
  'try:',
  '    tok = (ctypes.c_uint * 8)()',
  '    cnt = ctypes.c_uint(8)',
  '    kr = libc.task_info(name, 15, tok, ctypes.byref(cnt))',
  '    if kr != 0 or cnt.value != 8:',
  '        print(json.dumps({"ok": False, "error": f"task_info(TASK_AUDIT_TOKEN) failed: {kr}"})); sys.exit(0)',
  '    if tok[5] != pid:',
  '        print(json.dumps({"ok": False, "error": "audit token pid mismatch"})); sys.exit(0)',
  '    print(json.dumps({"ok": True, "identity": f"darwin:{pid}:{tok[7]}"}))',
  'finally:',
  '    libc.mach_port_deallocate(me, name)',
].join('\n');

function runPython(script, args, { fd = null, timeoutMs = 3000 } = {}) {
  return new Promise((resolveRun, rejectRun) => {
    const stdio = fd === null ? ['ignore', 'pipe', 'pipe'] : ['ignore', 'pipe', 'pipe', fd];
    const child = spawn(requireBrokerPython3(), ['-I', '-c', script, ...args], { env: { PATH: '/usr/bin:/bin' }, stdio });
    const out = [];
    const err = [];
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      try { child.kill('SIGKILL'); } catch { /* ignore */ }
      rejectRun(new Error('process identity helper timed out'));
    }, timeoutMs);
    timer.unref?.();
    child.stdout.on('data', (c) => out.push(c));
    child.stderr.on('data', (c) => { if (err.length < 16) err.push(c); });
    child.on('error', (e) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      rejectRun(e);
    });
    child.on('close', (code) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      const raw = Buffer.concat(out).toString('utf8').trim();
      let parsed;
      try {
        parsed = JSON.parse(raw);
      } catch {
        rejectRun(new Error(Buffer.concat(err).toString('utf8').trim() || `process identity helper exited ${code}`));
        return;
      }
      if (!parsed?.ok) {
        rejectRun(new Error(parsed?.error || 'process identity helper failed'));
        return;
      }
      resolveRun(parsed);
    });
  });
}

// Credentials and process identity of the peer of an accepted Unix socket.
export async function getAcceptedSocketPeerIdentity(socket, opts = {}) {
  const fd = socket?._handle?.fd;
  if (!Number.isInteger(fd) || fd < 0) {
    throw new Error('accepted Unix socket fd is unavailable for peer identity inspection');
  }
  const r = await runPython(PEER_IDENTITY_PY, [], { ...opts, fd });
  return { pid: r.pid, uid: r.uid, gid: r.gid, identity: r.identity };
}

// Identity of the live process with this PID now.
export async function processIdentity(pid, { platform = process.platform, procDir = '/proc' } = {}) {
  if (!Number.isInteger(pid) || pid <= 1) throw new Error(`invalid pid: ${String(pid)}`);
  if (platform === 'linux') {
    const st = readFileSync(`${procDir}/${pid}/stat`, 'utf8');
    const ticks = Number(st.slice(st.lastIndexOf(')') + 2).split(' ')[19]);
    if (!Number.isInteger(ticks) || ticks < 0) throw new Error(`cannot read the start time of pid ${pid}`);
    return `linux:${pid}:${ticks}`;
  }
  if (platform === 'darwin') {
    // Mode A on macOS: the plugin's own turn-origin listener check (origin-relay.mjs).
    const r = await runPython(DARWIN_PID_IDENTITY_PY, [String(pid)]);
    return r.identity;
  }
  throw new Error(`unsupported platform for process identity: ${platform}`);
}
