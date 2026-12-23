import { spawn } from 'node:child_process';
import { randomBytes } from 'node:crypto';
import { validateGhHostname, validateTmuxTarget } from '../broker/drops.mjs';
import { RollingScrubber } from '../broker/runners/scrub.mjs';
import { assertAbsoluteSafePath } from '../broker/security/fs-safe.mjs';
import { zeroBuffer } from '../broker/storage/vault.mjs';

export { validateGhHostname, validateTmuxTarget };

const MAX_SINGLE_LINE_SECRET_BYTES = 4096;
const MAX_OUTPUT_CHARS = 16 * 1024;
const GIT_PROTOCOLS = new Set(['https', 'ssh']);

export function sanitizeSingleLineSecretBuffer(input, label = 'secret') {
  let rawBuf;
  if (Buffer.isBuffer(input)) {
    rawBuf = Buffer.from(input);
  } else if (typeof input === 'string') {
    rawBuf = Buffer.from(input, 'utf8');
  } else {
    throw new Error(`${label} must be a Buffer or string`);
  }

  try {
    let end = rawBuf.length;
    if (end > 0 && rawBuf[end - 1] === 0x0a) end -= 1;
    if (end > 0 && rawBuf[end - 1] === 0x0d) end -= 1;

    if (end === 0) {
      throw new Error(`${label} must not be empty`);
    }
    if (end > MAX_SINGLE_LINE_SECRET_BYTES) {
      throw new Error(`${label} exceeds ${MAX_SINGLE_LINE_SECRET_BYTES} bytes`);
    }

    for (let i = 0; i < end; i++) {
      const b = rawBuf[i];
      if (b < 0x20 || b > 0x7e) {
        throw new Error(`${label} must be a single line of printable ASCII without control characters`);
      }
    }

    return Buffer.from(rawBuf.subarray(0, end));
  } finally {
    zeroBuffer(rawBuf);
  }
}

function buildTmuxEnv(env = process.env) {
  const out = {
    PATH: env?.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: env?.HOME || '/tmp',
    TMPDIR: env?.TMPDIR || '/tmp',
    LANG: env?.LANG || 'C.UTF-8',
  };
  if (typeof env?.TMUX_TMPDIR === 'string' && env.TMUX_TMPDIR) {
    out.TMUX_TMPDIR = env.TMUX_TMPDIR;
  }
  return out;
}

function buildGhEnv(env = process.env) {
  const out = {
    PATH: env?.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: env?.HOME || '/tmp',
    TMPDIR: env?.TMPDIR || '/tmp',
    LANG: env?.LANG || 'C.UTF-8',
  };
  // Preserve config dir pointers when configured, while stripping GH_TOKEN/GITHUB_TOKEN env overrides.
  for (const key of ['XDG_CONFIG_HOME', 'GH_CONFIG_DIR']) {
    if (typeof env?.[key] === 'string' && env[key]) {
      out[key] = env[key];
    }
  }
  return out;
}

function normalizeTmuxSocket(tmuxSocket) {
  if (tmuxSocket === null || tmuxSocket === undefined || tmuxSocket === '') return null;
  const clean = assertAbsoluteSafePath(tmuxSocket, 'tmuxSocket');
  if (clean.startsWith('-')) {
    throw new Error('tmuxSocket must not start with "-"');
  }
  return clean;
}

function appendScrubbedCapped(state, text, maxChars = MAX_OUTPUT_CHARS) {
  if (!text) return;
  const remaining = maxChars - state.text.length;
  if (remaining <= 0) {
    state.truncated = true;
    return;
  }
  if (text.length <= remaining) {
    state.text += text;
  } else {
    state.text += text.slice(0, remaining);
    state.truncated = true;
  }
}

function execBinaryWithInput({
  bin,
  args,
  env,
  stdinBuf = null,
  timeoutMs = 10_000,
  scrubSecrets = [],
}) {
  return new Promise((resolveExec, rejectExec) => {
    const child = spawn(bin, args, {
      env,
      stdio: [stdinBuf !== null ? 'pipe' : 'ignore', 'pipe', 'pipe'],
    });
    const outScrubber = new RollingScrubber(scrubSecrets);
    const errScrubber = new RollingScrubber(scrubSecrets);
    const outState = { text: '', truncated: false };
    const errState = { text: '', truncated: false };
    let timedOut = false;
    let settled = false;
    let killTimer = null;

    const cleanupTimers = () => {
      clearTimeout(timer);
      if (killTimer) clearTimeout(killTimer);
    };

    const timer = setTimeout(() => {
      timedOut = true;
      try { child.kill('SIGTERM'); } catch { /* ignore */ }
      killTimer = setTimeout(() => {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }, 500);
      killTimer.unref?.();
    }, timeoutMs);
    timer.unref?.();

    child.stdout?.on('data', (chunk) => {
      appendScrubbedCapped(outState, outScrubber.push(chunk));
    });
    child.stderr?.on('data', (chunk) => {
      appendScrubbedCapped(errState, errScrubber.push(chunk));
    });

    if (stdinBuf !== null && child.stdin) {
      child.stdin.on('error', () => {
        // Child may exit before consuming full stdin (EPIPE).
      });
      child.stdin.end(stdinBuf);
    }

    child.on('error', (err) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      rejectExec(err);
    });

    child.on('close', (code, signal) => {
      if (settled) return;
      settled = true;
      cleanupTimers();
      appendScrubbedCapped(outState, outScrubber.end());
      appendScrubbedCapped(errState, errScrubber.end());
      resolveExec({
        exitCode: code,
        signal: signal ?? null,
        timedOut,
        stdout: outState.text,
        stderr: errState.text,
      });
    });
  });
}

export async function verifyTmuxPaneExists({
  target,
  tmuxBin = 'tmux',
  tmuxSocket = null,
  timeoutMs = 5_000,
  env = process.env,
}) {
  const cleanTarget = validateTmuxTarget(target);
  const cleanSocket = normalizeTmuxSocket(tmuxSocket);
  const sockArgs = cleanSocket ? ['-S', cleanSocket] : [];
  const res = await execBinaryWithInput({
    bin: tmuxBin,
    args: [...sockArgs, 'list-panes', '-t', cleanTarget, '-F', '#{pane_id}'],
    env: buildTmuxEnv(env),
    timeoutMs,
  });
  if (res.timedOut) {
    return { ok: false, error: `tmux list-panes timed out for target "${cleanTarget}"` };
  }
  if (res.exitCode !== 0 || !res.stdout.trim()) {
    return {
      ok: false,
      error: res.stderr.trim() || `tmux target "${cleanTarget}" not found`,
    };
  }
  return { ok: true, paneId: res.stdout.trim().split(/\s+/)[0] };
}

export async function feedClaudeLoginCode({
  target,
  code,
  tmuxBin = 'tmux',
  tmuxSocket = null,
  bracketedPaste = true,
  sendEnter = true,
  timeoutMs = 10_000,
  env = process.env,
}) {
  const cleanTarget = validateTmuxTarget(target);
  const cleanSocket = normalizeTmuxSocket(tmuxSocket);
  const sockArgs = cleanSocket ? ['-S', cleanSocket] : [];
  const tmuxEnv = buildTmuxEnv(env);
  const codeBuf = sanitizeSingleLineSecretBuffer(code, 'claude-login OAuth code');
  const bufName = `angelia-login-${randomBytes(8).toString('hex')}`;
  const scrubSecrets = [codeBuf];
  let bufferLoaded = false;

  try {
    const paneCheck = await verifyTmuxPaneExists({
      target: cleanTarget,
      tmuxBin,
      tmuxSocket: cleanSocket,
      timeoutMs,
      env,
    });
    if (!paneCheck.ok) {
      throw new Error(paneCheck.error);
    }

    const loadRes = await execBinaryWithInput({
      bin: tmuxBin,
      args: [...sockArgs, 'load-buffer', '-b', bufName, '-'],
      env: tmuxEnv,
      stdinBuf: codeBuf,
      timeoutMs,
      scrubSecrets,
    });
    if (loadRes.timedOut || loadRes.exitCode !== 0) {
      throw new Error(
        `tmux load-buffer failed (${loadRes.timedOut ? 'timeout' : `exit=${loadRes.exitCode}`}${loadRes.stderr.trim() ? `: ${loadRes.stderr.trim()}` : ''})`,
      );
    }
    bufferLoaded = true;

    const pasteArgs = [
      ...sockArgs,
      'paste-buffer',
      '-d',
      ...(bracketedPaste ? ['-p'] : []),
      '-r',
      '-b',
      bufName,
      '-t',
      cleanTarget,
    ];
    const pasteRes = await execBinaryWithInput({
      bin: tmuxBin,
      args: pasteArgs,
      env: tmuxEnv,
      timeoutMs,
      scrubSecrets,
    });
    if (pasteRes.timedOut || pasteRes.exitCode !== 0) {
      throw new Error(
        `tmux paste-buffer failed (${pasteRes.timedOut ? 'timeout' : `exit=${pasteRes.exitCode}`}${pasteRes.stderr.trim() ? `: ${pasteRes.stderr.trim()}` : ''})`,
      );
    }
    bufferLoaded = false;

    if (sendEnter) {
      const enterRes = await execBinaryWithInput({
        bin: tmuxBin,
        args: [...sockArgs, 'send-keys', '-t', cleanTarget, 'Enter'],
        env: tmuxEnv,
        timeoutMs,
        scrubSecrets,
      });
      if (enterRes.timedOut || enterRes.exitCode !== 0) {
        throw new Error(
          `tmux send-keys Enter failed (${enterRes.timedOut ? 'timeout' : `exit=${enterRes.exitCode}`}${enterRes.stderr.trim() ? `: ${enterRes.stderr.trim()}` : ''})`,
        );
      }
    }

    return { ok: true, target: cleanTarget, paneId: paneCheck.paneId };
  } finally {
    if (bufferLoaded) {
      await execBinaryWithInput({
        bin: tmuxBin,
        args: [...sockArgs, 'delete-buffer', '-b', bufName],
        env: tmuxEnv,
        timeoutMs: 3000,
        scrubSecrets,
      }).catch(() => {});
    }
    zeroBuffer(codeBuf);
  }
}

export async function runGhLoginWithToken({
  token,
  hostname = 'github.com',
  gitProtocol = null,
  ghBin = 'gh',
  timeoutMs = 15_000,
  env = process.env,
}) {
  const cleanHost = validateGhHostname(hostname);
  if (gitProtocol !== null && gitProtocol !== undefined && !GIT_PROTOCOLS.has(gitProtocol)) {
    throw new Error(`invalid gitProtocol: ${String(gitProtocol)}`);
  }
  const tokenBuf = sanitizeSingleLineSecretBuffer(token, 'gh-login token');
  const stdinBuf = Buffer.concat([tokenBuf, Buffer.from('\n', 'utf8')]);
  const scrubSecrets = [tokenBuf];
  try {
    const args = [
      'auth',
      'login',
      '--hostname',
      cleanHost,
      ...(gitProtocol ? ['--git-protocol', gitProtocol] : []),
      '--with-token',
    ];
    const res = await execBinaryWithInput({
      bin: ghBin,
      args,
      env: buildGhEnv(env),
      stdinBuf,
      timeoutMs,
      scrubSecrets,
    });
    return {
      ok: res.exitCode === 0 && !res.timedOut,
      exitCode: res.exitCode,
      signal: res.signal,
      timedOut: res.timedOut,
      hostname: cleanHost,
      stdout: res.stdout.trim(),
      stderr: res.stderr.trim(),
    };
  } finally {
    zeroBuffer(stdinBuf);
    zeroBuffer(tokenBuf);
  }
}
