import { execFile, spawn, spawnSync } from 'node:child_process';
import { readFileSync, rmSync } from 'node:fs';
import { promisify } from 'node:util';
import { writeFileAtomicSafe } from '../security/fs-safe.mjs';
import { wrapCloseInheritedFds } from '../security/python-path.mjs';

const execFileAsync = promisify(execFile);

const TAILNET_HOST_RE = /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9-]+)+\.ts\.net$/i;
const CLOUDFLARE_URL_RE = /https:\/\/([a-z0-9-]+\.trycloudflare\.com)(?=[^a-z0-9.-]|$)/i;
const MAX_TUNNEL_LOG_CHARS = 16 * 1024;

function sanitizedTunnelEnv(baseEnv = process.env) {
  return {
    PATH: baseEnv?.PATH || '/usr/local/bin:/usr/bin:/bin',
    HOME: baseEnv?.HOME || '/tmp',
    TMPDIR: baseEnv?.TMPDIR || '/tmp',
    LANG: baseEnv?.LANG || 'C.UTF-8',
  };
}

function parseJsonBestEffort(text) {
  try {
    return JSON.parse(String(text || '').trim());
  } catch {
    return null;
  }
}

function splitHostPort(hostKey) {
  const s = String(hostKey || '').trim();
  const idx = s.lastIndexOf(':');
  if (idx <= 0) return { host: s.toLowerCase(), port: null };
  const maybePort = Number.parseInt(s.slice(idx + 1), 10);
  if (!Number.isInteger(maybePort)) return { host: s.toLowerCase(), port: null };
  return { host: s.slice(0, idx).toLowerCase(), port: maybePort };
}

const trackedTunnelChildren = new Set();
let exitHookRegistered = false;

function trackTunnelChild(child) {
  if (!child || typeof child.kill !== 'function') return;
  if (!exitHookRegistered) {
    exitHookRegistered = true;
    process.once('exit', () => {
      for (const proc of trackedTunnelChildren) {
        if (proc.exitCode === null && proc.signalCode === null) {
          try { proc.kill('SIGKILL'); } catch { /* ignore */ }
        }
      }
    });
  }
  trackedTunnelChildren.add(child);
  const untrack = () => trackedTunnelChildren.delete(child);
  child.once?.('close', untrack);
  child.once?.('exit', untrack);
}

/**
 * The entry that `note` names (port and target) goes from `tailscale serve`, when it is still exactly that one. A process
 * that was killed cannot take its own entry away, and another program could get the freed port. Without a note nothing runs.
 * @param {string} note @param {(args: string[]) => Promise<{ stdout?: any }>} exec runs tailscale; throws when it fails
 */
export async function removeNotedServe(note, exec) {
  let text;
  try {
    text = readFileSync(note, 'utf8');
  } catch (err) {
    if (err?.code === 'ENOENT') return;
    throw err;
  }
  const { port, target } = parseJsonBestEffort(text) ?? {};
  if (Number.isInteger(port) && typeof target === 'string') {
    const isThere = async () => {
      const status = parseJsonBestEffort((await exec(['serve', 'status', '--json']))?.stdout);
      if (!isPlainObject(status)) throw new Error('tailscale does not say what it serves');
      return Object.entries(status.Web ?? {}).some(([key, web]) => (splitHostPort(key).port ?? 443) === port
        && Object.values(web?.Handlers ?? {}).some((h) => h?.Proxy === target));
    };
    if (await isThere()) {
      await exec(['serve', `--https=${port}`, 'off']);
      // The note stays for the next try.
      if (await isThere()) throw new Error(`the entry for port ${port} is still there`);
    }
  }
  rmSync(note, { force: true });
}

/** The managers with an open entry: a process that ends by an error still takes them away. */
const serving = new Set();
let serveHook = false;

function isNonEmptyServeSection(val) {
  if (!val) return false;
  if (Array.isArray(val)) return val.length > 0;
  if (typeof val === 'object') return Object.keys(val).length > 0;
  return true;
}

function isPlainObject(val) {
  return Boolean(val) && typeof val === 'object' && !Array.isArray(val);
}

function terminateChildProcess(child, graceMs = 800) {
  if (!child || child.exitCode !== null || child.signalCode !== null) {
    return Promise.resolve();
  }
  return new Promise(/** @param {(value?: any) => void} resolveStop */ (resolveStop) => {
    let settled = false;
    const finish = () => {
      if (settled) return;
      settled = true;
      clearTimeout(killTimer);
      clearTimeout(hardTimer);
      resolveStop();
    };
    child.once('close', finish);
    child.once('exit', finish);
    try {
      child.kill('SIGTERM');
    } catch {
      finish();
      return;
    }
    const killTimer = setTimeout(() => {
      if (child.exitCode === null && child.signalCode === null) {
        try { child.kill('SIGKILL'); } catch { /* ignore */ }
      }
    }, graceMs);
    killTimer.unref?.();
    const hardTimer = setTimeout(finish, graceMs + 1200);
    hardTimer.unref?.();
  });
}

// Hardening: a tunnel tool is never found through PATH at run time. It must be an absolute,
// pinned path (the installer vets and pins it; local mode resolves it once at start).
export function pinnedTunnelBin(name, bin) {
  if (typeof bin !== 'string' || !bin.startsWith('/') || bin.split('/').includes('..')) {
    throw new Error(`refusing to start ${name}: no absolute pinned binary path (set ANGELIA_SECRETS_${name.toUpperCase()}_BIN for the broker)`);
  }
  return bin;
}

export class TunnelManager {
  #tailscaleBin;
  #cloudflaredBin;
  #tailscaleDropPort;
  #tailscaleResetAll;
  #startupTimeoutMs;
  #cmdTimeoutMs;
  #execFileFn;
  #spawnFn;
  #onLog;
  #onTransportDied;
  #serveNote;
  #entries = new Map();
  #chains = new Map();
  #nextGeneration = 0;

  constructor({
    tailscaleBin = null,
    cloudflaredBin = null,
    tailscaleDropPort = 8443,
    tailscaleResetAll = false,
    startupTimeoutMs = 12_000,
    cmdTimeoutMs = 8_000,
    execFileFn = execFileAsync,
    spawnFn = spawn,
    onLog = null,
    onTransportDied = null,
    serveNote = null,
  } = {}) {
    this.#tailscaleBin = tailscaleBin;
    this.#cloudflaredBin = cloudflaredBin;
    this.#tailscaleDropPort = tailscaleDropPort;
    this.#tailscaleResetAll = Boolean(tailscaleResetAll);
    this.#startupTimeoutMs = startupTimeoutMs;
    this.#cmdTimeoutMs = cmdTimeoutMs;
    this.#execFileFn = execFileFn;
    this.#spawnFn = spawnFn;
    this.#onLog = onLog;
    this.#onTransportDied = onTransportDied;
    this.#serveNote = serveNote; // a file that names the open entry of `tailscale serve`
  }

  get tailscaleDropPort() {
    return this.#tailscaleDropPort;
  }

  /** @param {Record<string, any>} [opts0] */
  updateConfig({ tailscaleDropPort, tailscaleResetAll } = {}) {
    if (Number.isInteger(tailscaleDropPort) && tailscaleDropPort >= 1 && tailscaleDropPort <= 65535) {
      this.#tailscaleDropPort = tailscaleDropPort;
    }
    if (typeof tailscaleResetAll === 'boolean') {
      this.#tailscaleResetAll = tailscaleResetAll;
    }
  }

  setOnTransportDied(fn) {
    this.#onTransportDied = typeof fn === 'function' ? fn : null;
  }

  /** After a crash: takes away the entry of the run before, and no other one. */
  async removeLeftover() {
    if (!this.#serveNote) return;
    try {
      await this.#runSerialized('tailscale', () => removeNotedServe(this.#serveNote, (args) => this.#execTailscale(args)));
    } catch (err) {
      this.#onLog?.(`tailscale serve: the entry of an earlier run could not be removed: ${err?.message || String(err)}`);
    }
  }

  /** At the end of the process, where nothing can wait: only an entry that is open now. */
  removeAtExit() {
    const entry = this.#entries.get('tailscale');
    if (entry && this.#tailscaleBin) spawnSync(this.#tailscaleBin, ['serve', `--https=${entry.dropPort}`, 'off'], { env: sanitizedTunnelEnv(), stdio: 'ignore', timeout: 3_000 });
  }

  #noteServe(dropPort, localPort) {
    if (this.#serveNote) {
      try {
        writeFileAtomicSafe(this.#serveNote, `${JSON.stringify({ port: dropPort, target: `http://127.0.0.1:${localPort}` })}\n`, { mode: 0o600, forbidGit: false });
      } catch (err) {
        this.#onLog?.(`tailscale serve: no note for a crash (${err?.message || String(err)})`);
      }
    }
    if (this.#execFileFn !== execFileAsync) return;
    serving.add(this);
    if (serveHook) return;
    serveHook = true;
    process.once('exit', () => { for (const m of serving) m.removeAtExit(); });
  }

  async cleanupStaleTailscale() {
    await this.#cleanupTailscaleServe(this.#tailscaleDropPort);
  }

  getActiveHosts(transport = null) {
    if (transport) {
      const entry = this.#entries.get(transport);
      return entry?.allowedHosts ? [...entry.allowedHosts] : [];
    }
    const hosts = [];
    for (const entry of this.#entries.values()) {
      for (const h of entry.allowedHosts ?? []) {
        hosts.push(h);
      }
    }
    return hosts;
  }

  #runSerialized(key, fn) {
    const prev = this.#chains.get(key) ?? Promise.resolve();
    const next = prev.then(fn, fn);
    this.#chains.set(key, next.catch(() => {}));
    return next;
  }

  async acquire(transport, localPort) {
    if (!Number.isInteger(localPort) || localPort < 1 || localPort > 65535) {
      throw new Error(`invalid loopback drop port: ${String(localPort)}`);
    }
    if (transport === 'localhost') {
      const loopbackHosts = localPort === 80 || localPort === 443
        ? [`127.0.0.1:${localPort}`, `localhost:${localPort}`, `[::1]:${localPort}`, '127.0.0.1', 'localhost', '[::1]']
        : [`127.0.0.1:${localPort}`, `localhost:${localPort}`, `[::1]:${localPort}`];
      return {
        baseUrl: `http://127.0.0.1:${localPort}`,
        allowedHosts: loopbackHosts,
      };
    }

    if (transport !== 'tailscale' && transport !== 'cloudflared') {
      throw new Error(`unsupported drop transport: ${String(transport)}`);
    }

    return this.#runSerialized(transport, async () => {
      const existing = this.#entries.get(transport);
      if (existing) {
        if (existing.localPort === localPort && existing.alive !== false) {
          existing.refCount += 1;
          return {
            baseUrl: existing.baseUrl,
            allowedHosts: [...existing.allowedHosts],
            handle: { transport, generation: existing.generation },
          };
        }
        await this.#teardownEntry(transport, existing);
      }

      if (transport === 'tailscale') {
        const entry = await this.#startTailscale(localPort);
        this.#entries.set('tailscale', entry);
        return {
          baseUrl: entry.baseUrl,
          allowedHosts: [...entry.allowedHosts],
          handle: { transport, generation: entry.generation },
        };
      }

      const entry = await this.#startCloudflared(localPort);
      this.#entries.set('cloudflared', entry);
      return {
        baseUrl: entry.baseUrl,
        allowedHosts: [...entry.allowedHosts],
        handle: { transport, generation: entry.generation },
      };
    });
  }

  async release(target) {
    const isHandle = Boolean(target && typeof target === 'object');
    const transport = isHandle ? target.transport : target;
    const generation = isHandle ? target.generation : null;
    if (transport !== 'tailscale' && transport !== 'cloudflared') return;
    return this.#runSerialized(transport, async () => {
      const existing = this.#entries.get(transport);
      if (!existing) return;
      if (generation !== null && existing.generation !== generation) return;
      existing.refCount -= 1;
      if (existing.refCount > 0) return;
      await this.#teardownEntry(transport, existing);
    });
  }

  async stopAll() {
    for (const transport of ['tailscale', 'cloudflared']) {
      await this.#runSerialized(transport, async () => {
        const existing = this.#entries.get(transport);
        if (existing) {
          existing.refCount = 0;
          await this.#teardownEntry(transport, existing);
        } else if (transport === 'tailscale') {
          // Best-effort nothing if never started cleanly.
        }
      });
    }
  }

  async #teardownEntry(transport, entry) {
    entry.stopping = true;
    this.#entries.delete(transport);
    entry.alive = false;
    try {
      await entry.stop();
    } catch (err) {
      this.#onLog?.(`tunnel teardown warning (${transport}): ${err?.message || String(err)}`);
    }
  }

  async #execTailscale(args) {
    const w = wrapCloseInheritedFds(pinnedTunnelBin('tailscale', this.#tailscaleBin), args);
    return this.#execFileFn(w.cmd, w.args, {
      env: sanitizedTunnelEnv(),
      encoding: 'utf8',
      timeout: this.#cmdTimeoutMs,
    });
  }

  #hasOtherTailscaleServeConfigs(statusJson, dropPort) {
    if (!isPlainObject(statusJson)) return true;
    if (isPlainObject(statusJson.Web)) {
      for (const hostKey of Object.keys(statusJson.Web)) {
        const { port } = splitHostPort(hostKey);
        if ((port ?? 443) !== dropPort) return true;
      }
    }
    if (isPlainObject(statusJson.TCP)) {
      for (const tcpPort of Object.keys(statusJson.TCP)) {
        const parsedPort = Number.parseInt(tcpPort, 10);
        if (!Number.isInteger(parsedPort) || parsedPort !== dropPort) {
          return true;
        }
      }
    }
    if (isNonEmptyServeSection(statusJson.Foreground) || isNonEmptyServeSection(statusJson.Services)) {
      return true;
    }
    if (isPlainObject(statusJson.AllowFunnel)) {
      for (const [hostKey, enabled] of Object.entries(statusJson.AllowFunnel)) {
        const { port } = splitHostPort(hostKey);
        if (Boolean(enabled) && (port ?? 443) !== dropPort) return true;
      }
    }
    return false;
  }

  #noServe() {
    if (this.#serveNote) rmSync(this.#serveNote, { force: true });
    serving.delete(this);
  }

  async #cleanupTailscaleServe(dropPort) {
    if (this.#tailscaleResetAll) {
      try {
        await this.#execTailscale(['serve', 'reset']);
        this.#noServe();
      } catch (err) {
        this.#onLog?.(`tailscale serve reset warning: ${err?.message || String(err)}`);
      }
      return;
    }

    let statusJson = null;
    try {
      const statusRes = await this.#execTailscale(['serve', 'status', '--json']);
      statusJson = parseJsonBestEffort(statusRes?.stdout);
    } catch {
      statusJson = null;
    }

    try {
      if (isPlainObject(statusJson) && !this.#hasOtherTailscaleServeConfigs(statusJson, dropPort)) {
        await this.#execTailscale(['serve', 'reset']);
      } else {
        await this.#execTailscale(['serve', `--https=${dropPort}`, 'off']);
      }
      this.#noServe();
    } catch (err) {
      this.#onLog?.(`tailscale serve cleanup warning (port ${dropPort}): ${err?.message || String(err)}`);
    }
  }

  async #verifyTailscaleServeStatus(dropPort) {
    let serveStatusRes;
    try {
      serveStatusRes = await this.#execTailscale(['serve', 'status', '--json']);
    } catch (err) {
      throw new Error(`tailscale serve status verification failed (fail-closed Funnel check): ${err?.message || String(err)}`);
    }
    const serveStatus = parseJsonBestEffort(serveStatusRes?.stdout);
    if (!isPlainObject(serveStatus)) {
      throw new Error('tailscale serve status returned invalid JSON; refusing to proceed without Funnel verification');
    }
    if (serveStatus.AllowFunnel && isPlainObject(serveStatus.AllowFunnel)) {
      for (const [hostKey, enabled] of Object.entries(serveStatus.AllowFunnel)) {
        const { host, port } = splitHostPort(hostKey);
        if (Boolean(enabled) && (host === '*' || (port ?? 443) === dropPort)) {
          throw new Error(`refusing tailscale serve on port ${dropPort}: Tailscale Funnel must not be enabled`);
        }
      }
    }
    return serveStatus;
  }

  async verifyNotFunneled(transport) {
    if (transport !== 'tailscale') return;
    const dropPort = this.#entries.get('tailscale')?.dropPort ?? this.#tailscaleDropPort;
    await this.#verifyTailscaleServeStatus(dropPort);
  }

  /** Throws when Tailscale Funnel opens this port to the internet, or when that cannot be found out. */
  async verifyPortNotFunneled(port) {
    await this.#verifyTailscaleServeStatus(port);
  }

  async #startTailscale(localPort) {
    const dropPort = this.#tailscaleDropPort;
    await this.#cleanupTailscaleServe(dropPort);

    this.#noteServe(dropPort, localPort);
    let serveOut = '';
    try {
      const res = await this.#execTailscale([
        'serve',
        '--bg',
        `--https=${dropPort}`,
        '--yes',
        `http://127.0.0.1:${localPort}`,
      ]);
      serveOut = `${res?.stdout || ''}\n${res?.stderr || ''}`;
    } catch (err) {
      await this.#cleanupTailscaleServe(dropPort);
      throw new Error(`tailscale serve start failed: ${err?.message || String(err)}`);
    }

    let dnsName = '';
    let serveStatus;
    try {
      serveStatus = await this.#verifyTailscaleServeStatus(dropPort);
    } catch (err) {
      await this.#cleanupTailscaleServe(dropPort);
      throw err;
    }

    if (serveStatus?.Web && isPlainObject(serveStatus.Web)) {
      for (const hostKey of Object.keys(serveStatus.Web)) {
        const { host, port } = splitHostPort(hostKey);
        if ((port ?? 443) === dropPort && TAILNET_HOST_RE.test(host)) {
          dnsName = host;
          break;
        }
      }
    }

    if (!dnsName) {
      try {
        const tsStatusRes = await this.#execTailscale(['status', '--json']);
        const tsStatus = parseJsonBestEffort(tsStatusRes?.stdout);
        const rawDns = typeof tsStatus?.Self?.DNSName === 'string' ? tsStatus.Self.DNSName.replace(/\.$/, '').toLowerCase() : '';
        if (TAILNET_HOST_RE.test(rawDns)) {
          dnsName = rawDns;
        }
      } catch {
        // Fall through to URL extraction below.
      }
    }

    if (!dnsName) {
      const m = /https:\/\/([a-z0-9.-]+\.ts\.net)(?::\d+)?/i.exec(serveOut);
      if (m && TAILNET_HOST_RE.test(m[1])) {
        dnsName = m[1].toLowerCase();
      }
    }

    if (!dnsName || !TAILNET_HOST_RE.test(dnsName)) {
      await this.#cleanupTailscaleServe(dropPort);
      throw new Error('tailscale serve started but valid tailnet *.ts.net DNS hostname could not be determined');
    }

    const baseUrl = dropPort === 443 ? `https://${dnsName}` : `https://${dnsName}:${dropPort}`;
    const allowedHosts = dropPort === 443
      ? [dnsName, `${dnsName}:443`]
      : [`${dnsName}:${dropPort}`, dnsName];

    return {
      generation: (this.#nextGeneration += 1),
      refCount: 1,
      localPort,
      dropPort,
      baseUrl,
      allowedHosts,
      alive: true,
      stopping: false,
      stop: async () => {
        await this.#cleanupTailscaleServe(dropPort);
      },
    };
  }

  async #startCloudflared(localPort) {
    const w = wrapCloseInheritedFds(pinnedTunnelBin('cloudflared', this.#cloudflaredBin), ['tunnel', '--no-autoupdate', '--url', `http://127.0.0.1:${localPort}`]);
    const child = this.#spawnFn(
      w.cmd,
      w.args,
      {
        env: sanitizedTunnelEnv(),
        stdio: ['ignore', 'pipe', 'pipe'],
      },
    );
    trackTunnelChild(child);

    let logTail = '';
    const appendLog = (chunk) => {
      logTail += Buffer.isBuffer(chunk) ? chunk.toString('utf8') : String(chunk ?? '');
      if (logTail.length > MAX_TUNNEL_LOG_CHARS) {
        logTail = logTail.slice(-MAX_TUNNEL_LOG_CHARS);
      }
    };

    const host = await new Promise((resolveHost, rejectHost) => {
      let settled = false;
      const fail = async (reason) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        child.stdout?.removeListener('data', onData);
        child.stderr?.removeListener('data', onData);
        child.removeListener('error', onError);
        child.removeListener('close', onClose);
        await terminateChildProcess(child);
        rejectHost(new Error(reason));
      };

      const succeed = (hostname) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        child.stdout?.removeListener('data', onData);
        child.stderr?.removeListener('data', onData);
        child.removeListener('error', onError);
        child.removeListener('close', onClose);
        resolveHost(hostname);
      };

      const onData = (chunk) => {
        appendLog(chunk);
        const matches = logTail.matchAll(new RegExp(CLOUDFLARE_URL_RE.source, 'gi'));
        for (const m of matches) {
          try {
            const parsed = new URL(m[0]);
            const hostname = parsed.hostname.toLowerCase();
            if (
              parsed.protocol === 'https:' &&
              hostname.endsWith('.trycloudflare.com') &&
              hostname !== 'api.trycloudflare.com'
            ) {
              succeed(hostname);
              return;
            }
          } catch {
            // Wait for valid URL line.
          }
        }
      };

      const onError = (err) => {
        void fail(`cloudflared failed to spawn: ${err?.message || String(err)}`);
      };

      const onClose = (code, signal) => {
        const tailSummary = logTail.trim().slice(-240).replace(/\s+/g, ' ');
        void fail(
          `cloudflared exited before tunnel URL was ready (code=${code ?? 'null'}, signal=${signal ?? 'null'}${tailSummary ? `: ${tailSummary}` : ''})`,
        );
      };

      const timer = setTimeout(() => {
        void fail(`cloudflared tunnel startup timed out after ${this.#startupTimeoutMs}ms`);
      }, this.#startupTimeoutMs);
      timer.unref?.();

      child.on('error', onError);
      child.on('close', onClose);
      child.stdout?.on('data', onData);
      child.stderr?.on('data', onData);
    });

    const entry = {
      generation: (this.#nextGeneration += 1),
      refCount: 1,
      localPort,
      baseUrl: `https://${host}`,
      allowedHosts: [host],
      child,
      alive: true,
      stopping: false,
      stop: async () => {
        await terminateChildProcess(child);
      },
    };

    const onRuntimeExit = (reason = 'exited unexpectedly') => {
      if (this.#entries.get('cloudflared') === entry) {
        entry.alive = false;
        this.#entries.delete('cloudflared');
        if (!entry.stopping) {
          try {
            this.#onTransportDied?.('cloudflared', entry.generation, reason);
          } catch {
            // Ignore listener errors.
          }
        }
      }
    };
    child.once('error', (err) => {
      const msg = err?.message || String(err);
      this.#onLog?.(`cloudflared runtime error: ${msg}`);
      onRuntimeExit(msg);
    });
    child.once('close', (code, signal) => {
      onRuntimeExit(`code=${code ?? 'null'}, signal=${signal ?? 'null'}`);
    });

    return entry;
  }
}
