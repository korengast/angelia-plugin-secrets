#!/usr/bin/env node
import { closeSync, lstatSync, openSync, readSync } from 'node:fs';
import { join } from 'node:path';
import { ReadStream, WriteStream } from 'node:tty';
import { pathToFileURL } from 'node:url';
import { loadPolicy } from '../src/broker/policy.mjs';
import { AuditLogger } from '../src/broker/security/audit.mjs';
import { cloudflaredNote } from '../src/broker/drops.mjs';
import { assertAbsoluteSafePath } from '../src/broker/security/fs-safe.mjs';
import { createSyncAdapterFromPolicy, createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import { zeroBuffer } from '../src/broker/storage/vault.mjs';
import { unixSocketJsonRequest } from '../src/shared/http-transport.mjs';
import { logMetadataOnly } from '../src/broker/security/fs-safe.mjs';

const FORBIDDEN_SECRET_FLAGS = new Set(['--value', '-v', '--secret', '--passphrase', '--password', '-p']);

function isForbiddenSecretOption(arg) {
  if (FORBIDDEN_SECRET_FLAGS.has(arg)) return true;
  const eq = arg.indexOf('=');
  if (eq > 0 && FORBIDDEN_SECRET_FLAGS.has(arg.slice(0, eq))) return true;
  if (/^-[vp].+/.test(arg)) return true;
  return false;
}

// Admin socket call. A response above the 1 MiB limit is an error, never a cut-off parse.
/** @param {Record<string, any>} opts0 */
export function adminSocketRequest({ socketPath, method, path, body, timeoutMs = 15_000, maxResponseBytes }) {
  return unixSocketJsonRequest({
    socketPath,
    method,
    path,
    body,
    timeoutMs,
    ...(maxResponseBytes !== undefined ? { maxResponseBytes } : {}),
    label: 'admin',
    timeoutMessage: 'admin socket request timed out',
  });
}

function hasTerminal() {
  try {
    closeSync(openSync('/dev/tty', 'r+'));
    return true;
  } catch {
    return false;
  }
}

function readHiddenFromTty(promptText) {
  let fd;
  try {
    fd = openSync('/dev/tty', 'r+');
  } catch {
    throw new Error('no interactive /dev/tty available; pipe value via --stdin instead');
  }
  const input = new ReadStream(fd);
  const output = new WriteStream(fd);
  output.write(promptText);
  if (typeof input.setRawMode === 'function') {
    input.setRawMode(true);
  }
  return new Promise((resolveRead, rejectRead) => {
    const chunks = [];
    const cleanup = () => {
      try {
        if (typeof input.setRawMode === 'function') input.setRawMode(false);
      } catch { /* ignore */ }
      input.removeAllListeners();
      input.destroy();
      output.destroy();
      try { closeSync(fd); } catch { /* ignore */ }
    };
    input.on('data', (buf) => {
      for (const byte of buf) {
        if (byte === 3) {
          output.write('\n');
          cleanup();
          rejectRead(new Error('cancelled'));
          return;
        }
        if (byte === 10 || byte === 13) {
          output.write('\n');
          cleanup();
          resolveRead(Buffer.concat(chunks).toString('utf8'));
          return;
        }
        if (byte === 127 || byte === 8) {
          chunks.pop();
          continue;
        }
        chunks.push(Buffer.from([byte]));
      }
    });
    input.on('error', (err) => {
      cleanup();
      rejectRead(err);
    });
  });
}

function readAllFromStream(stdinStream) {
  if (stdinStream && typeof stdinStream === 'object' && typeof stdinStream.on === 'function') {
    return new Promise((resolveIn, rejectIn) => {
      const chunks = [];
      let total = 0;
      stdinStream.on('data', (chunk) => {
        const b = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk), 'utf8');
        total += b.length;
        if (total > 256 * 1024) {
          rejectIn(new Error('stdin secret exceeds 256 KiB'));
          return;
        }
        chunks.push(b);
      });
      stdinStream.on('end', () => {
        const combined = Buffer.concat(chunks, total);
        const text = combined.toString('utf8').replace(/\r?\n$/, '');
        zeroBuffer(combined);
        resolveIn(text);
      });
      stdinStream.on('error', rejectIn);
    });
  }
  const chunks = [];
  const buf = Buffer.allocUnsafe(4096);
  let total = 0;
  while (true) {
    const n = readSync(0, buf, 0, buf.length, null);
    if (n === 0) break;
    total += n;
    if (total > 256 * 1024) {
      buf.fill(0);
      throw new Error('stdin secret exceeds 256 KiB');
    }
    chunks.push(Buffer.from(buf.subarray(0, n)));
  }
  buf.fill(0);
  const combined = Buffer.concat(chunks, total);
  const text = combined.toString('utf8').replace(/\r?\n$/, '');
  zeroBuffer(combined);
  return Promise.resolve(text);
}

function assertOfflineStateDirOwnership(safeDir) {
  const st = lstatSync(safeDir);
  if (st.isSymbolicLink() || !st.isDirectory()) {
    throw new Error(`offline state directory must be a real non-symlink directory: ${safeDir}`);
  }
  if (typeof process.getuid === 'function') {
    const uid = process.getuid();
    if (st.uid !== uid) {
      throw new Error(
        `offline command must run as the owner of ${safeDir} (dir uid=${st.uid}, current uid=${uid}) so files stay writable by the service`,
      );
    }
  }
}

async function assertNoLiveAdminSocket(socketPath) {
  if (!socketPath) return;
  try {
    const st = lstatSync(socketPath);
    if (!st.isSocket()) return;
  } catch (err) {
    if (err?.code === 'ENOENT' || err?.code === 'EACCES' || err?.code === 'ENOTDIR') return;
    throw err;
  }
  let live = false;
  try {
    const res = await adminSocketRequest({ socketPath, method: 'GET', path: '/admin/status', timeoutMs: 1500 });
    if (res.status > 0) live = true;
  } catch {
    // Unreachable/stale socket means broker is not running.
  }
  if (live) {
    throw new Error(`broker admin socket ${socketPath} is active; stop the broker or run the online command instead`);
  }
}

export async function runAdminCli(argv, opts = {}) {
  const stdout = opts.stdout ?? ((s) => process.stdout.write(s));
  const stderr = opts.stderr ?? ((s) => process.stderr.write(s));
  let socketPath = opts.socketPath ?? process.env.ANGELIA_SECRETS_ADMIN_SOCKET ?? '/run/angelia-secrets/admin.sock';
  const readSecretPrompt = opts.readSecret ?? (async ({ useStdin, prompt }) => {
    if (useStdin) return readAllFromStream(opts.stdin);
    return readHiddenFromTty(prompt);
  });

  const positional = [];
  const passthroughArgs = [];
  const flags = {
    stdin: false,
    drain: false,
    offline: false,
    noPolicyRootCheck: false,
    notes: undefined,
    dest: undefined,
    keys: undefined,
    owner: undefined,
    label: undefined,
    limit: undefined,
    keep: undefined,
    origin: undefined,
    rpId: undefined,
    via: undefined,
    ttl: undefined,
    secretName: undefined,
    localDir: undefined,
    policy: undefined,
    stateDir: undefined,
    workspaceDirs: [],
  };

  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      passthroughArgs.push(...argv.slice(i + 1));
      break;
    }
    if (isForbiddenSecretOption(a)) {
      const flagName = a.split('=', 1)[0];
      throw new Error(`secret values and passphrases must never be passed on argv (${flagName}); use TTY prompt or --stdin`);
    }
    if (a === '--socket') socketPath = argv[++i];
    else if (a === '--stdin') flags.stdin = true;
    else if (a === '--create') flags.create = true;
    else if (a === '--drain') flags.drain = true;
    else if (a === '--offline') flags.offline = true;
    else if (a === '--no-policy-root-check') flags.noPolicyRootCheck = true;
    else if (a === '--notes') flags.notes = argv[++i];
    else if (a === '--dest') flags.dest = argv[++i];
    else if (a === '--keys') flags.keys = argv[++i];
    else if (a === '--owner') flags.owner = argv[++i];
    else if (a === '--label') flags.label = argv[++i];
    else if (a === '--limit') flags.limit = Number.parseInt(argv[++i], 10);
    else if (a === '--keep') {
      const rawKeep = argv[++i];
      if (!/^\d+$/.test(String(rawKeep ?? ''))) {
        throw new Error(`--keep must be a non-negative integer (got ${String(rawKeep)})`);
      }
      flags.keep = Number.parseInt(rawKeep, 10);
    } else if (a === '--origin') flags.origin = argv[++i];
    else if (a === '--rp-id') flags.rpId = argv[++i];
    else if (a === '--via') flags.via = argv[++i];
    else if (a === '--ttl') {
      const rawTtl = argv[++i];
      if (!/^\d+$/.test(String(rawTtl ?? ''))) {
        throw new Error(`--ttl must be a positive integer in seconds (got ${String(rawTtl)})`);
      }
      flags.ttl = Number.parseInt(rawTtl, 10);
    } else if (a === '--secret-name') flags.secretName = argv[++i];
    else if (a === '--local-dir') flags.localDir = argv[++i];
    else if (a === '--policy') flags.policy = argv[++i];
    else if (a === '--state-dir') flags.stateDir = argv[++i];
    else if (a === '--workspace-dir') flags.workspaceDirs.push(argv[++i]);
    else if (a.startsWith('-')) {
      const flagName = a.split('=', 1)[0];
      throw new Error(`unknown option: ${flagName}`);
    } else positional.push(a);
  }

  const call = opts.requestFn ?? ((method, path, body, reqOpts) => adminSocketRequest({ socketPath, method, path, body, ...reqOpts }));
  const cmd = positional[0];
  if (!cmd || cmd === 'help') {
    stdout([
      'Usage: angelia-secrets-admin [--socket <path>] <command>',
      'Commands:',
      '  status | list | lock | sync | rebootstrap [--offline --policy <path> --state-dir <dir>] | reload-policy | notices [--drain]',
      '  set <name> [--notes <text>] [--stdin]',
      '  field <entry> <field> <value>   (a login field, such as AngeliaSuccessSelector or AngeliaHosts; an empty value removes it)',
      '  delete <name>',
      '  unlock [--create] [--stdin]   (--create: make a new vault when the file of the policy does not exist)',
      '  drop set <name> [--via <localhost|tailscale|cloudflared>] [--ttl <sec>]',
      '  drop unlock [--via <localhost|tailscale>] [--ttl <sec>]',
      '  drop once <action> [--secret-name <name>] [--via <...>] [--ttl <sec>] [-- <args...>]',
      '  drop list | drop cancel <id|all>',
      '  export-env <target>',
      '  export-angelia-env --dest <path> --keys <k1,k2> [--owner <user>]',
      '  2fa status | 2fa enroll-totp [--label <label>] [--stdin] | 2fa enroll-passkey [--label <label>] [--origin <url>] [--rp-id <host>] (asks in the terminal) | 2fa reset-lockout',
      '  audit [--limit <n>] | audit-prune [--keep <n>] [--offline --local-dir <dir>]',
    ].join('\n') + '\n');
    return 0;
  }

  const ensureOk = (res) => {
    if (res.status >= 400 || !res.json?.ok) {
      throw new Error(res.json?.error || `request failed (status ${res.status})`);
    }
    return res.json;
  };

  if (cmd === 'status') {
    const data = ensureOk(await call('GET', '/admin/status'));
    stdout(JSON.stringify(data, null, 2) + '\n');
    return 0;
  }

  if (cmd === 'list') {
    const data = ensureOk(await call('GET', '/admin/list'));
    for (const entry of data.entries) {
      stdout(`${entry.name}${entry.notes ? `  # ${entry.notes}` : ''}\n`);
    }
    if (!data.entries.length) stdout('(empty vault)\n');
    return 0;
  }

  if (cmd === 'notices') {
    const data = ensureOk(await call('GET', `/admin/notices${flags.drain ? '?drain=1' : ''}`));
    for (const n of data.notices) {
      stdout(`${JSON.stringify(n)}\n`);
    }
    if (!data.notices.length) stdout('(no notices)\n');
    return 0;
  }

  if (cmd === 'set') {
    const name = positional[1];
    if (!name || positional.length > 2) {
      throw new Error('usage: set <name> [--notes <text>] [--stdin] (never pass secret on argv)');
    }
    const value = await readSecretPrompt({ useStdin: flags.stdin, prompt: `Enter value for ${name}: ` });
    if (!value) throw new Error('secret value must not be empty');
    const data = ensureOk(await call('POST', '/admin/set', {
      name,
      value,
      ...(flags.notes !== undefined ? { notes: flags.notes } : {}),
    }));
    stdout(`Stored ${data.name}\n`);
    return 0;
  }

  if (cmd === 'field') {
    const [, name, field, value] = positional;
    if (positional.length !== 4) throw new Error("usage: field <entry> <field> '<value>' (an empty value removes it)");
    const data = ensureOk(await call('POST', '/admin/field', { name, field, value }));
    stdout(`${data.removed ? 'Removed' : 'Stored'} ${data.field} of ${data.name}\n`);
    return 0;
  }

  if (cmd === 'delete') {
    const name = positional[1];
    if (!name || positional.length > 2) throw new Error('usage: delete <name>');
    const data = ensureOk(await call('POST', '/admin/delete', { name }));
    stdout(data.deleted ? `Deleted ${name}\n` : `Not found: ${name}\n`);
    return 0;
  }

  if (cmd === 'unlock') {
    if (positional.length > 1) {
      throw new Error('usage: unlock [--create] [--stdin] (passphrase must never be passed on argv)');
    }
    const passphrase = await readSecretPrompt({ useStdin: flags.stdin, prompt: 'Enter vault passphrase: ' });
    if (flags.create && !flags.stdin && await readSecretPrompt({ useStdin: false, prompt: 'The same again (nobody can recover it): ' }) !== passphrase) {
      throw new Error('the two passphrases are not the same; nothing was created');
    }
    const res = await call('POST', '/admin/unlock', { passphrase, ...(flags.create ? { create: true } : {}) });
    if (res.json?.vaultMissing && !flags.create) throw new Error(`${res.json.error}. To make a new, empty vault there: angelia-secrets-admin unlock --create`);
    const data = ensureOk(res);
    stdout(data.created ? `A new, empty vault was made and is open (${data.mode})\n` : `Vault unlocked (${data.mode})\n`);
    return 0;
  }

  if (cmd === 'lock') {
    ensureOk(await call('POST', '/admin/lock', {}));
    stdout('Vault locked\n');
    return 0;
  }

  if (cmd === 'sync') {
    if (positional.length > 1) {
      throw new Error('usage: sync');
    }
    const data = ensureOk(await call('POST', '/admin/sync', {}, { timeoutMs: 55_000 }));
    stdout(
      `Sync ok (action=${data.action}, pulled=${Boolean(data.pulled)}, pushed=${Boolean(data.pushed)}, entries=${data.entryCount ?? '?'})${
        data.conflictCheckSkipped ? ` [WARNING: conflict check degraded: ${data.conflictCheckReason || 'unknown'}]` : ''
      }\n`,
    );
    return 0;
  }

  if (cmd === 'rebootstrap') {
    if (positional.length > 1) {
      throw new Error('usage: rebootstrap [--offline --policy <path> --state-dir <dir>]');
    }
    if (flags.offline) {
      if (!flags.policy) {
        throw new Error('rebootstrap --offline requires --policy <path>');
      }
      const targetStateDir = flags.stateDir ?? flags.localDir;
      if (!targetStateDir) {
        throw new Error('rebootstrap --offline requires --state-dir <dir>');
      }
      const safePolicyPath = assertAbsoluteSafePath(flags.policy, 'policy');
      const safeStateDir = assertAbsoluteSafePath(targetStateDir, 'stateDir');
      assertOfflineStateDirOwnership(safeStateDir);
      await assertNoLiveAdminSocket(socketPath);
      if (flags.noPolicyRootCheck) {
        stderr('WARNING: --no-policy-root-check skips root ownership verification on policy.yaml\n');
      }
      const cliWorkspaceDirs = flags.workspaceDirs.map((d) => assertAbsoluteSafePath(d, 'workspaceDir'));
      const policy = loadPolicy(safePolicyPath, {
        enforceOwnership: !flags.noPolicyRootCheck,
        workspaceDirs: cliWorkspaceDirs,
      });
      if (policy.vault.sync?.kind !== 'gdrive') {
        throw new Error('rebootstrap --offline requires policy.vault.sync.kind: "gdrive"');
      }
      const combinedWorkspaceDirs = Array.from(
        new Set([...cliWorkspaceDirs, ...(policy.workspace_dirs ?? [])]),
      );
      const vault = createVaultFromPolicy(policy, { workspaceDirs: combinedWorkspaceDirs });
      if (vault.exists()) {
        throw new Error('local live vault already exists; move or remove it offline before rebootstrap');
      }
      // bootstrapFromRemote() already acquires both .sync.lock and .lock internally.
      const syncAdapter = createSyncAdapterFromPolicy(
        policy,
        {
          vault,
          stateDir: safeStateDir,
          workspaceDirs: combinedWorkspaceDirs,
        },
        opts.testSyncOverrides ?? null,
      );
      const data = await syncAdapter.bootstrapFromRemote({ force: true });
      try {
        const logger = new AuditLogger(join(safeStateDir, 'audit.jsonl'));
        logger.record(
          {
            op: 'admin-rebootstrap-offline',
            caller: 'admin',
            verdict: 'ok',
            detail: `bootstrapped=${Boolean(data.bootstrapped)} md5=${data.md5 ?? '?'}`,
          },
          { nonCritical: true, noRotate: true },
        );
      } catch (err) {
        // Best-effort offline audit row.
        logMetadataOnly('angelia-secrets-admin', 'admin-rebootstrap-offline-audit-failed', err);
      }
      stdout(
        `Rebootstrap ok (offline=true, bootstrapped=${Boolean(data.bootstrapped)}, md5=${data.md5 ?? '?'}${
          data.quarantined ? ', quarantined=true' : ''
        })\n`,
      );
      return 0;
    }
    const data = ensureOk(await call('POST', '/admin/rebootstrap', {}, { timeoutMs: 55_000 }));
    stdout(
      `Rebootstrap ok (bootstrapped=${Boolean(data.bootstrapped)}, md5=${data.md5 ?? '?'}${
        data.quarantined ? ', quarantined=true' : ''
      })\n`,
    );
    return 0;
  }

  if (cmd === 'drop') {
    const sub = positional[1];
    if (sub === 'list') {
      const data = ensureOk(await call('GET', '/admin/drop/list'));
      for (const d of data.drops) {
        stdout(`${d.id}  ${d.kind}  target=${d.target}  via=${d.transport}  expires=${new Date(d.expiresAt).toISOString()}\n`);
      }
      if (!data.drops.length) stdout('(no active drops)\n');
      return 0;
    }
    if (sub === 'cancel') {
      const targetId = positional[2];
      if (!targetId || positional.length > 3) {
        throw new Error('usage: drop cancel <id|all>');
      }
      const data = ensureOk(
        await call('POST', '/admin/drop/cancel', targetId === 'all' ? { all: true } : { id: targetId }),
      );
      stdout(`Cancelled ${data.cancelled} drop(s)\n`);
      return 0;
    }
    if (sub === 'set') {
      const targetName = positional[2];
      if (!targetName || positional.length > 3) {
        throw new Error('usage: drop set <name> [--via <localhost|tailscale|cloudflared>] [--ttl <sec>]');
      }
      const data = ensureOk(await call('POST', '/admin/drop/create', {
        kind: 'set',
        target: targetName,
        ...(flags.via !== undefined ? { transport: flags.via } : {}),
        ...(flags.ttl !== undefined ? { ttlSeconds: flags.ttl } : {}),
      }));
      stdout(`Drop (${data.kind}, id=${data.id}, via=${data.transport}, expires=${new Date(data.expiresAt).toISOString()}):\n${data.url}${cloudflaredNote(data)}\n`);
      return 0;
    }
    if (sub === 'unlock') {
      if (positional.length > 2) {
        throw new Error('usage: drop unlock [--via <localhost|tailscale>] [--ttl <sec>]');
      }
      const data = ensureOk(await call('POST', '/admin/drop/create', {
        kind: 'unlock',
        ...(flags.via !== undefined ? { transport: flags.via } : {}),
        ...(flags.ttl !== undefined ? { ttlSeconds: flags.ttl } : {}),
      }));
      stdout(`Drop (${data.kind}, id=${data.id}, via=${data.transport}, expires=${new Date(data.expiresAt).toISOString()}):\n${data.url}${cloudflaredNote(data)}\n`);
      return 0;
    }
    if (sub === 'once') {
      const actionName = positional[2];
      if (!actionName || positional.length > 3) {
        throw new Error('usage: drop once <action> [--secret-name <name>] [--via <...>] [--ttl <sec>] [-- <args...>]');
      }
      const data = ensureOk(await call('POST', '/admin/drop/create', {
        kind: 'once',
        ...(flags.via !== undefined ? { transport: flags.via } : {}),
        ...(flags.ttl !== undefined ? { ttlSeconds: flags.ttl } : {}),
        consumer: {
          kind: 'action',
          action: actionName,
          ...(flags.secretName ? { secretName: flags.secretName } : {}),
          args: passthroughArgs,
        },
      }));
      stdout(`Drop (${data.kind}, id=${data.id}, via=${data.transport}, expires=${new Date(data.expiresAt).toISOString()}):\n${data.url}${cloudflaredNote(data)}\n`);
      return 0;
    }
    throw new Error('usage: drop set <name> | drop unlock | drop once <action> | drop list | drop cancel <id|all>');
  }

  if (cmd === 'export-env') {
    const target = positional[1];
    if (!target || positional.length > 2) throw new Error('usage: export-env <target>');
    const data = ensureOk(await call('POST', '/admin/export-env', { target }));
    stdout(`Exported ${data.keysCount} key(s) to ${data.path} (mode 0o${(data.mode ?? 0o600).toString(8)})\n`);
    return 0;
  }

  if (cmd === 'export-angelia-env') {
    if (!flags.dest || !flags.keys) {
      throw new Error('usage: export-angelia-env --dest <path> --keys <k1,k2> [--owner <user>]');
    }
    const keys = flags.keys.split(',').map((s) => s.trim()).filter(Boolean);
    const data = ensureOk(await call('POST', '/admin/export-angelia-env', {
      destPath: flags.dest,
      keys,
      ...(flags.owner ? { targetUser: flags.owner } : {}),
    }));
    stderr(`${data.warning}\n`);
    stdout(`Updated ${data.keysCount} key(s) in ${data.path}\n`);
    return 0;
  }

  if (cmd === '2fa') {
    const sub = positional[1];
    if (sub === 'status') {
      const data = ensureOk(await call('GET', '/admin/status'));
      stdout(JSON.stringify(data.twoFactor, null, 2) + '\n');
      return 0;
    }
    if (sub === 'enroll-totp') {
      const begun = ensureOk(await call('POST', '/admin/2fa/enroll-totp', { label: flags.label ?? 'owner' }));
      stdout(`TOTP URI: ${begun.otpauthUri}\n`);
      const code = (await readSecretPrompt({ useStdin: flags.stdin, prompt: 'Enter 6-digit TOTP code to confirm: ' })).trim();
      const confirmed = ensureOk(await call('POST', '/admin/2fa/confirm-totp', {
        enrollmentId: begun.enrollmentId,
        code,
      }));
      stdout(`Enrolled TOTP (${confirmed.label})\n`);
      return 0;
    }
    if (sub === 'enroll-passkey') {
      // A yes from a script would be given before anybody saw the id, so it never comes from stdin.
      if (!(opts.hasTerminal ?? hasTerminal)()) throw new Error('nothing was added: this command shows the id of the new passkey and asks you about it, so run it in a terminal');
      const begun = ensureOk(await call('POST', '/admin/2fa/begin-passkey', {
        label: flags.label ?? 'owner',
        ...(flags.origin ? { origin: flags.origin } : {}),
        ...(flags.rpId ? { rpId: flags.rpId } : {}),
      }));
      stdout(`Open this link in the browser of the device that gets the passkey. It works once.\n${begun.enrollUrl}\nNever paste this link into a chat: who has it can make a passkey.\nRP ID: ${begun.rpId}\nExpires: ${new Date(begun.expiresAt).toISOString()}\nKeep this command open: it asks you to confirm the new passkey.\n`);
      const { enrollmentId } = begun;
      let state = { status: 'open' };
      while (state.status === 'open') {
        await new Promise((r) => { setTimeout(r, opts.pollMs ?? 1500); });
        state = ensureOk(await call('POST', '/admin/2fa/passkey-status', { enrollmentId }));
      }
      if (state.status !== 'waiting') throw new Error('the link expired before a passkey was made; nothing was added');
      stdout(`A passkey was made with the link. Its id:\n${state.credentialId}\nThe page on your device must show the same id.\n`);
      const answer = (await readSecretPrompt({ useStdin: false, prompt: 'Is it the same? Type yes to add it: ' })).trim().toLowerCase();
      const accept = answer === 'yes';
      const res = ensureOk(await call('POST', '/admin/2fa/confirm-passkey', { enrollmentId, credentialId: state.credentialId, accept }));
      if (!accept) {
        stderr('Not added. If the page on your device showed another id or an error, somebody else has used the link.\n');
        return 1;
      }
      stdout(`Added passkey (${res.label})\n`);
      return 0;
    }
    if (sub === 'reset-lockout') {
      ensureOk(await call('POST', '/admin/2fa/reset-lockout', {}));
      stdout('2FA global lockout cleared\n');
      return 0;
    }
    throw new Error('usage: 2fa status | 2fa enroll-totp [--label <label>] [--stdin] | 2fa enroll-passkey [--label <label>] [--origin <url>] [--rp-id <host>] | 2fa reset-lockout');
  }

  if (cmd === 'audit') {
    const lim = Number.isInteger(flags.limit) && flags.limit > 0 ? flags.limit : 50;
    const data = ensureOk(await call('GET', `/admin/audit?limit=${lim}`));
    for (const row of data.entries) {
      stdout(`${JSON.stringify(row)}\n`);
    }
    return 0;
  }

  if (cmd === 'audit-prune') {
    if (positional.length > 1) {
      throw new Error('usage: audit-prune [--keep <n>] [--offline --local-dir <dir>]');
    }
    if (flags.offline) {
      const targetDir = flags.localDir ?? flags.stateDir;
      if (!targetDir) {
        throw new Error('audit-prune --offline requires --local-dir <dir> (or --state-dir <dir>)');
      }
      const safeDir = assertAbsoluteSafePath(targetDir, 'localDir');
      assertOfflineStateDirOwnership(safeDir);
      await assertNoLiveAdminSocket(socketPath);
      const logger = new AuditLogger(join(safeDir, 'audit.jsonl'));
      const data = logger.pruneArchives({ keep: flags.keep ?? 4 });
      try {
        logger.record(
          {
            op: 'admin-audit-prune-offline',
            caller: 'admin',
            verdict: 'ok',
            detail: `pruned=${data.pruned} remaining=${data.remaining}`,
          },
          { nonCritical: true, noRotate: true },
        );
      } catch (err) {
        // Best-effort post-prune offline audit entry without rotating.
        logMetadataOnly('angelia-secrets-admin', 'admin-audit-prune-offline-audit-failed', err);
      }
      stdout(`Pruned ${data.pruned} audit archive(s) (${data.remaining} remaining)\n`);
      return 0;
    }
    const data = ensureOk(
      await call('POST', '/admin/audit/prune', flags.keep !== undefined ? { keep: flags.keep } : {}),
    );
    stdout(`Pruned ${data.pruned} audit archive(s) (${data.remaining} remaining)\n`);
    return 0;
  }

  if (cmd === 'reload-policy') {
    const data = ensureOk(await call('POST', '/admin/reload-policy', {}));
    stdout(`Policy reloaded (${data.actionsCount} action(s))\n`);
    return 0;
  }

  throw new Error(`unknown command: ${cmd}`);
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runAdminCli(process.argv.slice(2))
    .then((code) => process.exit(code))
    .catch((err) => {
      process.stderr.write(`error: ${err?.message || String(err)}\n`);
      process.exit(1);
    });
}
