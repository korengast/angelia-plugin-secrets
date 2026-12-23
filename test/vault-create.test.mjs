// A new vault: never over a file that is there, and never because a file is missing.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { existsSync, readFileSync, readdirSync, writeFileSync } from 'node:fs';
import { Readable } from 'node:stream';
import { join } from 'node:path';
import { runAdminCli } from '../bin/angelia-secrets-admin.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { makeTempDir, parseDropUrl } from './helpers/index.mjs';

const KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };

test('a file that lands at the path of a new vault is never replaced', async (t) => {
  const dir = makeTempDir(t);
  for (const [name, Vault] of /** @type {[string, any][]} */ ([['a.kdbx', KdbxVault], ['b.enc', LocalAesVault]])) {
    const path = join(dir, name);
    const v = new Vault(path, { kdf: KDF });
    const making = v.create('a-passphrase');
    writeFileSync(path, 'the vault of a restore', { mode: 0o600 }); // while the key is still computed
    await assert.rejects(making, (err) => err.status === 409 && err.message.includes(`already a vault file at ${path}`));
    assert.equal(readFileSync(path, 'utf8'), 'the vault of a restore');
    assert.equal(v.isUnlocked(), false);
  }
  assert.deepEqual(readdirSync(dir).sort(), ['a.kdbx', 'b.enc']);
});

test('unlock with a missing vault file says the path and creates nothing; only --create makes a vault', async (t) => {
  const dir = makeTempDir(t);
  const path = join(dir, 'not-here.kdbx');
  const vault = new KdbxVault(path, { kdf: KDF });
  const policy = parseAndValidatePolicy(`version: 1\nowners: ["whatsapp:owner1"]\nvault:\n  backend: kdbx\n  path: ${path}\n  unlock: sealed\n`, { forbidGit: false, enforceOwnership: false });
  const broker = new BrokerCore({
    policy, vault, unlockManager: new UnlockManager({ vault, mode: 'sealed' }), stagingRoot: join(dir, 'staging'),
    enforceRootOwnership: false, allowInsecureDaemonRoutes: true, requireChatAuth: false,
  });
  t.after(() => broker.shutdown());

  // The form that /secret unlock opens.
  const drop = await broker.handleAdminRequest('POST', '/admin/drop/create', { kind: 'unlock', transport: 'localhost' });
  assert.equal(drop.status, 200, JSON.stringify(drop.json));
  const u = parseDropUrl(drop.json.url);
  const sent = await fetch(`${u.baseUrl}/d/${u.dropId}/submit`, {
    method: 'POST', headers: { 'content-type': 'application/json' },
    body: JSON.stringify(await encryptDropSubmission({ ...u, secret: 'a-passphrase' })),
  });
  assert.equal(sent.status, 409);
  assert.match((/** @type {any} */ (await sent.json())).error, /vault file does not exist: \S+not-here\.kdbx\. Nothing was created/);

  const out = [];
  const cli = (...args) => runAdminCli(args, {
    requestFn: (method, p, body) => broker.handleAdminRequest(method, p, body), stdin: Readable.from(['a-passphrase\n']), stdout: (s) => out.push(s),
  });
  await assert.rejects(cli('unlock', '--stdin'), /does not exist: \S+not-here\.kdbx.*unlock --create/);
  assert.equal(existsSync(path), false);
  await cli('unlock', '--create', '--stdin');
  assert.match(out.join(''), /A new, empty vault was made/);
  assert.equal(vault.isUnlocked(), true);
  await assert.rejects(cli('unlock', '--create', '--stdin'), /already a vault/);
  await broker.handleAdminRequest('POST', '/admin/lock', {});
  await cli('unlock', '--stdin');
  assert.equal(vault.isUnlocked(), true);
});
