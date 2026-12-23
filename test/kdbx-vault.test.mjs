import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import {
  chmodSync,
  copyFileSync,
  linkSync,
  mkdirSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  rmdirSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import * as kdbxweb from '../vendor/kdbxweb.mjs';
import { BrokerCore } from '../src/broker/core.mjs';
import { encryptDropSubmission } from '../src/broker/drops.mjs';
import { parseAndValidatePolicy } from '../src/broker/policy.mjs';
import { acquireFileLock, ensurePrivateDir } from '../src/broker/security/fs-safe.mjs';
import { runPinnedAction } from '../src/broker/runners/script-runner.mjs';
import { createVaultFromPolicy } from '../src/broker/storage/factory.mjs';
import {
  assertKdbxHeaderSafe,
  assertKdbxMagic,
  assertKdbxOuterHeaderBinarySafe,
  ensureKdbxArgon2Wired,
  KDBX_MAGIC,
  KdbxVault,
  scrubEntryProtectedValues,
  scrubProtectedValue,
  toArrayBuffer,
} from '../src/broker/storage/kdbx.mjs';
import { LocalAesVault } from '../src/broker/storage/local-aes.mjs';
import { UnlockManager } from '../src/broker/storage/unlock.mjs';
import { VAULT_STORAGE_METHODS, zeroBuffer } from '../src/broker/storage/vault.mjs';
import { verifyVendorKdbxwebBundle } from '../scripts/build-vendor-kdbxweb.mjs';
import {
  assertLocalModeAllowed,
  checkSecretsConfig,
  checkSecretsConfigDetailed,
  collectConfigWarnings,
  collectLocalModePaths,
} from '../src/plugin/checks.mjs';

const FAST_KDF = { algorithm: 'argon2id', memory: 8192, passes: 1, parallelism: 1 };

function sha256HexForTest(buf) {
  return createHash('sha256').update(buf).digest('hex');
}

function makeTempDir(prefix = 'secrets-t42-') {
  return mkdtempSync(join(tmpdir(), prefix));
}

test('KdbxVault implements storage contract and preserves Strongbox KDBX4 (AES-256, Argon2d 16MiB/12/2) + fields', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir();
  try {
    const kdbxPath = join(dir, 'vault.kdbx');
    chmodSync(dir, 0o700);

    // Create a pre-existing KDBX 4.0 vault with Argon2d (16 MiB, 12 iterations, parallelism 2) and AES-256
    const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('strong-master-pw-1'));
    await creds.ready;
    const rawDb = kdbxweb.Kdbx.create(creds, 'ExistingVault');
    rawDb.setVersion(4);
    rawDb.setKdf(kdbxweb.Consts.KdfId.Argon2d);
    const { ValueType } = kdbxweb.VarDictionary;
    rawDb.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(16384 * 1024));
    rawDb.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(12));
    rawDb.header.kdfParameters.set('P', ValueType.UInt32, 2);
    rawDb.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.Aes);

    const subGroup = rawDb.createGroup(rawDb.getDefaultGroup(), 'Infra');
    const apiEntry = rawDb.createEntry(subGroup);
    const origUuid = apiEntry.uuid.id;
    apiEntry.fields.set('Title', 'GH_TOKEN');
    apiEntry.fields.set('UserName', 'ci-bot');
    apiEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('old-token-val'));
    apiEntry.fields.set('URL', 'https://github.com/login');
    apiEntry.fields.set('Notes', 'existing note');
    apiEntry.fields.set('otp', kdbxweb.ProtectedValue.fromString('otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP'));
    apiEntry.fields.set('TimeOtp-Secret-Base32', kdbxweb.ProtectedValue.fromString('JBSWY3DPEHPK3PXP'));
    apiEntry.fields.set('CustomAccount', 'acct-99');
    apiEntry.tags = ['prod', 'ssh'];

    // Human-readable entry title with spaces/punctuation must not break open() or list()
    const humanEntry = rawDb.createEntry(rawDb.getDefaultGroup());
    humanEntry.fields.set('Title', 'My Cloud Account (Main)');
    humanEntry.fields.set('UserName', 'alice@example.com');
    humanEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('human-pw'));
    humanEntry.fields.set('URL', 'https://cloud.example.com');

    const protNotesEntry = rawDb.createEntry(rawDb.getDefaultGroup());
    protNotesEntry.fields.set('Title', 'PROTECTED_NOTE_ENTRY');
    protNotesEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('pw-notes'));
    protNotesEntry.fields.set('Notes', kdbxweb.ProtectedValue.fromString('TOP-SECRET-RECOVERY-CODE'));

    // Excluded RecycleBin and EntryTemplates entries must stay invisible
    const recycled = rawDb.createEntry(rawDb.getDefaultGroup());
    recycled.fields.set('Title', 'DELETED_SOON');
    recycled.fields.set('Password', kdbxweb.ProtectedValue.fromString('should-hide'));
    rawDb.remove(recycled);

    const tplGroup = rawDb.createGroup(rawDb.getDefaultGroup(), 'Templates');
    rawDb.meta.entryTemplatesGroup = tplGroup.uuid;
    const tplEntry = rawDb.createEntry(tplGroup);
    tplEntry.fields.set('Title', 'TEMPLATE_ITEM');
    tplEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('tpl-secret'));

    const initBuf = Buffer.from(await rawDb.save());
    writeFileSync(kdbxPath, initBuf, { mode: 0o600 });

    const vault = new KdbxVault(kdbxPath);
    for (const m of VAULT_STORAGE_METHODS) {
      assert.equal(typeof vault[m], 'function', `KdbxVault must implement ${m}()`);
    }
    assert.equal(vault.exists(), true);
    assert.equal(vault.isUnlocked(), false);
    assert.equal(vault.status().unlocked, false);

    await vault.open(Buffer.from('strong-master-pw-1', 'utf8'));
    assert.equal(vault.isUnlocked(), true);
    assert.equal(statSync(kdbxPath).mode & 0o777, 0o600);

    const listed = vault.list();
    assert.deepEqual(
      listed.map((e) => e.name),
      ['GH_TOKEN', 'My Cloud Account (Main)', 'PROTECTED_NOTE_ENTRY'],
    );
    for (const item of listed) {
      assert.equal('notes' in item, false, 'list() must never return or materialize KDBX Notes');
    }
    const protNotesInfo = vault.getEntryInfo('PROTECTED_NOTE_ENTRY');
    assert.equal(protNotesInfo.notes, undefined);
    assert.equal(protNotesInfo.hasProtectedNotes, true);
    assert.equal(vault.has('DELETED_SOON'), false);
    assert.equal(vault.has('TEMPLATE_ITEM'), false);
    assert.throws(() => vault.getSecretBuffer('DELETED_SOON'), /secret not found/);

    const info = vault.getEntryInfo('GH_TOKEN');
    assert.equal(info.uuid, origUuid);
    assert.equal(info.groupPath, 'Infra');
    assert.equal(info.userName, 'ci-bot');
    assert.equal(info.url, 'https://github.com/login');
    assert.equal(info.hasOtp, true);

    const otpUriBuf = vault.getSecretFieldBuffer('GH_TOKEN', 'otp');
    assert.equal(otpUriBuf.toString('utf8'), 'otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP');
    zeroBuffer(otpUriBuf);

    const otpSecretBuf = vault.getSecretFieldBuffer('GH_TOKEN', 'TimeOtp-Secret-Base32');
    assert.equal(otpSecretBuf.toString('utf8'), 'JBSWY3DPEHPK3PXP');
    zeroBuffer(otpSecretBuf);

    // Updating Password preserves UserName, URL, Notes, TOTP, custom fields, UUID, group, tags, KDF, and cipher
    await vault.set('GH_TOKEN', Buffer.from('line1\nline2-rotated', 'utf8'));
    assert.equal(vault.hasLocalEdits(), true);

    const savedBytes = readFileSync(kdbxPath);
    assertKdbxMagic(savedBytes);
    assert.equal(savedBytes.subarray(0, 4).equals(KDBX_MAGIC), true);
    assert.equal(savedBytes.includes(Buffer.from('line2-rotated')), false);

    const verifyDb = await kdbxweb.Kdbx.load(toArrayBuffer(savedBytes), creds);
    assert.equal(verifyDb.header.versionMajor, 4);
    assert.equal(verifyDb.header.dataCipherUuid.id, kdbxweb.Consts.CipherId.Aes);
    assert.equal(new kdbxweb.KdbxUuid(verifyDb.header.kdfParameters.get('$UUID')).id, kdbxweb.Consts.KdfId.Argon2d);
    assert.equal(verifyDb.header.kdfParameters.get('M').valueOf(), 16384 * 1024);
    assert.equal(verifyDb.header.kdfParameters.get('I').valueOf(), 12);
    assert.equal(verifyDb.header.kdfParameters.get('P'), 2);

    const verifyEntry = verifyDb.getObjectMap().entries.get(origUuid);
    assert.ok(verifyEntry);
    assert.equal(verifyEntry.parentGroup.name, 'Infra');
    assert.equal(verifyEntry.fields.get('UserName'), 'ci-bot');
    assert.equal(verifyEntry.fields.get('URL'), 'https://github.com/login');
    assert.equal(verifyEntry.fields.get('Notes'), 'existing note');
    assert.equal(verifyEntry.fields.get('otp').getText(), 'otpauth://totp/Example?secret=JBSWY3DPEHPK3PXP');
    assert.equal(verifyEntry.fields.get('TimeOtp-Secret-Base32').getText(), 'JBSWY3DPEHPK3PXP');
    assert.equal(verifyEntry.fields.get('CustomAccount'), 'acct-99');
    assert.deepEqual(verifyEntry.tags, ['prod', 'ssh']);
    assert.equal(verifyEntry.fields.get('Password').getText(), 'line1\nline2-rotated');
    assert.equal(verifyEntry.history.length, 1);
    assert.equal(verifyEntry.history[0].fields.get('Password').getText(), 'old-token-val');

    const pwBuf = vault.getSecretBuffer('GH_TOKEN');
    assert.equal(pwBuf.toString('utf8'), 'line1\nline2-rotated');
    zeroBuffer(pwBuf);

    // Permanent delete removes active entry AND adds KdbxDeletedObject tombstone
    assert.equal(await vault.delete('GH_TOKEN'), true);
    assert.equal(vault.has('GH_TOKEN'), false);
    assert.equal(await vault.delete('GH_TOKEN'), false);
    const verifyDeletedDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(kdbxPath)), creds);
    assert.ok(verifyDeletedDb.deletedObjects.some((d) => d.uuid?.id === origUuid));

    vault.lock();
    assert.equal(vault.isUnlocked(), false);
    assert.throws(() => vault.list(), /locked/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('factory, Argon2id+ChaCha20, KDBX composite keyfile, groupPath scoping, and BrokerCore 8-fail lockout', async () => {
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const stateDir = join(dir, 'state');
    const stagingDir = join(dir, 'staging');
    ensurePrivateDir(stateDir, 0o700);
    ensurePrivateDir(stagingDir, 0o700);

    const kdbxPath = join(stateDir, 'broker.kdbx');
    const keyfilePath = join(stateDir, 'vault.keyx');
    const wrongKeyfilePath = join(stateDir, 'wrong.keyx');
    writeFileSync(keyfilePath, Buffer.from(await kdbxweb.KdbxCredentials.createRandomKeyFile(2)), { mode: 0o600 });
    writeFileSync(wrongKeyfilePath, Buffer.from(await kdbxweb.KdbxCredentials.createRandomKeyFile(2)), { mode: 0o600 });

    const localAesPolicy = parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${join(stateDir, 'local.enc')}
  unlock: sealed
`);
    assert.equal(createVaultFromPolicy(localAesPolicy) instanceof LocalAesVault, true);

    const policy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: kdbx
  path: ${kdbxPath}
  unlock: sealed
  kdbx_keyfile: ${keyfilePath}
  kdbx_group: Infra/Prod
  kdbx_cipher: chacha20
  kdbx_kdf: argon2id
profiles:
  ops:
    allow_secrets: [SERVICE_A]
`);
    const vault = createVaultFromPolicy(policy, { kdf: FAST_KDF });
    assert.equal(vault instanceof KdbxVault, true);

    await vault.create(Buffer.from('correct-vault-pass', 'utf8'));
    await vault.set('SERVICE_A', Buffer.from('sec-a', 'utf8'), { notes: 'scoped note', userName: 'svc' });
    assert.equal(vault.status().hasKeyfile, true);
    assert.equal(vault.status().group, 'Infra/Prod');

    // Add a sibling entry outside groupPath directly via kdbxweb to verify groupPath isolation
    const creds = new kdbxweb.KdbxCredentials(
      kdbxweb.ProtectedValue.fromString('correct-vault-pass'),
      toArrayBuffer(readFileSync(keyfilePath)),
    );
    await creds.ready;
    const outsideDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(kdbxPath)), creds);
    assert.equal(outsideDb.header.dataCipherUuid.id, kdbxweb.Consts.CipherId.ChaCha20);
    const outsideEntry = outsideDb.createEntry(outsideDb.getDefaultGroup());
    outsideEntry.fields.set('Title', 'OUTSIDE_ENTRY');
    outsideEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('outside-pw'));
    writeFileSync(kdbxPath, Buffer.from(await outsideDb.save()), { mode: 0o600 });

    vault.lock();
    await vault.open(Buffer.from('correct-vault-pass', 'utf8'));
    assert.deepEqual(vault.list().map((e) => e.name), ['SERVICE_A']);
    assert.equal(vault.has('OUTSIDE_ENTRY'), false);
    assert.equal(vault.getEntryInfo('SERVICE_A').groupPath, 'Infra/Prod');

    // UnlockManager must refuse to synthesize a random unattended keyfile when vault already exists on disk
    vault.lock();
    const unlockMissingKey = new UnlockManager({
      vault,
      mode: 'unattended',
      keyfilePath: join(stateDir, 'missing-unattended.key'),
    });
    await assert.rejects(() => unlockMissingKey.initOrStart({ createIfMissing: true }), /requires existing keyfile/);

    // : unattended keyfile preserves leading/trailing spaces while stripping one trailing newline
    const spaceVaultPath = join(stateDir, 'space-pw.kdbx');
    const spaceKeyfilePath = join(stateDir, 'space.key');
    const spaceVault = new KdbxVault(spaceVaultPath, { kdf: FAST_KDF });
    await spaceVault.create(Buffer.from(' leading-space-pw ', 'utf8'));
    spaceVault.lock();
    writeFileSync(spaceKeyfilePath, Buffer.from(' leading-space-pw \n', 'utf8'), { mode: 0o600 });
    const spaceUnlock = new UnlockManager({
      vault: spaceVault,
      mode: 'unattended',
      keyfilePath: spaceKeyfilePath,
    });
    const spaceUnlockRes = await spaceUnlock.initOrStart({ createIfMissing: false });
    assert.equal(spaceUnlockRes.unlocked, true);
    spaceUnlock.lock();

    // Wrong keyfile & overly permissive keyfile fail closed
    const badKeyVault = new KdbxVault(kdbxPath, { kdbxKeyfilePath: wrongKeyfilePath, kdf: FAST_KDF });
    await assert.rejects(() => badKeyVault.open('correct-vault-pass'), (err) => err.invalidPassphrase === true);
    chmodSync(wrongKeyfilePath, 0o644);
    await assert.rejects(() => badKeyVault.open('correct-vault-pass'), /group-accessible/);

    // Verify BrokerCore sealed unlock lockout classifies wrong KDBX password as 403 -> triggers 429 lockout
    const unlockMgr = new UnlockManager({ vault, mode: 'sealed' });
    let nowMs = 1_700_500_000_000;
    const broker = new BrokerCore({
      policy,
      vault,
      unlockManager: unlockMgr,
      stagingRoot: stagingDir,
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
      maxUnlockFailures: 3,
      now: () => nowMs,
    });

    try {
      const admWrong = await broker.handleAdminRequest('POST', '/admin/unlock', { passphrase: 'wrong-password' });
      assert.equal(admWrong.status, 403);

      const dropCreate = await broker.handleAdminRequest('POST', '/admin/drop/create', {
        kind: 'unlock',
        transport: 'localhost',
      });
      assert.equal(dropCreate.status, 200);
      const parsedUrl = new URL(dropCreate.json.url);
      const hp = new URLSearchParams(parsedUrl.hash.slice(1));
      const dropId = parsedUrl.pathname.replace(/^\/d\//, '');
      const dropPort = broker.dropServer.port;

      for (let i = 0; i < 3; i++) {
        nowMs += 35_000;
        const payload = await encryptDropSubmission({
          dropId,
          serverPubB64u: hp.get('k'),
          submitTokenB64u: hp.get('t'),
          kind: hp.get('m'),
          target: hp.get('l'),
          secret: 'wrong-drop-password',
        });
        const submitRes = await fetch(`http://127.0.0.1:${dropPort}/d/${dropId}/submit`, {
          method: 'POST',
          headers: { 'content-type': 'application/json' },
          body: JSON.stringify(payload),
        });
        assert.equal(submitRes.status, i < 2 ? 403 : 410);
      }

      const lockedCreate = await broker.handleAdminRequest('POST', '/admin/drop/create', {
        kind: 'unlock',
        transport: 'localhost',
      });
      assert.equal(lockedCreate.status, 429);

      const okRes = await broker.handleAdminRequest('POST', '/admin/unlock', { passphrase: 'correct-vault-pass' });
      assert.equal(okRes.status, 200);
      assert.equal(vault.isUnlocked(), true);
    } finally {
      await broker.shutdown();
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('concurrent KdbxVault merge, ambiguous titles, lock-in-flight race, and rollback on write failure', async () => {
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);
    const kdbxPath = join(dir, 'concurrent.kdbx');

    const v1 = new KdbxVault(kdbxPath, { kdf: FAST_KDF });
    await v1.create('shared-pw');
    await v1.set('BASE_A', 'v0');
    await v1.set('DELETE_ME', 'dead');

    const v2 = new KdbxVault(kdbxPath, { kdf: FAST_KDF });
    await v2.open('shared-pw');

    // v2 deletes DELETE_ME and sets KEY_V2 on disk
    assert.equal(await v2.delete('DELETE_ME'), true);
    await v2.set('KEY_V2', 'from-v2');

    // v1 still holds stale disk hash and sets KEY_V1 -> pre-save merge preserves KEY_V2 + DeletedObjects tombstone
    await v1.set('KEY_V1', 'from-v1');
    assert.equal(v1.has('KEY_V1'), true);
    assert.equal(v1.has('KEY_V2'), true);
    assert.equal(v1.has('DELETE_ME'), false);

    // Mismatched root UUID remote database fails closed on mergeRemoteBytes
    const foreignPath = join(dir, 'foreign.kdbx');
    const vForeign = new KdbxVault(foreignPath, { kdf: FAST_KDF });
    await vForeign.create('shared-pw');
    await vForeign.set('FOREIGN', 'val');
    await assert.rejects(() => v1.mergeRemoteBytes(readFileSync(foreignPath)), /UUID does not match/i);

    // Duplicate active title fails closed on getSecretBuffer / set / delete
    const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('shared-pw'));
    await creds.ready;
    const dupDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(kdbxPath)), creds);
    const d1 = dupDb.createEntry(dupDb.getDefaultGroup());
    d1.fields.set('Title', 'DUP_KEY');
    d1.fields.set('Password', kdbxweb.ProtectedValue.fromString('p1'));
    const d2 = dupDb.createEntry(dupDb.getDefaultGroup());
    d2.fields.set('Title', 'DUP_KEY');
    d2.fields.set('Password', kdbxweb.ProtectedValue.fromString('p2'));
    writeFileSync(kdbxPath, Buffer.from(await dupDb.save()), { mode: 0o600 });

    v1.lock();
    await v1.open('shared-pw');
    assert.throws(() => v1.getSecretBuffer('DUP_KEY'), /ambiguous/);
    await assert.rejects(() => v1.set('DUP_KEY', 'p3'), /ambiguous/);
    await assert.rejects(() => v1.delete('DUP_KEY'), /ambiguous/);

    // : replacing on-disk .kdbx with an older copy while local is clean must MERGE inside readCurrentSnapshot, not roll back!
    const snapStalePath = join(dir, 'snap-stale.kdbx');
    const snapLivePath = join(dir, 'snap-live.kdbx');
    const vSnap = new KdbxVault(snapLivePath, { kdf: FAST_KDF });
    await vSnap.create('snap-pw');
    await vSnap.set('KEEP_NEW', 'v1');
    writeFileSync(snapStalePath, readFileSync(snapLivePath), { mode: 0o600 });
    await vSnap.set('ADDED_AFTER', 'must-stay-1');
    await vSnap.set('KEEP_NEW', 'v2-rotated');
    await vSnap.clearLocalEditState();
    assert.equal(vSnap.hasLocalEdits(), false);
    // Replace live file on disk with older snapStalePath (still missing ADDED_AFTER & still having KEEP_NEW=v1)
    writeFileSync(snapLivePath, readFileSync(snapStalePath), { mode: 0o600 });
    await vSnap.readCurrentSnapshot();
    assert.equal(vSnap.has('ADDED_AFTER'), true);
    const keepBuf = vSnap.getSecretBuffer('KEEP_NEW');
    assert.equal(keepBuf.toString('utf8'), 'v2-rotated');
    zeroBuffer(keepBuf);
    vSnap.lock();

    // Rollback on disk save error leaves existing entry and memory state unchanged, and later save() merges disk cleanly
    const rollbackPath = join(dir, 'rollback.kdbx');
    const vr = new KdbxVault(rollbackPath, { kdf: FAST_KDF });
    await vr.create('pw-roll');
    await vr.set('KEEP_KEY', 'before-fail');
    const vrDisk = new KdbxVault(rollbackPath, { kdf: FAST_KDF });
    await vrDisk.open('pw-roll');
    await vrDisk.set('DISK_CONCURRENT_KEY', 'from-disk');
    vrDisk.lock();
    chmodSync(dir, 0o500);
    try {
      await assert.rejects(() => vr.set('KEEP_KEY', 'should-rollback'));
    } finally {
      chmodSync(dir, 0o700);
    }
    const afterFail = vr.getSecretBuffer('KEEP_KEY');
    assert.equal(afterFail.toString('utf8'), 'before-fail');
    zeroBuffer(afterFail);
    await vr.save();
    assert.equal(vr.has('DISK_CONCURRENT_KEY'), true);

    // Synchronous lock() while async set() is queued fails closed
    const setPromise = vr.set('QUEUED_AFTER_LOCK', 'val');
    vr.lock();
    await assert.rejects(() => setPromise, /locked/);
  } finally {
    chmodSync(dir, 0o700);
    rmSync(dir, { recursive: true, force: true });
  }
});

test('security guards: Argon2 DoS bounds, symlink/hardlink/perms/git rejection, policy & checks', async () => {
  const dir = makeTempDir();
  try {
    chmodSync(dir, 0o700);

    // Argon2 DoS bounds rejection (crafted malicious header claiming 4 GiB RAM)
    const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('dos-pw'));
    await creds.ready;
    const dosDb = kdbxweb.Kdbx.create(creds, 'DosVault');
    dosDb.setVersion(4);
    dosDb.setKdf(kdbxweb.Consts.KdfId.Argon2id);
    const { ValueType } = kdbxweb.VarDictionary;
    dosDb.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(4 * 1024 * 1024 * 1024));
    dosDb.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(1));
    dosDb.header.kdfParameters.set('P', ValueType.UInt32, 1);
    await assert.rejects(
      () => kdbxweb.KeyEncryptorKdf.encrypt(toArrayBuffer(Buffer.alloc(32)), dosDb.header.kdfParameters),
      /out of safe bounds/,
    );
    await assert.rejects(() => dosDb.save(), /out of safe bounds/);

    // pre-KDF rejection of KDBX 3, KDBX 4 AES-KDF R=2^45, and Argon2 cost-product DoS
    const hV3 = kdbxweb.KdbxHeader.create();
    hV3.setVersion(3);
    hV3.generateSalts();
    hV3.keyEncryptionRounds = 100_000_000;
    const stmV3 = new kdbxweb.BinaryStream();
    hV3.write(stmV3);
    const v3Bytes = Buffer.from(stmV3.getWrittenBytes());
    assert.throws(() => assertKdbxHeaderSafe(v3Bytes), /only KDBX 4 is supported/);

    const hAes = kdbxweb.KdbxHeader.create();
    hAes.createKdfParameters(kdbxweb.Consts.KdfId.Aes);
    hAes.kdfParameters.set('R', ValueType.UInt64, new kdbxweb.Int64(0, 1 << 13));
    hAes.generateSalts();
    const stmAes = new kdbxweb.BinaryStream();
    hAes.write(stmAes);
    const aesDosBytes = Buffer.from(stmAes.getWrittenBytes());
    const t0 = Date.now();
    assert.throws(() => assertKdbxHeaderSafe(aesDosBytes), /unsupported KDF algorithm/);
    assert.ok(Date.now() - t0 < 200);

    const hArgonCost = kdbxweb.KdbxHeader.create();
    hArgonCost.createKdfParameters(kdbxweb.Consts.KdfId.Argon2id);
    hArgonCost.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(256 * 1024 * 1024));
    hArgonCost.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(32));
    hArgonCost.kdfParameters.set('P', ValueType.UInt32, 1);
    hArgonCost.generateSalts();
    const stmCost = new kdbxweb.BinaryStream();
    hArgonCost.write(stmCost);
    assert.throws(() => assertKdbxHeaderSafe(Buffer.from(stmCost.getWrittenBytes())), /cost product/);

    // Also prove KdbxVault open/mergeRemoteBytes/adoptRemoteBytes reject crafted AES/KDBX3 headers pre-KDF
    const victimPath = join(dir, 'victim-kdf.kdbx');
    const vVictim = new KdbxVault(victimPath, { kdf: FAST_KDF });
    await vVictim.create('dos-pw');
    await assert.rejects(() => vVictim.mergeRemoteBytes(aesDosBytes), /unsupported KDF algorithm/);
    await assert.rejects(() => vVictim.adoptRemoteBytes(v3Bytes), /only KDBX 4 is supported/);

    // ProtectedValue stores Uint8Array (not ArrayBuffer); scrubProtectedValue & scrubEntryProtectedValues zero all bytes
    const heldPv = kdbxweb.ProtectedValue.fromBinary(new Uint8Array(Buffer.from('super-secret-pv-value', 'utf8')));
    assert.equal(heldPv.value instanceof Uint8Array, true);
    assert.equal(heldPv.value instanceof ArrayBuffer, false);
    assert.equal(Buffer.from(heldPv.value).some((b) => b !== 0), true);
    scrubProtectedValue(heldPv);
    assert.equal(Buffer.from(heldPv.value).every((b) => b === 0), true);
    assert.equal(Buffer.from(heldPv.salt).every((b) => b === 0), true);

    const mockEntry = kdbxweb.KdbxEntry.create(dosDb.meta, dosDb.getDefaultGroup());
    const binPv = kdbxweb.ProtectedValue.fromBinary(new Uint8Array(Buffer.from('attachment-secret', 'utf8')));
    mockEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('entry-secret-1'));
    mockEntry.pushHistory();
    mockEntry.binaries.set('att.bin', { hash: 'h1', value: binPv });
    const entryPwVal = mockEntry.fields.get('Password').value;
    const histPwVal = mockEntry.history[0].fields.get('Password').value;
    scrubEntryProtectedValues(mockEntry);
    assert.equal(Buffer.from(entryPwVal).every((b) => b === 0), true);
    assert.equal(Buffer.from(histPwVal).every((b) => b === 0), true);
    assert.equal(Buffer.from(binPv.value).every((b) => b === 0), true);

    // preserveSharedBinaries guard: merging a remote DB containing attachments and saving/reloading must keep attachment intact!
    const attachA = new KdbxVault(join(dir, 'attach-a.kdbx'), { kdf: FAST_KDF });
    await attachA.create('att-pw');
    await attachA.set('BASE_ATT', 'v1');
    const attCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('att-pw'));
    await attCreds.ready;
    const attRemoteDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(join(dir, 'attach-a.kdbx'))), attCreds);
    const addedBin = await attRemoteDb.binaries.add(
      kdbxweb.ProtectedValue.fromBinary(new Uint8Array(Buffer.from('important-key-blob', 'utf8'))),
    );
    const attEntry = attRemoteDb.createEntry(attRemoteDb.getDefaultGroup());
    attEntry.fields.set('Title', 'WITH_ATTACHMENT');
    attEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('att-entry-pw'));
    attEntry.binaries.set('key.bin', addedBin);
    await attachA.mergeRemoteBytes(Buffer.from(await attRemoteDb.save()));
    const attachAReloaded = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(join(dir, 'attach-a.kdbx'))), attCreds);
    const reloadedBins = attachAReloaded.binaries.getAll();
    assert.equal(reloadedBins.length, 1);
    assert.equal(reloadedBins[0].value.getText(), 'important-key-blob');

    // clearLocalEditState(staleSha) preserves dirty state if disk modified concurrently; corrupt .editstate forces dirty=true
    const raceSha = sha256HexForTest(readFileSync(victimPath));
    await vVictim.set('BEFORE_CLEAR', 'v1');
    const clearDenied = await vVictim.clearLocalEditState(raceSha);
    assert.equal(clearDenied.cleared, false);
    assert.equal(vVictim.hasLocalEdits(), true);
    vVictim.lock();
    writeFileSync(`${victimPath}.editstate.json`, '{corrupt-json', { mode: 0o600 });
    await vVictim.open('dos-pw');
    assert.equal(vVictim.hasLocalEdits(), true);

    // Magic check rejects non-KDBX bytes
    assert.throws(() => assertKdbxMagic(Buffer.from('<html>bad</html>')), /invalid KDBX header magic/);

    // Symlink, hardlink, 0644, and git-repo path rejections
    const realKdbx = join(dir, 'real.kdbx');
    const vOk = new KdbxVault(realKdbx, { kdf: FAST_KDF });
    await vOk.create('pw-1');
    vOk.lock();

    const symKdbx = join(dir, 'sym.kdbx');
    symlinkSync(realKdbx, symKdbx);
    await assert.rejects(() => new KdbxVault(symKdbx).open('pw-1'), /symbolic link|ELOOP/i);

    const hlKdbx = join(dir, 'hardlink.kdbx');
    linkSync(realKdbx, hlKdbx);
    await assert.rejects(() => new KdbxVault(realKdbx).open('pw-1'), /multiple hard links/);
    rmSync(hlKdbx);

    chmodSync(realKdbx, 0o644);
    await assert.rejects(() => new KdbxVault(realKdbx).open('pw-1'), /group-accessible/);
    chmodSync(realKdbx, 0o600);

    const gitDir = join(dir, 'repo');
    mkdirSync(gitDir);
    execFileSync('git', ['init', '-q'], { cwd: gitDir });
    assert.throws(() => new KdbxVault(join(gitDir, 'leak.kdbx')), /git repository/);

    // Policy & checks.mjs coverage for KDBX + gdrive keys
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/v.enc
  unlock: sealed
  kdbx_keyfile: ${dir}/k.keyx
`),
      /only supported when policy\.vault\.backend is "kdbx"/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: local-aes
  path: ${dir}/v.enc
  unlock: sealed
  sync:
    kind: gdrive
    file_id: abc12345_def
    credentials_path: ${dir}/creds.json
`),
      /only supported when policy\.vault\.backend is "kdbx"/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: kdbx
  path: ${dir}/v.kdbx
  unlock: sealed
  sync:
    kind: gdrive
    file_id: "bad/id"
    credentials_path: ${dir}/creds.json
`),
      /valid Google Drive file ID/,
    );
    assert.throws(
      () => parseAndValidatePolicy(`
version: 1
vault:
  backend: kdbx
  path: ${dir}/v.kdbx
  unlock: sealed
  sync:
    kind: none
    auto_sync_on_write: true
`),
      /require sync\.kind: "gdrive"/,
    );

    const validPolicy = parseAndValidatePolicy(`
version: 1
vault:
  backend: kdbx
  path: ${dir}/v.kdbx
  unlock: sealed
  kdbx_keyfile: ${dir}/vault.keyx
  kdbx_group: Infra/Prod
  kdbx_cipher: chacha20
  kdbx_kdf: argon2d
  sync:
    kind: gdrive
    file_id: 1A2B3C4D_5E6F7G8H
    credentials_path: ${dir}/gdrive.json
    scope: drive
    auto_sync_on_write: true
`);
    assert.equal(validPolicy.vault.kdbx_group, 'Infra/Prod');
    assert.equal(validPolicy.vault.kdbx_cipher, 'chacha20');
    assert.equal(validPolicy.vault.kdbx_kdf, 'argon2d');
    assert.equal(validPolicy.vault.sync.auto_sync_on_write, true);
    assert.equal(validPolicy.vault.sync.scope, 'drive');

    const localPaths = collectLocalModePaths(join(dir, 'state'), {}, validPolicy).map((x) => x.label);
    assert.equal(localPaths.includes('policy.vault.kdbx_keyfile'), true);
    assert.equal(localPaths.includes('policy.vault.dir'), true);
    assert.equal(localPaths.includes('policy.vault.sync.credentials_path'), true);
    assert.equal(localPaths.includes('policy.vault.sync.credentials_dir'), true);

    // Mode A sealed + gdrive refuses Linux & unsandboxed profiles, exact-file-only private_paths, and syncOpts
    const modeAGdriveCfg = {
      turn_origin: { owners: ['whatsapp:10000000001'] },
      defaults: { handoff: 'whatsapp:10000000001', private_paths: [join(dir, '**'), join(dir, 'state/**')] },
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
    };
    assert.throws(
      () => assertLocalModeAllowed(modeAGdriveCfg, join(dir, 'state'), { mode: 'local', local_dir: join(dir, 'state') }, validPolicy, { platform: 'linux' }),
      /plaintext Drive credentials/,
    );
    assert.throws(
      () =>
        assertLocalModeAllowed(
          { ...modeAGdriveCfg, profiles: { ops: { backend: 'claude-code', sandbox: false } } },
          join(dir, 'state'),
          { mode: 'local', local_dir: join(dir, 'state') },
          validPolicy,
          { platform: 'darwin' },
        ),
      /unsandboxed/,
    );
    const exactOnlyCfg = {
      ...modeAGdriveCfg,
      defaults: {
        handoff: 'whatsapp:10000000001',
        private_paths: [
          join(dir, 'state'),
          join(dir, 'v.kdbx'),
          join(dir, 'vault.keyx'),
          join(dir, 'gdrive.json'),
        ],
      },
    };
    assert.throws(
      () => assertLocalModeAllowed(exactOnlyCfg, join(dir, 'state'), { mode: 'local', local_dir: join(dir, 'state') }, validPolicy, { platform: 'darwin' }),
      /policy\.vault\.dir/,
    );
    assert.throws(
      () => assertLocalModeAllowed(modeAGdriveCfg, join(dir, 'state'), { mode: 'local', syncOpts: { forbidGit: false } }, validPolicy, { platform: 'darwin' }),
      /syncOpts is forbidden/,
    );
    const checkIssues = await checkSecretsConfig(
      { ...modeAGdriveCfg, profiles: { ops: { backend: 'claude-code', sandbox: false } } },
      join(dir, 'state'),
      { mode: 'local', local_dir: join(dir, 'state'), approval_chat: 'whatsapp:10000000001', syncOpts: { foo: 1 } },
      { platform: 'darwin', policy: validPolicy },
    );
    assert.equal(checkIssues.some((m) => m.includes('syncOpts is forbidden')), true);
    assert.equal(checkIssues.some((m) => m.includes('plaintext Drive credentials')), true);

    // acquireFileLock immediately breaks forged future-createdAt locks even for live PID
    const forgedLockPath = join(dir, 'future-forged.lock');
    writeFileSync(forgedLockPath, JSON.stringify({ pid: process.pid, createdAt: Date.now() + 86_400_000 }), { mode: 0o600 });
    const acquiredForged = await acquireFileLock(forgedLockPath, { timeoutMs: 250, staleMs: 60_000 });
    acquiredForged.release();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('binary TLV/VarDict bounds, configurable Argon2 limits, remote header adoption, editstate sha256/warning, vendor manifest, config warnings, and NAME#field', async () => {
  ensureKdbxArgon2Wired();
  const dir = makeTempDir('secrets-t42-lows-');
  try {
    chmodSync(dir, 0o700);
    const { ValueType } = kdbxweb.VarDictionary;

    // binary outer TLV & VarDictionary bounds fail before KdbxHeader.read
    const oversizedHeader = Buffer.alloc(64);
    KDBX_MAGIC.copy(oversizedHeader, 0);
    Buffer.from([0x67, 0xfb, 0x4b, 0xb5]).copy(oversizedHeader, 4);
    oversizedHeader.writeUInt16LE(0, 8);
    oversizedHeader.writeUInt16LE(4, 10);
    oversizedHeader.writeUInt8(1, 12); // Comment field
    oversizedHeader.writeUInt32LE(70 * 1024, 13);
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(oversizedHeader, 'oversized-hdr'),
      /outer header field exceeds safe bounds/,
    );
    assert.throws(() => assertKdbxHeaderSafe(oversizedHeader, 'oversized-hdr'), /exceeds safe bounds/);

    const manyFieldsParts = [Buffer.from([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00])];
    for (let i = 0; i < 65; i++) {
      manyFieldsParts.push(Buffer.from([1, 0, 0, 0, 0]));
    }
    manyFieldsParts.push(Buffer.from([0, 4, 0, 0, 0, 0, 0, 0, 0]));
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(Buffer.concat(manyFieldsParts), 'many-fields'),
      /outer header field count/,
    );

    const varDictParts = [Buffer.from([0, 1])];
    for (let i = 0; i < 65; i++) {
      const k = Buffer.from(`k${i}`, 'utf8');
      const rec = Buffer.alloc(1 + 4 + k.length + 4 + 4);
      let off = 0;
      rec.writeUInt8(4, off);
      off += 1;
      rec.writeInt32LE(k.length, off);
      off += 4;
      k.copy(rec, off);
      off += k.length;
      rec.writeInt32LE(4, off);
      off += 4;
      rec.writeUInt32LE(i, off);
      varDictParts.push(rec);
    }
    varDictParts.push(Buffer.from([0]));
    const bigDict = Buffer.concat(varDictParts);
    const dictHdr = Buffer.alloc(12 + 5 + bigDict.length + 9);
    KDBX_MAGIC.copy(dictHdr, 0);
    Buffer.from([0x67, 0xfb, 0x4b, 0xb5]).copy(dictHdr, 4);
    dictHdr.writeUInt16LE(0, 8);
    dictHdr.writeUInt16LE(4, 10);
    dictHdr.writeUInt8(11, 12);
    dictHdr.writeUInt32LE(bigDict.length, 13);
    bigDict.copy(dictHdr, 17);
    dictHdr.writeUInt8(0, 17 + bigDict.length);
    dictHdr.writeUInt32LE(4, 18 + bigDict.length);
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(dictHdr, 'many-vardict-items'),
      /maximum VarDictionary item count/,
    );

    // Duplicate KdfParameters field 11, non-1 VarDictionary major version, and trailing bytes rejected
    const minDict = Buffer.from([0, 1, 0]);
    const buildHeaderWithDicts = (dicts) => {
      const parts = [Buffer.from([0x03, 0xd9, 0xa2, 0x9a, 0x67, 0xfb, 0x4b, 0xb5, 0x00, 0x00, 0x04, 0x00])];
      for (const { fieldId, payload } of dicts) {
        const fh = Buffer.alloc(5);
        fh.writeUInt8(fieldId, 0);
        fh.writeUInt32LE(payload.length, 1);
        parts.push(fh, payload);
      }
      parts.push(Buffer.from([0, 4, 0, 0, 0, 0, 0, 0, 0]));
      return Buffer.concat(parts);
    };
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(buildHeaderWithDicts([{ fieldId: 11, payload: minDict }, { fieldId: 11, payload: minDict }]), 'dup-field11'),
      /duplicate outer header field 11/,
    );
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(buildHeaderWithDicts([{ fieldId: 11, payload: Buffer.from([0, 2, 0]) }]), 'bad-dict-ver'),
      /unsupported version 2/,
    );
    assert.throws(
      () => assertKdbxOuterHeaderBinarySafe(buildHeaderWithDicts([{ fieldId: 11, payload: Buffer.from([0, 1, 0, 0xaa]) }]), 'trailing-dict'),
      /trailing bytes after terminator/,
    );

    // configurable Argon2 bounds, reload-policy guard, and remote relative multiplier
    const wsDir = join(dir, 'ws');
    const stateDir = join(dir, 'state');
    const stagingDir = join(dir, 'staging');
    ensurePrivateDir(wsDir, 0o700);
    ensurePrivateDir(stateDir, 0o700);
    ensurePrivateDir(stagingDir, 0o700);
    const localKdbxPath = join(stateDir, 'bounded.kdbx');

    const localAesPolicy = `
version: 1
vault:
  backend: local-aes
  path: ${join(dir, 'aes.enc')}
  unlock: sealed
  kdbx_max_argon2_memory_kib: 16384
`;
    assert.throws(() => parseAndValidatePolicy(localAesPolicy), /only supported when policy\.vault\.backend is "kdbx"/);

    const makeBoundedPolicy = (maxMem, mult) => `
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${localKdbxPath}
  unlock: sealed
  kdbx_max_argon2_memory_kib: ${maxMem}
  kdbx_max_argon2_iterations: 8
  kdbx_max_argon2_parallelism: 2
  kdbx_max_argon2_cost_product: ${maxMem * 8}
  kdbx_remote_cost_multiplier: ${mult}
`;
    const policyPath = join(dir, 'bounded-policy.yaml');
    writeFileSync(policyPath, makeBoundedPolicy(65536, 2), { mode: 0o600 });
    const boundedPolicy = parseAndValidatePolicy(readFileSync(policyPath, 'utf8'));
    assert.equal(boundedPolicy.vault.kdbx_max_argon2_memory_kib, 65536);
    assert.equal(boundedPolicy.vault.kdbx_remote_cost_multiplier, 2);

    const boundedVault = createVaultFromPolicy(boundedPolicy, { workspaceDirs: [wsDir], kdf: FAST_KDF });
    await boundedVault.create('bounded-pw');
    await boundedVault.set('LOCAL_ONLY', 'v-local');

    // Remote 32 MiB KDBX (< 64 MiB static limit, > 8 MiB * mult=2 = 16 MiB) is rejected pre-KDF by relative limit!
    const heavyRemotePath = join(dir, 'heavy-remote.kdbx');
    const heavyRemoteVault = new KdbxVault(heavyRemotePath, {
      kdf: { algorithm: 'argon2id', memory: 32768, passes: 1, parallelism: 1 },
    });
    await heavyRemoteVault.create('bounded-pw');
    const heavyBytes = readFileSync(heavyRemotePath);
    const tRel0 = Date.now();
    await assert.rejects(() => boundedVault.mergeRemoteBytes(heavyBytes), /out of safe bounds.*16384 KiB/);
    assert.equal(Date.now() - tRel0 < 200, true);

    // Reload-policy rejects live changes to kdbx_max_argon2_memory_kib or kdbx_remote_cost_multiplier
    const unlockMgr = new UnlockManager({ vault: boundedVault, mode: 'sealed' });
    const broker = new BrokerCore({
      policy: boundedPolicy,
      policyPath,
      policyLoadOpts: { enforceOwnership: false, workspaceDirs: [wsDir] },
      vault: boundedVault,
      unlockManager: unlockMgr,
      stagingRoot: stagingDir,
      workspaceDirs: [wsDir],
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    writeFileSync(policyPath, makeBoundedPolicy(32768, 2), { mode: 0o600 });
    const reloadMemFail = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
    assert.equal(reloadMemFail.status, 400);
    assert.match(reloadMemFail.json.error, /broker restart is required/);

    writeFileSync(policyPath, makeBoundedPolicy(65536, 4), { mode: 0o600 });
    const reloadMultFail = await broker.handleAdminRequest('POST', '/admin/reload-policy', {});
    assert.equal(reloadMultFail.status, 400);
    assert.match(reloadMultFail.json.error, /broker restart is required/);

    // Policy lower maxMemoryKib also blocks opening heavier vault (32 MiB > 16 MiB policy cap)
    const strictPolicy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${heavyRemotePath}
  unlock: sealed
  kdbx_max_argon2_memory_kib: 16384
  kdbx_max_argon2_iterations: 8
  kdbx_max_argon2_parallelism: 2
  kdbx_max_argon2_cost_product: 131072
  kdbx_remote_cost_multiplier: 2
`);
    const strictVault = createVaultFromPolicy(strictPolicy, { workspaceDirs: [wsDir] });
    await assert.rejects(() => strictVault.open('bounded-pw'), /out of safe bounds.*16384 KiB/);
    assert.throws(() => assertKdbxHeaderSafe(heavyBytes, 'strict-heavy', { maxMemoryKib: 16384 }), /limit 16384 KiB/);
    await broker.shutdown();

    // newer remote settingsChanged adopts remote KDF/cipher on merge without corrupting on scrub
    const mergeDir = join(dir, 'header-merge');
    ensurePrivateDir(mergeDir, 0o700);
    const localHdrPath = join(mergeDir, 'local.kdbx');
    const warnings = [];
    const vHdrLocal = new KdbxVault(localHdrPath, {
      kdf: FAST_KDF,
      cipher: 'aes-256',
      onWarning: (w) => warnings.push(w),
    });
    await vHdrLocal.create('hdr-pw');
    const initialSnap = readFileSync(localHdrPath);
    await vHdrLocal.set('LOCAL_KEEP', 'keep-me');

    const credsRemote = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('hdr-pw'));
    await credsRemote.ready;
    const remoteDbNewer = await kdbxweb.Kdbx.load(toArrayBuffer(initialSnap), credsRemote);
    remoteDbNewer.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.ChaCha20);
    remoteDbNewer.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(2));
    remoteDbNewer.meta.settingsChanged = new Date(Date.now() + 120_000);
    const remoteEntry = remoteDbNewer.createEntry(remoteDbNewer.getDefaultGroup());
    remoteEntry.fields.set('Title', 'REMOTE_KEEP');
    remoteEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('remote-pw'));
    const newerRemoteBytes = Buffer.from(await remoteDbNewer.save());

    await vHdrLocal.mergeRemoteBytes(newerRemoteBytes);
    assert.equal(vHdrLocal.has('LOCAL_KEEP'), true);
    assert.equal(vHdrLocal.has('REMOTE_KEEP'), true);
    const mergedDiskBytes = readFileSync(localHdrPath);
    const checkCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('hdr-pw'));
    await checkCreds.ready;
    const reloadedMerged = await kdbxweb.Kdbx.load(toArrayBuffer(mergedDiskBytes), checkCreds);
    assert.equal(reloadedMerged.header.dataCipherUuid.id, kdbxweb.Consts.CipherId.ChaCha20);
    assert.equal(reloadedMerged.header.kdfParameters.get('I').valueOf(), 2);

    // Older remote settingsChanged must NOT downgrade newer local ChaCha20 cipher
    const olderRemoteDb = await kdbxweb.Kdbx.load(toArrayBuffer(initialSnap), credsRemote);
    olderRemoteDb.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.Aes);
    olderRemoteDb.meta.settingsChanged = new Date(1_600_000_000_000);
    await vHdrLocal.mergeRemoteBytes(Buffer.from(await olderRemoteDb.save()));
    const checkAfterOlder = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(localHdrPath)), checkCreds);
    assert.equal(checkAfterOlder.header.dataCipherUuid.id, kdbxweb.Consts.CipherId.ChaCha20);

    // Merging newer remote with weaker Argon2 KDF refuses downgrade & emits warning while still merging entries
    const strongPath = join(mergeDir, 'strong-local.kdbx');
    const downgradeWarnings = [];
    const vStrong = new KdbxVault(strongPath, {
      kdf: { algorithm: 'argon2id', memory: 16384, passes: 2, parallelism: 1 },
      onWarning: (w) => downgradeWarnings.push(w),
    });
    await vStrong.create('strong-pw');
    const strongSnap = readFileSync(strongPath);
    const credsStrong = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('strong-pw'));
    await credsStrong.ready;
    const weakerRemoteDb = await kdbxweb.Kdbx.load(toArrayBuffer(strongSnap), credsStrong);
    weakerRemoteDb.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(8192 * 1024));
    weakerRemoteDb.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(1));
    weakerRemoteDb.meta.settingsChanged = new Date(Date.now() + 180_000);
    const weakEntry = weakerRemoteDb.createEntry(weakerRemoteDb.getDefaultGroup());
    weakEntry.fields.set('Title', 'WEAKER_REMOTE_ENTRY');
    weakEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('weak-merged-pw'));
    await vStrong.mergeRemoteBytes(Buffer.from(await weakerRemoteDb.save()));
    assert.equal(vStrong.has('WEAKER_REMOTE_ENTRY'), true);
    assert.equal(downgradeWarnings.some((w) => w.type === 'kdbx-kdf-downgrade-refused'), true);
    const reloadedStrong = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(strongPath)), credsStrong);
    assert.equal(reloadedStrong.header.kdfParameters.get('M').valueOf(), 16384 * 1024);
    assert.equal(reloadedStrong.header.kdfParameters.get('I').valueOf(), 2);

    // adoptRemoteBytes also refuses weaker remote KDF (and argon2id -> argon2d downgrade)
    await vStrong.clearLocalEditState();
    const adoptDowngradeRes = await vStrong.adoptRemoteBytes(Buffer.from(await weakerRemoteDb.save()));
    assert.equal(adoptDowngradeRes.adopted, false);
    assert.equal(adoptDowngradeRes.merged, true);
    const reloadedAfterAdopt = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(strongPath)), credsStrong);
    assert.equal(reloadedAfterAdopt.header.kdfParameters.get('M').valueOf(), 16384 * 1024);
    assert.equal(reloadedAfterAdopt.header.kdfParameters.get('I').valueOf(), 2);
    vStrong.lock();

    // .editstate.json vaultSha256 tagging, mismatch fallback, and deduplicated sidecar write warning
    const sidecarPath = `${localHdrPath}.editstate.json`;
    const validSidecar = JSON.parse(readFileSync(sidecarPath, 'utf8'));
    assert.equal(validSidecar.vaultSha256, sha256HexForTest(readFileSync(localHdrPath)));

    vHdrLocal.lock();
    writeFileSync(
      sidecarPath,
      JSON.stringify({ version: 1, vaultSha256: '0'.repeat(64), dirty: false, editState: { added: [] } }),
      { mode: 0o600 },
    );
    const reopenWarnings = [];
    const vSidecarCheck = new KdbxVault(localHdrPath, {
      kdf: FAST_KDF,
      onWarning: (w) => reopenWarnings.push(w),
    });
    await vSidecarCheck.open('hdr-pw');
    assert.equal(vSidecarCheck.hasLocalEdits(), true);
    assert.equal(reopenWarnings.some((w) => w.type === 'kdbx-sidecar-mismatch'), true);

    vSidecarCheck.lock();
    const writeFailWarnings = [];
    const vWriteWarn = new KdbxVault(localHdrPath, {
      kdf: FAST_KDF,
      onWarning: (w) => writeFailWarnings.push(w),
    });
    await vWriteWarn.open('hdr-pw');
    // Placing a directory at .editstate.json forces atomic rename EISDIR failure cleanly.
    rmSync(sidecarPath, { force: true });
    mkdirSync(sidecarPath, { mode: 0o700 });
    await vWriteWarn.set('WARN_1', 'v1');
    await vWriteWarn.set('WARN_2', 'v2');
    assert.equal(writeFailWarnings.filter((w) => w.type === 'kdbx-sidecar-warning').length, 1);
    rmdirSync(sidecarPath);
    await vWriteWarn.set('WARN_3', 'v3');
    assert.equal(JSON.parse(readFileSync(sidecarPath, 'utf8')).vaultSha256, sha256HexForTest(readFileSync(localHdrPath)));
    vWriteWarn.lock();

    // missing vaultSha256 treated as mismatch; __proto__ & unknown meta keys ignored in editState
    writeFileSync(
      sidecarPath,
      JSON.stringify({ version: 1, dirty: false, editState: { entries: {}, meta: {} } }),
      { mode: 0o600 },
    );
    const noShaWarnings = [];
    const vNoSha = new KdbxVault(localHdrPath, { kdf: FAST_KDF, onWarning: (w) => noShaWarnings.push(w) });
    await vNoSha.open('hdr-pw');
    assert.equal(vNoSha.hasLocalEdits(), true);
    assert.equal(noShaWarnings.some((w) => w.type === 'kdbx-sidecar-mismatch'), true);
    vNoSha.lock();

    writeFileSync(
      sidecarPath,
      JSON.stringify({
        version: 1,
        vaultSha256: sha256HexForTest(readFileSync(localHdrPath)),
        dirty: false,
        editState: {
          entries: { __proto__: { added: [1], deleted: [] }, constructor: { added: [2], deleted: [] } },
          meta: { pollutedKey: 'evil' },
        },
      }),
      { mode: 0o600 },
    );
    const vProtoSafe = new KdbxVault(localHdrPath, { kdf: FAST_KDF });
    await vProtoSafe.open('hdr-pw');
    assert.equal(({}).pollutedKey, undefined);
    assert.equal(vProtoSafe.hasLocalEdits(), false);
    vProtoSafe.lock();

    // MIN_REMOTE_FLOOR_MEMORY_KIB (8192 KiB) floor & readCurrentSnapshot refreshing #localKdfCost
    const floorPath = join(dir, 'floor-refresh.kdbx');
    const vFloor = new KdbxVault(floorPath, {
      kdf: FAST_KDF,
      remoteCostMultiplier: 2,
      argon2Limits: { maxMemoryKib: 65536, maxIterations: 8, maxParallelism: 2, maxCostProduct: 524288 },
    });
    await vFloor.create('floor-pw');
    await vFloor.clearLocalEditState();
    vFloor.lock();
    await vFloor.open('floor-pw');
    assert.equal(vFloor.getRemoteHeaderLimits().maxMemoryKib, 16384);
    const credsFloor = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('floor-pw'));
    await credsFloor.ready;
    const extDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(floorPath)), credsFloor);
    extDb.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(16384 * 1024));
    const extEntry = extDb.createEntry(extDb.getDefaultGroup());
    extEntry.fields.set('Title', 'EXT_KDF_UPDATE');
    extEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('ext-pw'));
    writeFileSync(floorPath, Buffer.from(await extDb.save()), { mode: 0o600 });
    await vFloor.readCurrentSnapshot();
    assert.equal(vFloor.getRemoteHeaderLimits().maxMemoryKib, 32768);
    vFloor.lock();

    // vendor kdbxweb manifest verify + tamper detection
    const repoRoot = join(new URL('.', import.meta.url).pathname, '..');
    const verifiedVendor = verifyVendorKdbxwebBundle({ rootDir: repoRoot });
    assert.equal(verifiedVendor.ok, true);
    assert.equal(verifiedVendor.checks.length, 3);

    const tamperRoot = join(dir, 'vendor-tamper');
    mkdirSync(join(tamperRoot, 'vendor'), { recursive: true });
    copyFileSync(join(repoRoot, 'vendor/kdbxweb.manifest.json'), join(tamperRoot, 'vendor/kdbxweb.manifest.json'));
    copyFileSync(join(repoRoot, 'vendor/kdbxweb.mjs'), join(tamperRoot, 'vendor/kdbxweb.mjs'));
    copyFileSync(join(repoRoot, 'vendor/kdbxweb.LICENSE'), join(tamperRoot, 'vendor/kdbxweb.LICENSE'));
    writeFileSync(join(tamperRoot, 'vendor/xmldom-compat.mjs'), '// tampered\n');
    const tamperRes = verifyVendorKdbxwebBundle({ rootDir: tamperRoot });
    assert.equal(tamperRes.ok, false);
    assert.equal(tamperRes.mismatches.length, 1);
    assert.equal(tamperRes.mismatches[0].path, 'vendor/xmldom-compat.mjs');

    // missing required bundle entry and non-64-hex hash fail verifyVendorKdbxwebBundle
    const badManifestPath = join(dir, 'bad-vendor-manifest.json');
    writeFileSync(badManifestPath, JSON.stringify({ files: { 'vendor/xmldom-compat.mjs': 'not-a-sha' } }));
    const badManifestRes = verifyVendorKdbxwebBundle({ rootDir: repoRoot, manifestPath: badManifestPath });
    assert.equal(badManifestRes.ok, false);
    assert.equal(badManifestRes.mismatches.some((m) => m.path === 'vendor/kdbxweb.mjs'), true);
    assert.equal(badManifestRes.mismatches.some((m) => m.path === 'vendor/xmldom-compat.mjs'), true);

    // collectConfigWarnings + checkSecretsConfigDetailed non-blocking warnings
    const warnOnlyPolicy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:10000000001
vault:
  backend: kdbx
  path: ${localHdrPath}
  unlock: sealed
  sync:
    kind: gdrive
    file_id: 1A2B3C4D_5E6F7G8H
    credentials_path: ${dir}/gdrive-warn.json
    scope: drive
`);
    const warnCfg = {
      turn_origin: { owners: ['whatsapp:10000000001'] },
      defaults: { handoff: 'whatsapp:10000000001', private_paths: [join(dir, '**'), join(dir, 'warn-state/**')] },
      profiles: { ops: { backend: 'claude-code', sandbox: true } },
    };
    const warnList = collectConfigWarnings(warnCfg, join(dir, 'warn-state'), { mode: 'local' }, { policy: warnOnlyPolicy });
    assert.equal(warnList.some((w) => w.includes('kdbx_group')), true);
    assert.equal(warnList.some((w) => w.includes('scope is "drive"')), true);
    const detailed = await checkSecretsConfigDetailed(
      warnCfg,
      join(dir, 'warn-state'),
      { mode: 'local', local_dir: join(dir, 'warn-state'), approval_chat: 'whatsapp:10000000001' },
      { platform: 'darwin', policy: warnOnlyPolicy },
    );
    assert.equal(detailed.errors.length, 0);
    assert.equal(detailed.warnings.length, 2);

    // KdbxVault NAME#field end-to-end with BrokerCore /run + runner scrubbing
    const fieldKdbxPath = join(stateDir, 'fields.kdbx');
    const vFields = new KdbxVault(fieldKdbxPath, { kdf: FAST_KDF });
    await vFields.create('fields-pw');
    const fDb = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(fieldKdbxPath)), await (async () => {
      const c = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('fields-pw'));
      await c.ready;
      return c;
    })());
    const fEntry = fDb.createEntry(fDb.getDefaultGroup());
    fEntry.fields.set('Title', 'BANK_PORTAL');
    fEntry.fields.set('UserName', 'portal-user-xyz');
    fEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('portal-pass-xyz'));
    fEntry.fields.set('URL', 'https://bank.example/login');
    fEntry.fields.set('otp', kdbxweb.ProtectedValue.fromString('otpauth://totp/Bank?secret=JBSWY3DPEHPK3PXP'));
    fEntry.fields.set('API_EXTRA', 'custom-extra-999');
    writeFileSync(fieldKdbxPath, Buffer.from(await fDb.save()), { mode: 0o600 });
    vFields.lock();
    await vFields.open('fields-pw');

    const fieldScriptPath = join(dir, 'field-script.mjs');
    const fieldScriptBody = `#!${process.execPath}
import { readFileSync } from 'node:fs';
const s = JSON.parse(readFileSync(3, 'utf8'));
process.stdout.write('USER=' + s['BANK_PORTAL#UserName'] + ' URL=' + s['BANK_PORTAL#URL'] + ' OTP=' + s['BANK_PORTAL#otp'] + ' EXTRA=' + s['BANK_PORTAL#API_EXTRA'] + '\\n');
`;
    writeFileSync(fieldScriptPath, fieldScriptBody, { mode: 0o750 });
    const fieldScriptSha = sha256HexForTest(Buffer.from(fieldScriptBody, 'utf8'));
    const fieldPolicy = parseAndValidatePolicy(`
version: 1
owners:
  - whatsapp:owner1
workspace_dirs:
  - ${wsDir}
vault:
  backend: kdbx
  path: ${fieldKdbxPath}
  unlock: sealed
actions:
  login-fields:
    script: ${fieldScriptPath}
    sha256: ${fieldScriptSha}
    secrets:
      - BANK_PORTAL#UserName
      - BANK_PORTAL#URL
      - BANK_PORTAL#otp
      - BANK_PORTAL#API_EXTRA
    inject: fd
    approval:
      - auto
  missing-field:
    script: ${fieldScriptPath}
    sha256: ${fieldScriptSha}
    secrets:
      - BANK_PORTAL#NO_SUCH_FIELD
    inject: fd
    approval:
      - auto
profiles:
  ops:
    allow_secrets:
      - BANK_PORTAL#UserName
      - BANK_PORTAL#URL
      - BANK_PORTAL#otp
      - BANK_PORTAL#API_EXTRA
    allow_actions:
      - login-fields
      - missing-field
    chats:
      - whatsapp:chat1
`);
    const fieldRun = await runPinnedAction({
      actionName: 'login-fields',
      action: fieldPolicy.actions['login-fields'],
      vault: vFields,
      stagingRoot: stagingDir,
      runnerUid: typeof process.getuid === 'function' ? process.getuid() : 0,
      runnerGid: typeof process.getgid === 'function' ? process.getgid() : 0,
      allowSameUidFallback: true,
      allowNoCgroup: true,
      enforceRootOwnership: false,
    });
    assert.equal(fieldRun.exitCode, 0);
    assert.equal(fieldRun.stdout.includes('portal-user-xyz'), false);
    assert.equal(fieldRun.stdout.includes('https://bank.example/login'), false);
    assert.equal(fieldRun.stdout.includes('JBSWY3DPEHPK3PXP'), false);
    assert.equal(fieldRun.stdout.includes('custom-extra-999'), false);
    assert.equal(fieldRun.stdout.includes('[REDACTED]'), true);

    const fieldUnlock = new UnlockManager({ vault: vFields, mode: 'sealed' });
    const fieldBroker = new BrokerCore({
      policy: fieldPolicy,
      vault: vFields,
      unlockManager: fieldUnlock,
      stagingRoot: stagingDir,
      workspaceDirs: [wsDir],
      enforceRootOwnership: false,
      allowInsecureDaemonRoutes: true,
      requireChatAuth: false,
    });
    const missingFieldRun = await fieldBroker.handleAgentRequest('POST', '/run', {
      profile: 'ops',
      chatKey: 'whatsapp:chat1',
      action: 'missing-field',
    });
    assert.equal(missingFieldRun.status, 404);
    assert.match(missingFieldRun.json.error, /not in vault/);
    await fieldBroker.shutdown();
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
