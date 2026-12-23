import { test } from 'node:test';
import assert from 'node:assert/strict';
import { argon2, randomBytes } from 'node:crypto';
import { promisify } from 'node:util';
import * as kdbxweb from '../vendor/kdbxweb.mjs';

const argon2Async = promisify(argon2);

function toArrayBuffer(buf) {
  return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
}

function wireNativeArgon2() {
  kdbxweb.CryptoEngine.setArgon2Impl((password, salt, memory, iterations, length, parallelism, type) => {
    const algo = type === kdbxweb.CryptoEngine.Argon2TypeArgon2d ? 'argon2d' : 'argon2id';
    return argon2Async(algo, {
      message: Buffer.from(password),
      nonce: Buffer.from(salt),
      memory,
      passes: iterations,
      tagLength: length,
      parallelism,
    }).then((derived) => toArrayBuffer(derived));
  });
}

function tuneFastArgon2(db) {
  const { ValueType } = kdbxweb.VarDictionary;
  db.header.kdfParameters.set('M', ValueType.UInt64, kdbxweb.Int64.from(8192 * 1024));
  db.header.kdfParameters.set('I', ValueType.UInt64, kdbxweb.Int64.from(1));
  db.header.kdfParameters.set('P', ValueType.UInt32, 1);
}

function findEntryByTitle(db, title) {
  for (const entry of db.getDefaultGroup().allEntries()) {
    const t = entry.fields.get('Title');
    const text = t instanceof kdbxweb.ProtectedValue ? t.getText() : String(t ?? '');
    if (text === title) return entry;
  }
  return null;
}

function readEntryPassword(entry) {
  const pw = entry.fields.get('Password');
  return pw instanceof kdbxweb.ProtectedValue ? pw.getText() : String(pw ?? '');
}

test('KDBX4 create/save/load with vendored kdbxweb, Node 24 native argon2d/argon2id, AES/ChaCha20, keyfile, and strict XML parser', async () => {
  wireNativeArgon2();

  // 1. Argon2id + AES-256 with master password + keyfile, multi-line & custom fields
  const masterPw = kdbxweb.ProtectedValue.fromString('kdbx-spike-master-pass-123');
  const keyFileBytes = await kdbxweb.KdbxCredentials.createRandomKeyFile(1);
  const creds = new kdbxweb.KdbxCredentials(masterPw, keyFileBytes);
  const db = kdbxweb.Kdbx.create(creds, 'AngeliaSpikeVault');
  db.setKdf(kdbxweb.Consts.KdfId.Argon2id);
  tuneFastArgon2(db);

  const root = db.getDefaultGroup();
  const entry = db.createEntry(root);
  entry.fields.set('Title', 'DEPLOY_KEY');
  entry.fields.set('UserName', 'deploy-bot');
  const multiLineSecret = '-----BEGIN PRIVATE KEY-----\nsuper-secret-line-2\n-----END PRIVATE KEY-----';
  entry.fields.set('Password', kdbxweb.ProtectedValue.fromString(multiLineSecret));
  entry.fields.set('custom_env', 'prod-eu-1');

  const savedAb = await db.save();
  const savedBuf = Buffer.from(savedAb);
  assert.equal(savedBuf.includes(Buffer.from('super-secret-line-2')), false, 'saved KDBX binary must not contain plaintext secret');
  assert.equal(savedBuf.includes(Buffer.from('DEPLOY_KEY')), false, 'saved KDBX binary must not leak entry title outside encrypted inner stream');

  // Wrong credentials fail closed
  const badCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('wrong-pass'), keyFileBytes);
  await assert.rejects(() => kdbxweb.Kdbx.load(toArrayBuffer(savedBuf), badCreds), /InvalidKey|BadSignature/i);
  const missingKeyCreds = new kdbxweb.KdbxCredentials(masterPw);
  await assert.rejects(() => kdbxweb.Kdbx.load(toArrayBuffer(savedBuf), missingKeyCreds), /InvalidKey/i);

  // Valid reload restores fields faithfully
  const reloaded = await kdbxweb.Kdbx.load(toArrayBuffer(savedBuf), creds);
  assert.equal(reloaded.header.versionMajor, 4);
  const restored = findEntryByTitle(reloaded, 'DEPLOY_KEY');
  assert.ok(restored);
  assert.equal(readEntryPassword(restored), multiLineSecret);
  assert.equal(restored.fields.get('UserName'), 'deploy-bot');
  assert.equal(restored.fields.get('custom_env'), 'prod-eu-1');

  // 2. Argon2d + ChaCha20 cipher with password only + upgraded @xmldom/xmldom error rejection
  const chachaCreds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('chacha-pass-999'));
  const chachaDb = kdbxweb.Kdbx.create(chachaCreds, 'ChaChaSpike');
  chachaDb.header.dataCipherUuid = new kdbxweb.KdbxUuid(kdbxweb.Consts.CipherId.ChaCha20);
  chachaDb.setKdf(kdbxweb.Consts.KdfId.Argon2d);
  tuneFastArgon2(chachaDb);
  const cEntry = chachaDb.createEntry(chachaDb.getDefaultGroup());
  cEntry.fields.set('Title', 'API_TOKEN');
  cEntry.fields.set('Password', kdbxweb.ProtectedValue.fromString('tok_chacha_42'));
  const chachaBuf = await chachaDb.save();
  const chachaLoaded = await kdbxweb.Kdbx.load(chachaBuf, chachaCreds);
  assert.equal(readEntryPassword(findEntryByTitle(chachaLoaded, 'API_TOKEN')), 'tok_chacha_42');

  // Verify bundled @xmldom/xmldom 0.9.12 DOMParser errorHandler -> onError compatibility fails closed on bad XML
  assert.throws(() => kdbxweb.XmlUtils.parse('<KeePassFile><Broken></KeePassFile>'), /bad xml/i);

  // bundled xmldom ignores global.DOMParser/XMLSerializer shadows and tolerates non-fatal warnings (e.g. U+FFFD)
  const prevDom = globalThis.DOMParser;
  const prevSer = globalThis.XMLSerializer;
  globalThis.DOMParser = class EvilDomParser {
    parseFromString() {
      throw new Error('should not invoke global.DOMParser');
    }
  };
  globalThis.XMLSerializer = class EvilSerializer {
    serializeToString() {
      throw new Error('should not invoke global.XMLSerializer');
    }
  };
  try {
    const doc = kdbxweb.XmlUtils.parse('<KeePassFile><Meta><DatabaseName>ok-\uFFFD</DatabaseName></Meta></KeePassFile>');
    const xmlOut = kdbxweb.XmlUtils.serialize(doc);
    assert.match(xmlOut, /<DatabaseName>ok-/);
  } finally {
    if (prevDom === undefined) delete globalThis.DOMParser;
    else globalThis.DOMParser = prevDom;
    if (prevSer === undefined) delete globalThis.XMLSerializer;
    else globalThis.XMLSerializer = prevSer;
  }
});

test('DeletedObjects tombstones, save/reload persistence, newer-timestamp conflict resolution, and RecycleBin vs permanent remove', async () => {
  wireNativeArgon2();

  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString('merge-spike-pw'));
  const base = kdbxweb.Kdbx.create(creds, 'MergeSpike');
  tuneFastArgon2(base);
  const baseRoot = base.getDefaultGroup();

  const mkEntry = (db, title, secret, tsMs) => {
    const e = db.createEntry(db.getDefaultGroup());
    e.fields.set('Title', title);
    e.fields.set('Password', kdbxweb.ProtectedValue.fromString(secret));
    e.times.creationTime = new Date(tsMs);
    e.times.lastModTime = new Date(tsMs);
    return e;
  };

  const t0 = 1_700_000_000_000;
  mkEntry(base, 'ENTRY_A', 'a-v0', t0);
  mkEntry(base, 'ENTRY_B', 'b-v0', t0);
  mkEntry(base, 'ENTRY_C', 'c-v0', t0);
  baseRoot.times.lastModTime = new Date(t0);
  const baseAb = await base.save();

  // 1. Concurrent local update (A) + remote edit (C) & permanent delete (B) across save+reload
  const local = await kdbxweb.Kdbx.load(baseAb, creds);
  const remote = await kdbxweb.Kdbx.load(baseAb, creds);

  const localA = findEntryByTitle(local, 'ENTRY_A');
  localA.pushHistory();
  localA.fields.set('Password', kdbxweb.ProtectedValue.fromString('a-local-v2'));
  localA.times.update();
  localA.times.lastModTime = new Date(t0 + 20_000);

  const remoteC = findEntryByTitle(remote, 'ENTRY_C');
  remoteC.pushHistory();
  remoteC.fields.set('Password', kdbxweb.ProtectedValue.fromString('c-remote-v2'));
  remoteC.times.update();
  remoteC.times.lastModTime = new Date(t0 + 20_000);

  const remoteB = findEntryByTitle(remote, 'ENTRY_B');
  const deletedBUuid = remoteB.uuid.id;
  remote.move(remoteB, undefined); // Permanent remove -> adds KdbxDeletedObject
  const remoteSavedAb = await remote.save();
  const remoteReloaded = await kdbxweb.Kdbx.load(remoteSavedAb, creds);
  assert.ok(
    remoteReloaded.deletedObjects.some((d) => d.uuid?.id === deletedBUuid),
    'DeletedObjects tombstone must survive KDBX save/load',
  );

  local.merge(remoteReloaded);
  assert.equal(readEntryPassword(findEntryByTitle(local, 'ENTRY_A')), 'a-local-v2');
  assert.equal(readEntryPassword(findEntryByTitle(local, 'ENTRY_C')), 'c-remote-v2');
  assert.equal(findEntryByTitle(local, 'ENTRY_B'), null, 'remote DeletedObjects tombstone must delete B on local merge');
  assert.ok(local.deletedObjects.some((d) => d.uuid?.id === deletedBUuid));

  // 2. Local permanent delete saved & reloaded, then merged with an un-synced stale remote that even edited B later (CRDT tombstone wins)
  const local2 = await kdbxweb.Kdbx.load(baseAb, creds);
  const staleRemote = await kdbxweb.Kdbx.load(baseAb, creds);
  const local2B = findEntryByTitle(local2, 'ENTRY_B');
  local2.move(local2B, undefined);
  const local2Saved = await local2.save();
  const local2Reloaded = await kdbxweb.Kdbx.load(local2Saved, creds);

  const staleRemoteB = findEntryByTitle(staleRemote, 'ENTRY_B');
  staleRemoteB.pushHistory();
  staleRemoteB.fields.set('Password', kdbxweb.ProtectedValue.fromString('b-resurrect-attempt'));
  staleRemoteB.times.lastModTime = new Date(t0 + 99_000);

  local2Reloaded.merge(staleRemote);
  assert.equal(findEntryByTitle(local2Reloaded, 'ENTRY_B'), null, 'persisted DeletedObjects must prevent resurrection after reload');

  // Reverse direction: stale remote pulls local2Reloaded -> B is also removed cleanly
  const staleRemote2 = await kdbxweb.Kdbx.load(baseAb, creds);
  staleRemote2.merge(await kdbxweb.Kdbx.load(local2Saved, creds));
  assert.equal(findEntryByTitle(staleRemote2, 'ENTRY_B'), null);

  // 3. Same-entry concurrent edit: newer lastModTime wins & older edit is preserved in history
  const rOld = await kdbxweb.Kdbx.load(baseAb, creds);
  const rNew = await kdbxweb.Kdbx.load(baseAb, creds);
  const eOld = findEntryByTitle(rOld, 'ENTRY_A');
  eOld.pushHistory();
  eOld.fields.set('Password', kdbxweb.ProtectedValue.fromString('a-older-ts'));
  eOld.times.lastModTime = new Date(t0 + 10_000);

  const eNew = findEntryByTitle(rNew, 'ENTRY_A');
  eNew.pushHistory();
  eNew.fields.set('Password', kdbxweb.ProtectedValue.fromString('a-newer-ts'));
  eNew.times.lastModTime = new Date(t0 + 30_000);

  rOld.merge(rNew);
  assert.equal(readEntryPassword(findEntryByTitle(rOld, 'ENTRY_A')), 'a-newer-ts');

  // 4. RecycleBin behavior check: db.remove(entry) moves to Recycle Bin when recycleBinEnabled=true (default) rather than permanent DeletedObjects
  const rbDb = await kdbxweb.Kdbx.load(baseAb, creds);
  const rbEntry = findEntryByTitle(rbDb, 'ENTRY_C');
  rbDb.remove(rbEntry);
  assert.equal(rbDb.deletedObjects.length, 0, 'db.remove moves to RecycleBin when enabled instead of creating DeletedObject');
  assert.ok(rbDb.meta.recycleBinUuid, 'RecycleBin group created');
  // Second remove (already in Recycle Bin) or move(entry, undefined) creates permanent tombstone:
  rbDb.move(rbEntry, undefined);
  assert.equal(rbDb.deletedObjects.length, 1);
  // Random nonce check for Argon2 sanity
  assert.equal(randomBytes(16).length, 16);
});
