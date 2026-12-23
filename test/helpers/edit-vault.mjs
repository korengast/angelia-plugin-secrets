// Adds entries to a KeePass file, as a password app does: from outside, with the vault's own password.
import { readFileSync, writeFileSync } from 'node:fs';
import * as kdbxweb from '../../vendor/kdbxweb.mjs';
import { toArrayBuffer } from '../../src/broker/storage/kdbx.mjs';

export async function editVault(path, password, entries) {
  const creds = new kdbxweb.KdbxCredentials(kdbxweb.ProtectedValue.fromString(password));
  await creds.ready;
  const db = await kdbxweb.Kdbx.load(toArrayBuffer(readFileSync(path)), creds);
  for (const e of entries) {
    const entry = db.createEntry(db.getDefaultGroup());
    for (const [k, v] of Object.entries(e)) {
      if (k === 'tags') entry.tags = v;
      else entry.fields.set(k, k === 'Password' || k === 'otp' ? kdbxweb.ProtectedValue.fromString(v) : v);
    }
  }
  writeFileSync(path, Buffer.from(await db.save()), { mode: 0o600 }); // an existing file keeps its owner
}
