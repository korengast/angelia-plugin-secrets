#!/usr/bin/env node
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { KdbxVault } from '../src/broker/storage/kdbx.mjs';
import { GDriveKdbxSync, sanitizeGDriveError, validateGDriveFileId } from '../src/broker/storage/sync-gdrive.mjs';
import { zeroBuffer } from '../src/broker/storage/vault.mjs';

const SCOPE_URIS = Object.freeze({
  'drive.file': 'https://www.googleapis.com/auth/drive.file',
  drive: 'https://www.googleapis.com/auth/drive',
});

export async function runLiveDriveVerification(env = process.env, stdout = (s) => process.stdout.write(s)) {
  const fileIdRaw = env.ANGELIA_LIVE_GDRIVE_FILE_ID;
  const credentialsPath = env.ANGELIA_LIVE_GDRIVE_CREDENTIALS;
  const passphraseRaw = env.ANGELIA_LIVE_GDRIVE_PASSPHRASE;
  const scopeName = env.ANGELIA_LIVE_GDRIVE_SCOPE || 'drive.file';
  const writeProbe = env.ANGELIA_LIVE_GDRIVE_WRITE_PROBE === '1';

  if (!fileIdRaw || !credentialsPath || !passphraseRaw) {
    throw new Error(
      'Set ANGELIA_LIVE_GDRIVE_FILE_ID, ANGELIA_LIVE_GDRIVE_CREDENTIALS, and ANGELIA_LIVE_GDRIVE_PASSPHRASE to run live Drive verification',
    );
  }
  const fileId = validateGDriveFileId(fileIdRaw, 'ANGELIA_LIVE_GDRIVE_FILE_ID');
  const scope = SCOPE_URIS[scopeName];
  if (!scope) {
    throw new Error(`Invalid ANGELIA_LIVE_GDRIVE_SCOPE: ${String(scopeName)} (expected "drive.file" or "drive")`);
  }

  const workDir = mkdtempSync(join(tmpdir(), 'angelia-live-gdrive-'));
  const vaultPath = join(workDir, 'live.kdbx');
  const statePath = join(workDir, 'gdrive-sync-state.json');
  const alerts = [];
  const vault = new KdbxVault(vaultPath, { forbidGit: true });
  const sync = new GDriveKdbxSync({
    vault,
    fileId,
    credentialsPath,
    statePath,
    scope,
    onSecurityAlert: (alert) => alerts.push(alert),
  });

  const passBuf = Buffer.from(passphraseRaw, 'utf8');
  try {
    const boot = await sync.bootstrapFromRemote();
    await vault.open(passBuf);
    const initialEntries = vault.list().length;
    const noop = await sync.sync();

    let writeResult = null;
    if (writeProbe) {
      const probeName = `ANGELIA_LIVE_PROBE_${Date.now()}`;
      await vault.set(probeName, Buffer.from(`probe-${Date.now()}`, 'utf8'));
      const pushRes = await sync.sync();
      await vault.delete(probeName);
      const delRes = await sync.sync();
      writeResult = {
        pushedAction: pushRes.action,
        pushedConflictSkipped: Boolean(pushRes.conflictCheckSkipped),
        deletedAction: delRes.action,
        deletedConflictSkipped: Boolean(delRes.conflictCheckSkipped),
        finalEntries: vault.list().length,
      };
    }

    const summary = {
      ok: true,
      quarantinedBootstrap: Boolean(boot.quarantined),
      promotedToLivePath: vault.exists(),
      initialEntries,
      noopAction: noop.action,
      noopConflictSkipped: Boolean(noop.conflictCheckSkipped),
      conflictDetectionDegraded: sync.status().conflictDetectionDegraded,
      alertsCount: alerts.length,
      ...(writeResult ? { writeProbe: writeResult } : {}),
    };
    stdout(JSON.stringify(summary, null, 2) + '\n');
    return summary;
  } catch (err) {
    const safeMsg = sanitizeGDriveError(err, { fileId, credentialsPath, statePath, vaultPath });
    throw new Error(`Live Google Drive verification failed: ${safeMsg}`);
  } finally {
    zeroBuffer(passBuf);
    vault.lock();
    sync.clearTokenCache();
    rmSync(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runLiveDriveVerification().catch((err) => {
    process.stderr.write(`${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
