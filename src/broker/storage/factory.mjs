import { join } from 'node:path';
import { KdbxVault } from './kdbx.mjs';
import { LocalAesVault } from './local-aes.mjs';
import { GDriveKdbxSync } from './sync-gdrive.mjs';

export function createVaultFromPolicy(policy, opts = {}) {
  const vaultCfg = policy?.vault;
  if (!vaultCfg || typeof vaultCfg !== 'object') {
    throw new Error('policy.vault is required');
  }
  const commonOpts = {
    workspaceDirs: opts.workspaceDirs ?? [],
    ...(opts.forbidGit !== undefined ? { forbidGit: opts.forbidGit } : {}),
    ...(opts.allowedOwnerUids !== undefined ? { allowedOwnerUids: opts.allowedOwnerUids } : {}),
    ...(opts.kdf !== undefined ? { kdf: opts.kdf } : {}),
  };
  if (vaultCfg.backend === 'local-aes') {
    return new LocalAesVault(vaultCfg.path, commonOpts);
  }
  if (vaultCfg.backend === 'kdbx') {
    let kdfOpt = opts.kdf;
    if (vaultCfg.kdbx_kdf !== undefined) {
      if (kdfOpt === undefined) {
        kdfOpt = vaultCfg.kdbx_kdf;
      } else if (kdfOpt && typeof kdfOpt === 'object') {
        kdfOpt = { ...kdfOpt, algorithm: kdfOpt.algorithm ?? vaultCfg.kdbx_kdf };
      }
    }
    const policyArgon2Limits = {
      ...(vaultCfg.kdbx_max_argon2_memory_kib !== undefined
        ? { maxMemoryKib: vaultCfg.kdbx_max_argon2_memory_kib }
        : {}),
      ...(vaultCfg.kdbx_max_argon2_iterations !== undefined
        ? { maxIterations: vaultCfg.kdbx_max_argon2_iterations }
        : {}),
      ...(vaultCfg.kdbx_max_argon2_parallelism !== undefined
        ? { maxParallelism: vaultCfg.kdbx_max_argon2_parallelism }
        : {}),
      ...(vaultCfg.kdbx_max_argon2_cost_product !== undefined
        ? { maxCostProduct: vaultCfg.kdbx_max_argon2_cost_product }
        : {}),
      ...opts.argon2Limits,
    };
    const remoteCostMultiplier =
      opts.remoteCostMultiplier ?? vaultCfg.kdbx_remote_cost_multiplier;
    return new KdbxVault(vaultCfg.path, {
      workspaceDirs: opts.workspaceDirs ?? [],
      ...(opts.forbidGit !== undefined ? { forbidGit: opts.forbidGit } : {}),
      ...(opts.allowedOwnerUids !== undefined ? { allowedOwnerUids: opts.allowedOwnerUids } : {}),
      ...(kdfOpt !== undefined ? { kdf: kdfOpt } : {}),
      ...(vaultCfg.kdbx_keyfile ? { kdbxKeyfilePath: vaultCfg.kdbx_keyfile } : {}),
      ...(vaultCfg.kdbx_group !== undefined ? { groupPath: vaultCfg.kdbx_group } : {}),
      ...(vaultCfg.kdbx_cipher !== undefined ? { cipher: vaultCfg.kdbx_cipher } : {}),
      ...(Object.keys(policyArgon2Limits).length > 0 ? { argon2Limits: policyArgon2Limits } : {}),
      ...(remoteCostMultiplier !== undefined ? { remoteCostMultiplier } : {}),
      ...(opts.onWarning !== undefined ? { onWarning: opts.onWarning } : {}),
      ...(vaultCfg.read_only === true ? { readOnly: true } : {}),
    });
  }
  throw new Error(`unsupported vault backend: ${String(vaultCfg.backend)}`);
}

const GDRIVE_SCOPE_URIS = Object.freeze({
  'drive.file': 'https://www.googleapis.com/auth/drive.file',
  drive: 'https://www.googleapis.com/auth/drive',
});

export function createSyncAdapterFromPolicy(policy, opts = {}, testOverrides = null) {
  const syncCfg = policy?.vault?.sync;
  if (!syncCfg || syncCfg.kind === 'none') {
    return null;
  }
  if (syncCfg.kind === 'gdrive') {
    if (!opts.vault) {
      throw new Error('vault instance is required for gdrive sync adapter');
    }
    if (!opts.stateDir) {
      throw new Error('stateDir is required for gdrive sync adapter');
    }
    const scopeUri = GDRIVE_SCOPE_URIS[syncCfg.scope ?? 'drive.file'];
    if (!scopeUri) {
      throw new Error(`unsupported vault sync scope: ${String(syncCfg.scope)}`);
    }
    const safeOverrides = {};
    if (testOverrides && typeof testOverrides === 'object') {
      const ALLOWED_TEST_OVERRIDE_KEYS = [
        'allowInsecureTestUrls',
        'apiBaseUrl',
        'tokenUri',
        'fetchFn',
        'timeoutMs',
        'totalSyncDeadlineMs',
        'syncLockTimeoutMs',
        'maxVaultBytes',
        'maxJsonBytes',
        'maxTransientRetries',
        'maxConflictRetries',
        'baseBackoffMs',
        'sleepFn',
        'now',
      ];
      for (const k of ALLOWED_TEST_OVERRIDE_KEYS) {
        if (testOverrides[k] !== undefined) {
          safeOverrides[k] = testOverrides[k];
        }
      }
    }
    return new GDriveKdbxSync({
      ...safeOverrides,
      vault: opts.vault,
      fileId: syncCfg.file_id,
      credentialsPath: syncCfg.credentials_path,
      statePath: join(opts.stateDir, 'gdrive-sync-state.json'),
      scope: scopeUri,
      workspaceDirs: opts.workspaceDirs ?? [],
      ...(opts.forbidGit !== undefined ? { forbidGit: opts.forbidGit } : {}),
      ...(opts.allowedOwnerUids !== undefined ? { allowedOwnerUids: opts.allowedOwnerUids } : {}),
      ...(opts.onSecurityAlert ? { onSecurityAlert: opts.onSecurityAlert } : {}),
    });
  }
  throw new Error(`unsupported vault sync kind: ${String(syncCfg.kind)}`);
}
