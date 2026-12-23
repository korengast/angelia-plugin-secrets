#!/usr/bin/env node
import { createHash } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, isAbsolute, join, relative, resolve } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const SCRIPT_DIR = dirname(fileURLToPath(import.meta.url));
export const REPO_ROOT = resolve(SCRIPT_DIR, '..');
export const DEFAULT_MANIFEST_REL = 'vendor/kdbxweb.manifest.json';

function sha256File(filePath) {
  const bytes = readFileSync(filePath);
  return createHash('sha256').update(bytes).digest('hex');
}

function resolveContainedPath(rootDir, relPath) {
  const rootAbs = resolve(rootDir);
  if (typeof relPath !== 'string' || !relPath.length || isAbsolute(relPath)) {
    throw new Error(`invalid manifest path: ${String(relPath)}`);
  }
  const full = resolve(rootAbs, relPath);
  const rel = relative(rootAbs, full);
  if (!rel || rel === '..' || rel.startsWith(`..${process.platform === 'win32' ? '\\' : '/'}`) || isAbsolute(rel)) {
    throw new Error(`manifest path escapes rootDir: ${relPath}`);
  }
  return full;
}

export const REQUIRED_VENDOR_FILES = Object.freeze([
  'vendor/kdbxweb.mjs',
  'vendor/xmldom-compat.mjs',
  'vendor/kdbxweb.LICENSE',
]);
const SHA256_HEX_RE = /^[0-9a-f]{64}$/;

export function verifyVendorKdbxwebBundle({ rootDir = REPO_ROOT, manifestPath = null } = {}) {
  const rootAbs = resolve(rootDir);
  const resolvedManifestPath = manifestPath ? resolve(manifestPath) : join(rootAbs, DEFAULT_MANIFEST_REL);
  const manifest = JSON.parse(readFileSync(resolvedManifestPath, 'utf8'));
  const files = manifest?.files;
  if (!files || typeof files !== 'object' || Array.isArray(files)) {
    throw new Error(`manifest ${resolvedManifestPath} is missing "files" mapping`);
  }
  const checks = [];
  const mismatches = [];
  for (const reqFile of REQUIRED_VENDOR_FILES) {
    if (!Object.hasOwn(files, reqFile)) {
      const item = { path: reqFile, expected: null, actual: null, ok: false, error: 'missing required manifest entry' };
      checks.push(item);
      mismatches.push(item);
    }
  }
  for (const [relPath, expectedSha] of Object.entries(files)) {
    const absPath = resolveContainedPath(rootAbs, relPath);
    if (typeof expectedSha !== 'string' || !SHA256_HEX_RE.test(expectedSha)) {
      const item = { path: relPath, expected: expectedSha, actual: null, ok: false, error: 'invalid sha256 hex format' };
      checks.push(item);
      mismatches.push(item);
      continue;
    }
    let actualSha = null;
    let error = null;
    try {
      actualSha = sha256File(absPath);
    } catch (err) {
      error = err?.message || String(err);
    }
    const ok = !error && actualSha === expectedSha;
    const item = { path: relPath, expected: expectedSha, actual: actualSha, ok, ...(error ? { error } : {}) };
    checks.push(item);
    if (!ok) mismatches.push(item);
  }
  return {
    ok: mismatches.length === 0 && checks.length >= REQUIRED_VENDOR_FILES.length,
    manifestPath: resolvedManifestPath,
    dependencies: manifest.dependencies ?? {},
    checks,
    mismatches,
  };
}

export function rebuildVendorKdbxwebBundle({ rootDir = REPO_ROOT, manifestPath = null, writeManifest = false } = {}) {
  const rootAbs = resolve(rootDir);
  const resolvedManifestPath = manifestPath ? resolve(manifestPath) : join(rootAbs, DEFAULT_MANIFEST_REL);
  const manifest = JSON.parse(readFileSync(resolvedManifestPath, 'utf8'));
  const deps = manifest?.dependencies ?? {};
  const bundler = manifest?.bundler ?? {};
  const kdbxVer = deps.kdbxweb;
  const xmldomVer = deps['@xmldom/xmldom'];
  const fflateVer = deps.fflate;
  const esbuildVer = deps.esbuild;
  if (!kdbxVer || !xmldomVer || !fflateVer || !esbuildVer) {
    throw new Error('manifest dependencies must pin kdbxweb, @xmldom/xmldom, fflate, and esbuild');
  }
  const entry = bundler.entry || 'kdbxweb/lib/index.ts';
  const entryPath = entry.startsWith('node_modules/') ? entry : `node_modules/${entry}`;
  const bundlerFlags = Array.isArray(bundler.flags) && bundler.flags.length > 0
    ? bundler.flags
    : [
        '--bundle',
        '--format=esm',
        '--platform=node',
        '--target=node24',
        '--external:crypto',
        '--external:node:*',
        '--legal-comments=inline',
        '--alias:@xmldom/xmldom=./xmldom-compat.mjs',
      ];

  const workDir = mkdtempSync(join(tmpdir(), 'kdbxweb-build-'));
  try {
    writeFileSync(
      join(workDir, 'package.json'),
      JSON.stringify(
        {
          name: 'kdbxweb-vendor-build',
          private: true,
          type: 'module',
          dependencies: {
            kdbxweb: kdbxVer,
            '@xmldom/xmldom': xmldomVer,
            fflate: fflateVer,
          },
        },
        null,
        2,
      ) + '\n',
      'utf8',
    );
    copyFileSync(join(rootAbs, 'vendor/xmldom-compat.mjs'), join(workDir, 'xmldom-compat.mjs'));

    execFileSync(
      'npm',
      ['install', '--ignore-scripts', '--no-audit', '--no-fund', '--registry=https://registry.npmjs.org/'],
      {
        cwd: workDir,
        stdio: 'inherit',
      },
    );

    const outBundle = join(workDir, 'kdbxweb.mjs');
    execFileSync(
      'npx',
      [
        '-y',
        '--registry=https://registry.npmjs.org/',
        `esbuild@${esbuildVer}`,
        entryPath,
        ...bundlerFlags,
        `--outfile=${outBundle}`,
      ],
      {
        cwd: workDir,
        env: { ...process.env, npm_config_ignore_scripts: 'true' },
        stdio: 'inherit',
      },
    );

    const builtSha = sha256File(outBundle);
    const expectedSha = manifest?.files?.['vendor/kdbxweb.mjs'];
    if (!writeManifest && expectedSha && builtSha !== expectedSha) {
      throw new Error(
        `rebuilt vendor/kdbxweb.mjs SHA-256 mismatch (expected ${expectedSha}, got ${builtSha}); refusing to overwrite bundle without --update-manifest`,
      );
    }

    const destBundle = join(rootAbs, 'vendor/kdbxweb.mjs');
    copyFileSync(outBundle, destBundle);

    if (writeManifest) {
      manifest.files = {
        'vendor/kdbxweb.mjs': builtSha,
        'vendor/xmldom-compat.mjs': sha256File(join(rootAbs, 'vendor/xmldom-compat.mjs')),
        'vendor/kdbxweb.LICENSE': sha256File(join(rootAbs, 'vendor/kdbxweb.LICENSE')),
      };
      writeFileSync(resolvedManifestPath, JSON.stringify(manifest, null, 2) + '\n', 'utf8');
    }
    return verifyVendorKdbxwebBundle({ rootDir: rootAbs, manifestPath: resolvedManifestPath });
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

function main() {
  const args = new Set(process.argv.slice(2));
  const doRebuild = args.has('--rebuild');
  const writeManifest = args.has('--update-manifest');
  const doVerify = args.has('--verify') || !doRebuild;

  if (doRebuild) {
    const res = rebuildVendorKdbxwebBundle({ writeManifest });
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    if (!res.ok) process.exit(1);
    return;
  }

  if (doVerify) {
    const res = verifyVendorKdbxwebBundle();
    process.stdout.write(JSON.stringify(res, null, 2) + '\n');
    if (!res.ok) process.exit(1);
  }
}

if (process.argv[1] && pathToFileURL(resolve(process.argv[1])).href === import.meta.url) {
  main();
}
