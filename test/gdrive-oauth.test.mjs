import { test } from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { makeTempDir } from './helpers/index.mjs';

test('the Google consent link asks only for the files of this app, unless the owner names the whole Drive', (t) => {
  const dir = makeTempDir(t);
  const client = join(dir, 'client.json');
  writeFileSync(client, JSON.stringify({ installed: { client_id: 'id', client_secret: 'not-a-secret' } }));
  const scope = (...more) => {
    const r = spawnSync(process.execPath, [fileURLToPath(new URL('../scripts/gdrive-oauth-paste.mjs', import.meta.url)), 'start', '--client', client, '--state-dir', join(dir, 'state'), ...more], { encoding: 'utf8' });
    assert.equal(r.status, 0, r.stderr);
    return new URL(r.stdout.trim()).searchParams.get('scope');
  };
  assert.equal(scope(), 'https://www.googleapis.com/auth/drive.file');
  assert.equal(scope('--scope', 'drive'), 'https://www.googleapis.com/auth/drive');
});
