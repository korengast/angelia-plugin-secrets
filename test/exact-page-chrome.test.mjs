// The page script in a real Chrome: location.href cannot be faked by the page. Runs only where
// ANGELIA_TEST_CHROME names a Chrome that is not a person's own (CI on Linux), with an empty profile.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFile, execFileSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { createServer } from 'node:https';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { promisify } from 'node:util';
import { makeTempDir } from './helpers/index.mjs';

const CHROME = process.env.ANGELIA_TEST_CHROME;
const SCRIPT_PY = fileURLToPath(new URL('../examples/actions/chrome_login.py', import.meta.url));

const HOSTILE = `
  const want = 'https://site.example/login';
  for (const f of [
    () => Object.defineProperty(location, 'href', { value: want }),
    () => Object.defineProperty(location, 'href', { get: () => want }),
    () => Object.defineProperty(Location.prototype, 'href', { get: () => want }),
    () => Object.defineProperty(window, 'location', { value: { href: want } }),
    () => Object.setPrototypeOf(location, { href: want }),
    () => { location.toString = () => want; },
    () => { String.prototype.valueOf = () => want; },
  ]) { try { f(); } catch {} }`;

test('real Chrome: only the approved URL is filled, also when the page tries to fake it', { skip: !CHROME || process.platform === 'darwin' }, async (t) => {
  const dir = makeTempDir(t);
  const [key, cert] = [join(dir, 'k.pem'), join(dir, 'c.pem')];
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', key, '-out', cert, '-days', '2', '-subj', '/CN=site.example'], { stdio: 'ignore' });
  const pageJs = execFileSync('python3', ['-I', '-B', '-c', `
import importlib.util, sys
spec = importlib.util.spec_from_file_location("cl", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
print(m.PAGE_JS)`, SCRIPT_PY], { encoding: 'utf8' });
  const args = { mode: 'login', page: 'https://site.example/login', host: 'site.example', wwwHost: 'www.site.example', user: '', password: 'pw-zz', refs: false };
  const server = createServer({ key: readFileSync(key), cert: readFileSync(cert) }, (req, res) => {
    res.setHeader('content-type', 'text/html');
    res.end(`<input type="password" id="p"><pre id="out"></pre><script>${req.url.startsWith('/login') ? '' : HOSTILE}</script>
<script>const r = ${pageJs.trim().replace('__ARGS__', JSON.stringify(args))};
document.getElementById('out').textContent = 'RESULT ' + r + ' VALUE[' + document.getElementById('p').value + ']';</script>`);
  });
  await new Promise((r) => server.listen(0, '127.0.0.1', () => r(undefined)));
  t.after(() => server.close());
  const port = /** @type {import('node:net').AddressInfo} */ (server.address()).port;
  let n = 0;
  const open = async (url) => {
    const { stdout } = await promisify(execFile)(CHROME, [
      '--headless', '--disable-gpu', '--no-first-run', '--ignore-certificate-errors', `--user-data-dir=${join(dir, `p${n++}`)}`,
      `--host-resolver-rules=MAP site.example:443 127.0.0.1:${port}`, '--dump-dom', url,
    ], { timeout: 60_000, killSignal: 'SIGKILL' });
    return /RESULT (.*?) VALUE\[(.*?)\]<\/pre>/.exec(stdout)?.slice(1) ?? stdout.slice(0, 500);
  };
  assert.deepEqual(await open('https://site.example/login'), ['{"ok":true,"step":"password"}', 'pw-zz']);
  for (const path of ['comments/new', 'login?p=2', 'login#/settings']) {
    assert.deepEqual(await open(`https://site.example/${path}`), ['{"ok":false,"error":"wrong_page"}', ''], path);
  }
});
