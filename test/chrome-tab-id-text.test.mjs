import { test } from 'node:test';
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

// Seen live: Chrome's AppleScript returns the tab id as text, so a numeric
// comparison never matched and every fill returned tab_not_found.
// Behavioural: load the real chrome_login.py, stub subprocess.run (osascript), call
// run_page_js and check the AppleScript it sends plus how it maps the result.
const helper = fileURLToPath(new URL('../examples/actions/chrome_login.py', import.meta.url));

const DRIVER = `
import importlib.util, json, subprocess, sys
spec = importlib.util.spec_from_file_location("chrome_login", sys.argv[1])
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
calls = []
class P:
    def __init__(s, out): s.returncode, s.stdout, s.stderr = 0, out, ""
def fake(argv, input=None, **kw):
    calls.append({"argv": argv, "script": input})
    # Emulate Chrome: tab ids are text; only a text compare to "42" finds the tab.
    found = '((id of t) as text) = "42"' in input
    return P('{"ok": true, "step": "both"}' if found else "__NOT_FOUND__")
m.subprocess.run = fake
res = m.run_page_js("42", "https://example.com/login", {"a": 1})
print(json.dumps({"res": res, "calls": calls}))
`;

test('chrome_login.py compares the tab id as text in the AppleScript it runs', () => {
  const out = JSON.parse(execFileSync('python3', ['-I', '-c', DRIVER, helper], { encoding: 'utf8' }));
  assert.equal(out.calls.length, 1);
  assert.deepEqual(out.calls[0].argv, ['/usr/bin/osascript', '-']);
  const script = out.calls[0].script;
  assert.match(script, /if \(\(id of t\) as text\) = "42" then/);
  assert.doesNotMatch(script, /if \(id of t\) = 42/);
  assert.deepEqual(out.res, { ok: true, step: 'both' });
});
