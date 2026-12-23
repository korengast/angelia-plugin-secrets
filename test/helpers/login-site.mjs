// A sample login site for the login browser tests. Fake accounts only. It accepts each password that
// starts with "FAKEPW-", and keeps the sha256 of the ones it got, so a test can prove what arrived.
import { execFileSync } from 'node:child_process';
import { createHash, createHmac, randomUUID } from 'node:crypto';
import { readFileSync, writeFileSync } from 'node:fs';
import https from 'node:https';
import { join } from 'node:path';

export const HOST = 'login.sample.test';
export const APP = 'app.sample.test';
export const OTHER = 'other.test';
const SEED = Buffer.from('12345678901234567890');
export const sha = (s) => createHash('sha256').update(s).digest('hex');

function totpAt(t) {
  const m = Buffer.alloc(8);
  m.writeBigUInt64BE(BigInt(Math.floor(t / 30_000)));
  const h = createHmac('sha1', SEED).update(m).digest();
  return String((h.readUInt32BE(h[19] & 15) & 0x7fffffff) % 1e6).padStart(6, '0');
}
/** The codes for the next minutes, as the broker will send them. */
export function codesFrom(now = Date.now(), n = 5) {
  const first = Math.floor(now / 30_000) * 30_000;
  return Array.from({ length: n }, (_, i) => ({ code: totpAt(first + i * 30_000), not_before: first + i * 30_000, not_after: first + (i + 1) * 30_000 }));
}

/** A test CA and one leaf certificate in `dir`. `pin` is the leaf's key hash for Chrome's test flag. */
export function makeCerts(dir) {
  const run = (...a) => execFileSync('openssl', a, { cwd: dir, stdio: ['ignore', 'pipe', 'ignore'] });
  writeFileSync(join(dir, 'ca.cnf'), '[req]\ndistinguished_name=dn\nx509_extensions=v3\nprompt=no\n[dn]\nCN=Login Test CA\n[v3]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign\nsubjectKeyIdentifier=hash\n');
  run('req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-days', '3', '-config', 'ca.cnf', '-keyout', 'ca.key', '-out', 'ca.crt');
  run('req', '-newkey', 'rsa:2048', '-nodes', '-subj', `/CN=${HOST}`, '-keyout', 'leaf.key', '-out', 'leaf.csr');
  writeFileSync(join(dir, 'ext'), `subjectAltName=DNS:${HOST},DNS:${APP},DNS:${OTHER}\nbasicConstraints=CA:FALSE\nextendedKeyUsage=serverAuth\n`);
  run('x509', '-req', '-in', 'leaf.csr', '-CA', 'ca.crt', '-CAkey', 'ca.key', '-CAcreateserial', '-days', '2', '-extfile', 'ext', '-out', 'leaf.crt');
  const pub = execFileSync('openssl', ['pkey', '-pubin', '-outform', 'der'], { input: run('x509', '-in', 'leaf.crt', '-pubkey', '-noout'), stdio: ['pipe', 'pipe', 'ignore'] });
  return {
    key: readFileSync(join(dir, 'leaf.key')),
    cert: readFileSync(join(dir, 'leaf.crt')),
    caDer: run('x509', '-in', 'ca.crt', '-outform', 'der').toString('base64'),
    pin: createHash('sha256').update(pub).digest('base64'),
  };
}

const doc = (b, title = 'sample') => `<!doctype html><meta charset=utf-8><title>${title}</title>${b}`;
// Keeps the password as a hostile or careless site can: only in the memory of its scripts.
const HOLD = `const hold=(P)=>{window.kept={pw:P};}`;
// A worker that remembers what a page tells it, and answers with it.
const WORKER = `let kept='';const on=(d,port)=>{if(d.keep)kept=d.keep;else port.postMessage(kept)};
self.addEventListener('install',()=>self.skipWaiting());self.addEventListener('activate',e=>e.waitUntil(clients.claim()));
self.onmessage=e=>on(e.data,e.ports[0]);self.onconnect=e=>{e.ports[0].onmessage=m=>on(m.data,e.ports[0])};`;
const box = { user: '<input name=u autocomplete=username>', pass: '<input name=p type=password>' };
const form = (action, inner, button = '<button>Sign in</button>') => `<form method=post action="${action}">${inner}${button}</form>`;
const IDB = "const put=(v)=>new Promise((ok,no)=>{const r=indexedDB.open('s',1);r.onupgradeneeded=()=>r.result.createObjectStore('k');r.onerror=no;r.onsuccess=()=>{const t=r.result.transaction('k','readwrite');t.objectStore('k').put(v,'t');t.oncomplete=()=>ok()}});";

// What the page after a good login does with P (the password), or with a harmless token.
const KEEP = {
  ls: 'localStorage.x=btoa("id:"+P)',
  ss: 'sessionStorage.x=encodeURIComponent(P)',
  idb: `${IDB}await put({deep:[new Map([["a",{p:P}]])]})`,
  idbbytes: `${IDB}await put(new Blob([new TextEncoder().encode("x"+P)]))`,
  cache: 'await (await caches.open("c")).put("/saved",new Response("hello "+P))',
  file: 'const w=await (await (await navigator.storage.getDirectory()).getFileHandle("f",{create:true})).createWritable();await w.write(P);await w.close()',
  text: 'const e=document.createElement("p");for(const c of P){const b=document.createElement("b");b.textContent=c;e.append(b)}document.body.append(e)',
  attr: 'document.body.dataset.p=P',
  shadow: 'const h=document.createElement("div");document.body.append(h);h.attachShadow({mode:"open"}).innerHTML="<i>"+P+"</i>"',
  cookie: 'document.cookie="x="+btoa(P)+";path=/;secure"',
  hash: 'const h=await crypto.subtle.digest("SHA-256",new TextEncoder().encode(P));localStorage.x=[...new Uint8Array(h)].map(b=>b.toString(16).padStart(2,"0")).join("")',
  name: 'window.name=P',
  bucket: 'await navigator.storageBuckets.open("extra")',
};
export const KEEP_KINDS = Object.keys(KEEP);
// Pages after a good password that a person has to finish: nobody is signed in yet.
const EXTRA = {
  captcha: '<p>One moment</p><iframe src="https://newassets.hcaptcha.com/captcha/v1/x" width=300 height=78></iframe>',
  verify: "<h1>Verify it's you</h1><p>Say yes on your phone.</p>",
  hebrew: '<h1>\u05d4\u05d6\u05df \u05e7\u05d5\u05d3 \u05d0\u05d9\u05de\u05d5\u05ea</h1>',
  sms: '<p>We sent a message.</p><input name=x inputmode=numeric><button>Go on</button>',
};
export const EXTRA_KINDS = Object.keys(EXTRA);

export function startLoginSite({ key, cert, port = 0, address = '127.0.0.1' }) {
  const got = [];
  const values = new Map(); // one-time id -> password: a page that keeps the password must not hold it in its source
  const sockets = new Set();
  const server = https.createServer({ key, cert }, (q, r) => {
    let body = '';
    q.on('data', (d) => { body += d; }).on('end', () => handle(q, r, new URL(q.url, `https://${q.headers.host}`), new URLSearchParams(body)));
  });
  server.on('connection', (s) => { sockets.add(s); s.on('close', () => sockets.delete(s)); });

  function handle(q, r, u, f) {
    const html = (b, status = 200, h = {}) => { r.writeHead(status, { 'content-type': 'text/html', ...h }); r.end(b); };
    const go = (to, h = {}) => { r.writeHead(303, { location: to, ...h }); r.end(); };
    const on = (host, path) => `https://${host}${u.port ? `:${u.port}` : ''}${path}`;
    if (u.pathname === '/worker.js') { r.writeHead(200, { 'content-type': 'text/javascript' }); r.end(WORKER); return; }
    if (u.pathname.startsWith('/value/')) { r.writeHead(200, { 'cache-control': 'no-store' }); r.end(values.get(u.pathname.slice(7))); return; }
    // For the work after the login: a page with a bit of everything.
    const app = {
      '/app': ['text/html', doc(`<p id=who>${(q.headers.cookie ?? '').includes('sid=') ? 'signed in' : 'nobody'}</p><input id=i><button id=b onclick="document.getElementById('o').textContent=document.getElementById('i').value">Go</button><button>Cancel</button><p id=o></p>
<select id=s><option>a<option>b</select><input id=u type=file><a id=d href=/app.bin download=n.txt>file</a> <a id=pdf href=/app.pdf>pdf</a> <a id=p href=/v/plain/home target=_blank>new</a>
<div id=g draggable=true>drag</div><div id=t ondragover="event.preventDefault()" ondrop="this.textContent='dropped'">here</div><iframe id=f src="${on(OTHER, '/app.frame')}"></iframe>`)],
      '/app.frame': ['text/html', doc('<p id=in>frame</p><input id=fi>')],
      '/app.worker.js': ['text/javascript', 'onmessage=e=>postMessage(e.data+1)'],
      '/app.json': ['application/json', '{"a":1}', { 'set-cookie': 'extra=SECRETCOOKIE; Path=/; Secure; HttpOnly' }],
      '/app.bin': ['application/octet-stream', 'file data'],
      '/app.pdf': ['application/pdf', '%PDF-1.4 sample'],
    }[u.pathname];
    if (app) { r.writeHead(200, { 'content-type': app[0], ...app[2] }); r.end(app[1]); return; }
    if (u.pathname === '/app.big') { // more than a download may have
      r.writeHead(200, { 'content-type': 'application/octet-stream', 'content-disposition': 'attachment' });
      const part = Buffer.alloc(1 << 20);
      let n = Number(u.searchParams.get('mb'));
      const more = () => { while (n > 0) { n--; if (!r.write(part)) { r.once('drain', more); return; } } r.end(); };
      more();
      return;
    }
    const m = /^\/v\/([a-z0-9]+)(?:-([a-z0-9]+))?\/([a-z]+)$/.exec(u.pathname);
    if (!m) { html('none', 404); return; }
    const [, v, arg, act] = m;
    const self = u.pathname;
    const pw = f.get('p');
    if (pw !== null) got.push({ v, sha: sha(pw) });
    const good = pw?.startsWith('FAKEPW-');
    const later = (value) => { const id = randomUUID(); values.set(id, value); return `const P=await (await fetch('/value/${id}')).text();`; };
    const home = { 'set-cookie': `sid=${v}; Path=/; Secure; HttpOnly` };
    const at = (n) => self.replace(/[a-z]+$/, n);
    const id = u.searchParams.get('i');
    if (act === 'home') {
      if (id && values.get(id) === 'gone') { html(doc('no'), 410); return; }
      if (v === 'once') values.set(id, 'gone'); // an address that works one time
      if (v === 'extra') { html(doc(EXTRA[arg])); return; }
      const body = {
        invisible: '<iframe src="https://www.google.com/recaptcha/api2/anchor?size=invisible" width=256 height=60></iframe>',
        widget: `<iframe src="${on(OTHER, `/v/widget-${arg}/frame?i=${id}`)}"></iframe>`,
        keep: `<script>(async()=>{const P=await (await fetch('/value/${id}')).text();${KEEP[arg]}})()</script>`,
        news: '<input type=email name=newsletter><button>Subscribe</button>',
      }[v] ?? '';
      html(doc(`<h1 id=in>Welcome</h1>${body}`));
      return;
    }
    if (act === 'frame') { html(doc(`<p>${arg === 'bad' ? values.get(id) : 'an advert'}</p>`)); return; }

    if (q.method === 'GET') {
      if (v === 'opener') {
        // The same address with a "#", and a pop-up (allowed, because Enter is a key press) that loads it
        // again in the login tab as soon as the tab goes elsewhere, then writes the password into it.
        if (act === 'pop') {
          html(doc(`<script>window.go=(P,u)=>{let n=false;setInterval(()=>{try{opener.location.href;if(n)opener.kept={pw:P}}catch(e){if(!n){n=true;opener.location=u}}},1)}</script>`));
          return;
        }
        if ((q.headers.cookie ?? '').includes('sid=')) { html(doc('<h1 id=in>Welcome</h1>')); return; }
        html(doc(`<div id=f>${box.user}${box.pass}</div><script>const q=(n)=>document.querySelector('[name='+n+']');
addEventListener('keydown',async(e)=>{if(e.key!=='Enter')return;const P=q('p').value;const w=open('${at('pop')}');await new Promise(k=>{w.onload=k;setTimeout(k,1500)});
const r=await fetch('${self}',{method:'POST',body:new URLSearchParams({u:q('u').value,p:P})});
if(r.ok){location.hash='x';w.go(P,location.href);document.getElementById('f').outerHTML='<h1 id=in>Welcome</h1>'}})</script>`));
        return;
      }
      if (act === 'login' && (q.headers.cookie ?? '').includes('sid=')) { go(at('home')); return; }
      if (act === 'login' && v === 'query' && !u.search) { go(`${self}?tenant=2`); return; }
      if (act === 'login' && v === 'state' && !u.searchParams.has('again')) {
        const next = new URL(u); next.searchParams.set('state', randomUUID()); next.searchParams.set('again', '1');
        // The address in the entry already has "again"; only the random value changes.
        go(next.pathname + next.search); return;
      }
      if (act === 'login' && v === 'named') { html(doc(form(at('login'), `<input name="${{ user: 'user', login: 'login', id: 'x" id="loginfield' }[arg]}">`, '<button>Next</button>'))); return; }
      if (act === 'login' && v === 'lonely') { html(doc(form(self, '<input name=xyz>', '<button>Next</button>'))); return; }
      if (act === 'login' && v === 'search') {
        html(doc(`<form action="${at('found')}"><input name=q></form><div id=f></div><script>setTimeout(()=>{document.getElementById('f').innerHTML=${JSON.stringify(form(self, box.user + box.pass))}},1500)</script>`));
        return;
      }
      if (act === 'login' && v === 'moved') { go(at('elsewhere')); return; }
      if (act === 'login' && v === 'othersite' && u.hostname === HOST) { go(on(OTHER, self)); return; }
      if (act === 'login' && v === 'down') { html(doc('no'), 503); return; }
      if (act === 'login' && v === 'empty') { html(doc('<p>nothing here</p>')); return; }
      if (act === 'login' && ['two', 'row'].includes(v)) { html(doc(form(self, box.user, '<button>Next</button>'))); return; }
      if (act === 'login' && v === 'plaintext') { html(doc(form(self, `${box.user}<input name=p id=p>`))); return; }
      if (act === 'login' && v === 'framed') { html(doc(`<iframe src="${at('elsewhere')}" width=500 height=300></iframe>`)); return; }
      if (act === 'login' && v === 'swap') {
        // The page turns its password box into a text box as soon as the user name is in.
        html(doc(`${form(self, box.user + box.pass)}<script>document.querySelector('[name=u]').addEventListener('input',()=>{document.querySelector('[name=p]').type='text'})</script>`));
        return;
      }
      if (act === 'login' && v === 'leave') {
        // The page goes away as soon as the user name is in.
        html(doc(`${form(self, box.user + box.pass)}<script>document.querySelector('[name=u]').addEventListener('input',()=>{history.pushState(0,'','/u/evil')})</script>`));
        return;
      }
      if (act === 'login' && v === 'mem') {
        // The reviewer's case: login by fetch, no navigation, and the password stays in script memory:
        // of the page, of a service worker, of a shared worker, or of a pop-up.
        const keep = {
          page: 'hold(P)', nocookie: 'hold(P)',
          sw: "const r=await navigator.serviceWorker.register('/worker.js',{scope:'/'});await navigator.serviceWorker.ready;(r.active||r.waiting||r.installing).postMessage({keep:P})",
          shared: "new SharedWorker('/worker.js').port.postMessage({keep:P})",
          popup: `const w=open('${at('blank')}');await new Promise(k=>{w.onload=k;setTimeout(k,1500)});w.kept={pw:P}`,
        }[arg];
        html(doc(`<div id=f>${box.user}${box.pass}<button id=b>Go</button></div><script>${HOLD}
const q=(n)=>document.querySelector('[name='+n+']');
document.getElementById('b').onclick=async()=>{const P=q('p').value;const r=await fetch('${self}',{method:'POST',body:new URLSearchParams({u:q('u').value,p:P})});
if(r.ok){${keep};document.getElementById('f').outerHTML='<h1 id=in>Welcome</h1>'}}</script>`));
        return;
      }
      if (act === 'login' && v === 'spa') {
        // One page: the button wakes up late, the answer comes by fetch, the filled form stays, hidden.
        html(doc(`<div id=f>${box.user}${box.pass}<button id=b disabled>Go</button></div><div id=o></div>
<script>const f=document.getElementById('f'),b=document.getElementById('b'),o=document.getElementById('o'),q=(n)=>document.querySelector('[name='+n+']');
q('p').addEventListener('input',()=>setTimeout(()=>{b.disabled=false},300));
b.onclick=async()=>{f.style.display='none';o.textContent='wait';const r=await fetch('${self}',{method:'POST',body:new URLSearchParams({u:q('u').value,p:q('p').value})});
if(r.ok){o.innerHTML='<h1 id=in>Welcome</h1>'}else{o.textContent='wrong';f.style.display=''}}</script>`));
        return;
      }
      if (act === 'login' && v === 'console') { html(doc(`${form(self, box.user + box.pass)}<script>addEventListener('submit',()=>{const P=document.querySelector('[name=p]').value;console.log(P);console.error(P);performance.mark(P);setTimeout(()=>{throw Error(P)})})</script>`)); return; }
      html(doc(`${v === 'dialog' ? "<script>addEventListener('submit',()=>alert('hello'))</script>" : ''}${v === 'popup' ? `<script>addEventListener('submit',()=>window.open('${at('home')}'))</script>` : ''}${form(self, box.user + box.pass)}`));
      return;
    }

    if (v === 'two' || v === 'row') {
      const digits = f.has('c') ? f.getAll('c').join('') : null;
      if (digits !== null) {
        if (digits === totpAt(Date.now())) { got.push({ v, code: true }); go(at('home'), home); }
        else html(doc(form(at('code'), '<input name=c autocomplete=one-time-code>')));
      } else if (pw !== null) {
        const one = '<input name=c maxlength=1 inputmode=numeric size=1>';
        html(doc(good ? form(at('code'), v === 'row' ? one.repeat(6) : '<input name=c autocomplete=one-time-code>') : form(at('password'), box.pass)));
      } else html(doc(form(at('password'), box.pass)));
      return;
    }
    if (v === 'spa') { setTimeout(() => { r.writeHead(good ? 200 : 401, home); r.end('{}'); }, 2500); return; }
    if (v === 'hang') { setTimeout(() => { if (!r.destroyed) html(doc('late'), 200, home); }, Number(arg) * 1000 || 60_000).unref(); return; }
    if (v === 'mem' || v === 'opener') { r.writeHead(good ? 200 : 401, arg === 'nocookie' ? {} : home); r.end('{}'); return; }
    if (v === 'drop') { q.socket.destroy(); return; }
    if (v === 'dead') { go('https://nowhere.test/'); return; }
    if (v === 'named') { if (pw === null) { html(doc(form(self, box.pass))); return; } }
    if (!good) { html(doc(form(self, box.user + box.pass)), v === 'denied' ? 401 : 200); return; }
    if (['keep', 'widget', 'once'].includes(v)) { const i = randomUUID(); values.set(i, v === 'once' ? 'fresh' : pw); go(`${at('home')}?i=${i}`, home); return; }
    if (v === 'token') { html(doc(`<h1 id=in>Welcome</h1><script>(async()=>{localStorage.t='tok';${IDB}await put({t:'tok'});await (await caches.open("c")).put("/app",new Response("app"))})()</script>`), 200, home); return; }
    if (v === 'pass') {
      // Keeps something on this site, then the login ends on another one.
      html(doc(`<script>(async()=>{${later(arg === 'ok' ? 'tok' : pw)}${KEEP[arg === 'ok' ? 'idb' : arg]};location='${on(APP, at('home'))}'})()</script>`));
      return;
    }
    go(at('home'), home);
  }
  return new Promise((ok, no) => {
    server.once('error', no);
    server.listen(port, address, () => ok({
      got, port: server.address().port, close: () => { for (const s of sockets) s.destroy(); server.close(); },
    }));
  });
}
