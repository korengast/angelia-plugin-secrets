// A stand-in for the Angelia daemon on the CI machine: it loads the real plugin, and has only what the plugin
// needs from Angelia. Started by angelia.service as the agent's user. The "owner" answers each approval by itself.
//   fake-daemon.mjs daemon <table>   the daemon (it does not read the table)
//   fake-daemon.mjs accept, check-config   what angelia-daemon asks before it starts the unit
//   fake-daemon.mjs call ...   what `angelia call POST <path> --data -` does, for the agent's command
import { chmodSync, chownSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { createServer } from 'node:http';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import { register } from '../src/plugin/index.mjs';
import { unixSocketJsonRequest } from '../src/shared/http-transport.mjs';

export const CHAT = 'whatsapp:10000000001';
export const CHAT_TOKEN = 'fake-chat-token';
export const API = process.env.TEST_API_SOCKET ?? '/home/angelia/.angelia/call.sock';
const ORIGIN = process.env.TEST_ORIGIN_SOCKET ?? '/run/angelia-origin/turn-origin.sock';
const BROKER = process.env.TEST_BROKER_SOCKET ?? '/run/angelia-secrets/agent.sock';

const listen = (path, handler) => new Promise((done) => {
  rmSync(path, { force: true });
  createServer(async (q, r) => {
    let text = '';
    for await (const d of q) text += d;
    const url = new URL(q.url, 'http://x');
    const token = /^Bearer (.*)$/.exec(q.headers.authorization ?? '')?.[1] ?? '';
    const json = (data, status = 200) => { r.writeHead(status, { 'content-type': 'application/json' }).end(JSON.stringify(data)); };
    try {
      await handler({ method: q.method, path: url.pathname, query: url.searchParams, body: text ? JSON.parse(text) : {}, token, json });
    } catch (err) { console.error(err); json({ error: 'test daemon' }, 500); }
  }).listen(path, () => done(path));
});

async function daemon() {
  const routes = new Map();
  const start = [];
  const sent = []; // what the owner's chat got
  let answer = 'approve';
  let command;
  const inbound = { platform: 'whatsapp', sender: '10000000001', isGroup: false };
  const own = (args) => command.run({ args, inbound, reply: async (t) => { sent.push(`reply: ${t}`); } });
  const cfg = {
    routes: [{ platform: 'whatsapp', chat: '10000000001', profile: 'ops' }],
    defaults: { handoff: CHAT },
    turn_origin: { owners: [CHAT], socket: { path: ORIGIN, group: 'angelia-origin' } },
  };
  register(/** @type {any} */ ({
    features: ['private-paths', 'cli-call'], stateDir: join(homedir(), '.angelia'), workspaceDir: join(homedir(), '.angelia/workspace'),
    cfg, config: { mode: 'broker', agent_socket: BROKER },
    log: (m) => console.log(m), onStart: (f) => start.push(f), onStop: () => {},
    registerChatCommand: (c) => { command = c; }, registerApiRoute: (r) => routes.set(`${r.method} ${r.path}`, r),
    registerConfigChecker: () => {}, registerStatusProvider: () => {},
  }));
  await listen(ORIGIN, ({ method, path, query, token, json }) => (
    method === 'GET' && path === '/turn-origin' && query.get('key') === CHAT && token === CHAT_TOKEN ? json({ inputs: [] }) : json({ error: 'wrong token' }, 403)));
  chownSync(ORIGIN, -1, statSync(dirname(ORIGIN)).gid);
  chmodSync(ORIGIN, 0o660);
  // The chat token travels in the body here: the socket client has no header for it.
  await listen(API, async ({ method, path, query, body: { token, ...body }, json }) => {
    if (path === '/test') { // the CI script: what the owner saw, what the owner answers, a command of the owner
      if (body.answer) answer = body.answer;
      if (body.own) await own(body.own);
      json({ sent: sent.splice(0) });
      return;
    }
    const route = routes.get(`${method} ${path}`);
    if (!route) json({ error: 'no such route' }, 404);
    else await route.handler({ who: { kind: 'chat', key: CHAT }, token, body, query, json });
  });
  const send = async (_chat, text) => {
    sent.push(text);
    const code = /\/secret approve (\S+)/.exec(text)?.[1];
    if (code) setTimeout(() => own(`${answer} ${code}`).catch(console.error), 200);
  };
  for (const f of start) await f({ send });
  writeFileSync(join(dirname(API), 'daemon.pid'), `${process.pid}\n`); // angelia-daemon compares it with the unit's process
  console.log('test daemon ready');
}

if (process.argv[2] === 'call') {
  const [method, path] = process.argv.slice(3);
  const { status, json } = await unixSocketJsonRequest({
    socketPath: API, method, path, body: { ...JSON.parse(readFileSync(0, 'utf8') || '{}'), token: process.env.ANGELIA_API_TOKEN ?? '' }, timeoutMs: 30_000,
  });
  if (status < 300) process.stdout.write(JSON.stringify(json));
  else { console.error(`error: ${json?.error}`); process.exitCode = 1; }
} else if (process.argv[2] === 'daemon') await daemon();
else if (process.argv[2] === 'accept') console.log('nothing new to accept');
