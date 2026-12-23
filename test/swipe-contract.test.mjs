// The swipe handler against the rules of the core: called again for one message, slow or unknown results of the
// broker, a chat that the core refuses to track. The broker here is a small server whose answers a test controls.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createServer } from 'node:http';
import { join } from 'node:path';
import { renderApproval } from '../src/broker/approval-text.mjs';
import { swipeProblem } from '../src/plugin/checks.mjs';
import { registerWithTestOverridesForTests } from '../src/plugin/index.mjs';
import { SwipeAnswers } from '../src/plugin/swipe-answers.mjs';
import { makeTempDir } from './helpers/index.mjs';

const OWNER_ID = '15550100001';
const OWNER = `whatsapp:${OWNER_ID}`;
const pause = (ms) => new Promise((r) => { setTimeout(r, ms); });
const until = async (ok) => { for (let n = 0; n < 400 && !ok(); n++) await pause(5); assert.ok(ok(), String(ok)); };

async function plugin(t, { features = ['reply-handler'], send = null, limits = {}, profile = {}, approvalChat = OWNER } = {}) {
  const dir = makeTempDir(t);
  const h = { sent: [], asked: [], logs: [], notices: [], approve: async () => [200, { ok: true, status: 'approved' }], n: 0, asks: 0 };
  const server = createServer(async (req, res) => {
    let raw = '';
    for await (const c of req) raw += c;
    const body = raw ? JSON.parse(raw) : {};
    let out = [200, { ok: true, unlocked: true }];
    if (req.url === '/daemon/notices') {
      if (body.ackIds) h.notices = h.notices.filter((n) => !body.ackIds.includes(n.id));
      out = [200, { ok: true, notices: h.notices }];
    } else if (req.url === '/owner/approve') {
      h.asked.push(body);
      out = await h.approve(body);
    } else if (req.url === '/request') out = [202, { ok: true }];
    else if (req.url === '/run') out = [202, { ok: true, status: 'approval_required', approvalId: body.approvalId }];
    if (!out) { req.socket.destroy(); return; }
    res.writeHead(out[0], { 'content-type': 'application/json' }).end(JSON.stringify(out[1]));
  });
  const agent_socket = join(dir, 'b.sock');
  await new Promise((r) => { server.listen(agent_socket, () => r(undefined)); });
  const config = { mode: 'broker', agent_socket, ...(approvalChat ? { approval_chat: approvalChat } : {}), owners: [OWNER] };
  const cfg = { plugins: { secrets: { enabled: true, config } }, profiles: { home: profile }, routes: [{ platform: 'whatsapp', chat: OWNER_ID, profile: 'home' }] };
  h.cfg = cfg;
  registerWithTestOverridesForTests({
    features: ['private-paths', 'cli-call', ...features], stateDir: dir, cfg, config, log: (l) => h.logs.push(l),
    onStart: (fn) => { h.start = fn; }, onStop: (fn) => { h.stop = fn; },
    registerChatCommand: (c) => { h.command = c; }, registerReplyHandler: (x) => { h.handler = x; }, registerApiRoute: (r) => { h[r.path] = r; },
    registerConfigChecker: (fn) => { h.check = fn; }, registerTurnHook: () => {}, registerStatusProvider: () => {},
  }, { swipeLimits: limits });
  await h.start({ send: async (key, text, o) => {
    if (send) await send(o, h);
    h.sent.push({ text, o });
    return o.trackReplies ? { ids: [`m${++h.n}`] } : undefined;
  } });
  t.after(async () => { await h.stop(); server.closeAllConnections(); server.close(); });
  h.ask = async (code = 'AAAA-BBBB-CCCC-DDDD', { left = 300_000, required = ['ask'], choices = 0 } = {}) => {
    const texts = renderApproval({ kind: 'action', profile: 'ops', action: 'a', required, satisfied: [], code: required.includes('ask') ? code : null, choices, verifyUrl: 'https://box.example/2fa/x', ttlMs: 300_000, view: { type: 'login', host: 'site.example', entries: [], page: null } });
    h.notices.push({ id: `n${Math.random()}`, approvalId: `a${++h.asks}`, text: `${texts.en.body}\n${texts.en.code}`, reply: { code: required.includes('ask-2fa') ? null : code, choices, expiresAt: Date.now() + left, texts } });
    await h.flush();
    return `m${h.n}`;
  };
  h.flush = async () => {
    await h['/plugins/secrets/request'].handler({ who: { kind: 'chat', key: OWNER }, token: 'x', body: { target: 'X' }, json: () => {} });
  };
  h.swipe = async (messageId, text, inbound = {}, key = OWNER) => {
    const lines = [];
    const got = await h.handler.run({ key, messageId, text, isOwner: true, inbound: Object.freeze({ platform: 'whatsapp', chat: OWNER_ID, sender: OWNER_ID, isGroup: false, ...inbound }), reply: async (l) => { lines.push(l); } });
    assert.equal(got, true);
    return lines.join('|');
  };
  h.status = async () => {
    let out;
    await h.command.run({ args: 'status', key: OWNER, isOwner: true, inbound: { platform: 'whatsapp', chat: OWNER_ID, sender: OWNER_ID, isGroup: false }, reply: async (x) => { out = x; } });
    return out;
  };
  return h;
}

test('the reply counts by the message id: the chat key can be the other WhatsApp id of the person', async (t) => {
  const h = await plugin(t);
  assert.equal(h.handler.ownerOnly, undefined, 'the default of the core stays: owners only');
  const id = await h.ask();
  assert.match(await h.swipe(id, 'yes', {}, 'whatsapp:15550100009@lid'), /^Approved/);
  assert.deepEqual(h.asked.map((a) => [a.code, a.decision, a.ownerId]), [['AAAA-BBBB-CCCC-DDDD', 'approve', OWNER]]);
  const b = await h.ask();
  for (const x of [{ isGroup: true }, { sender: '15550100002' }]) assert.match(await h.swipe(b, 'yes', x), /Only the owner can answer, in a private chat/);
  assert.equal(h.asked.length, 1);
});

test('the message gives the time that is left when it goes out; an ended request is not sent', async (t) => {
  const h = await plugin(t);
  const he = await plugin(t, { profile: { language: 'he' } });
  const code = await plugin(t, { features: [] });
  const last = async (x, o) => { await x.ask('AAAA-BBBB-CCCC-DDDD', o); return x.sent.at(-1).text; };
  assert.match(await last(h, {}), /answer yes or no \(5 minutes\)/);
  assert.match(await last(h, { left: 200_000 }), /answer yes or no \(3 minutes\)/);
  assert.match(await last(h, { left: 80_000, choices: 3 }), /or no \(1 minute\)/);
  assert.match(await last(h, { left: 30_000 }), /\(less than a minute\)/);
  assert.match(await last(code, { left: 130_000 }), /\/secret deny \S+\n\(2 minutes\)$/);
  assert.match(await last(h, { left: 130_000, required: ['ask-2fa'] }), /Approve with 2FA \(2 minutes\): https/);
  assert.match(await last(he, { left: 130_000 }), /כן או לא \(שתי דקות\)/);
  assert.match(await last(he, { left: 30_000, required: ['ask', 'ask-2fa'] }), /ב-2FA \(פחות מדקה\)/);
  const n = h.sent.length;
  await h.ask('AAAA-BBBB-CCCC-DDDD', { left: -1 });
  assert.equal(h.sent.length, n);
  assert.equal(h.notices.length, 0, 'and it does not wait at the broker');
});

test('as many messages as the core remembers: a late yes to an old one gets a line, never an agent turn', async () => {
  let now = 0;
  const s = new SwipeAnswers({ now: () => now });
  const reply = { code: 'C', choices: 0, expiresAt: 300_000, texts: { en: { subject: 'x' } } };
  const say = (id) => s.answer({ messageId: id, text: 'yes' }, { isOwner: true, decide: () => assert.fail('not asked') });
  s.track(['first', 'first-b'], reply, 'en');
  for (let i = 0; i < 499; i++) s.track([`m${i}`], reply, 'en');
  now = 24 * 3_600_000;
  s.track(['new'], reply, 'en');
  assert.match(await say('first'), /^Too late: this request has ended/);
  now = 48 * 3_600_000;
  s.track(['newer'], reply, 'en');
  assert.match(await say('first-b'), /^Too late/);
});

test('2FA: a swipe never approves, and says what does', async (t) => {
  const h = await plugin(t);
  const id = await h.ask('AAAA-BBBB-CCCC-DDDD', { required: ['ask-2fa'] });
  assert.doesNotMatch(h.sent.at(-1).text, /[Ss]wipe|\/secret approve/);
  assert.match(await h.swipe(id, 'yes'), /does not approve this request\. It needs 2FA/);
  assert.equal(h.asked.length, 0);
});

test('called three times at once and again: one request to the broker', async (t) => {
  const h = await plugin(t);
  let go;
  h.approve = () => new Promise((r) => { go = () => r([200, { ok: true }]); });
  const id = await h.ask();
  const first = h.swipe(id, 'yes', { id: 'w1' });
  await until(() => h.asked.length === 1);
  assert.match(await h.swipe(id, 'no', { id: 'w2' }), /still on its way\. This one did nothing/);
  assert.equal(await h.swipe(id, 'yes', { id: 'w1' }), '', 'the platform delivers the same message again');
  go();
  assert.match(await first, /^Approved/);
  assert.equal(await h.swipe(id, 'yes', { id: 'w1' }), '');
  assert.match(await h.swipe(id, 'yes', { id: 'w3' }), /already has an answer/);
  assert.equal(h.asked.length, 1);
});

test('an unknown result: the line says so, and a second yes is for the same request only', async (t) => {
  const h = await plugin(t);
  const id = await h.ask('AAAA-AAAA-AAAA-AAAA');
  const other = await h.ask('BBBB-BBBB-BBBB-BBBB');
  h.approve = async () => null; // the connection breaks after the broker took it
  assert.match(await h.swipe(id, 'yes'), /do not know yet if your answer counted/);
  h.approve = async () => [500, { ok: false, error: 'x' }];
  assert.match(await h.swipe(id, 'yes'), /do not know yet/);
  h.approve = async () => [409, { ok: false, error: 'approval already consumed' }];
  assert.match(await h.swipe(id, 'yes'), /already has an answer/);
  assert.deepEqual([...new Set(h.asked.map((a) => a.code))], ['AAAA-AAAA-AAAA-AAAA']);
  // Gone at the broker after an unknown yes: never "nothing was approved".
  h.approve = async () => null;
  await h.swipe(other, 'yes');
  h.approve = async () => [404, { ok: false, error: 'invalid approval code' }];
  for (let n = 0; n < 2; n++) assert.match(await h.swipe(other, 'yes'), /has ended\. I do not know if your earlier answer counted/);
  assert.equal(h.asked.length, 5, 'a wrong code is not sent twice');
});

test('a slow broker: an early line, and the result later by a message of the plugin', async (t) => {
  const h = await plugin(t, { limits: { answer: 60, core: 5000 } });
  let go;
  h.approve = () => new Promise((r) => { go = () => r([200, { ok: true }]); });
  const id = await h.ask();
  const n = h.sent.length;
  assert.equal(await h.swipe(id, 'yes'), 'Your answer is still on its way. One more line follows.');
  go();
  await until(() => h.sent.length === n + 1);
  assert.match(h.sent.at(-1).text, /^Approved: /);
  assert.equal(h.sent.at(-1).o.trackReplies, undefined);

  // Past the core's own limit its line has gone out ("not confirmed") and ctx.reply is dropped: only the result, by send.
  const late = await plugin(t, { limits: { answer: 5000, core: 40 } });
  late.approve = async () => { await pause(120); return [200, { ok: true }]; };
  const m = await late.ask();
  const before = late.sent.length;
  assert.equal(await late.swipe(m, 'yes'), '');
  assert.equal(late.sent.length, before + 1);
  assert.match(late.sent.at(-1).text, /^Approved: /);
});

test('the core refuses to track: the same message with the code, once, a reason in the log, /secret status and check-config', async (t) => {
  let refuse = true;
  const why = 'trackReplies: plugin secrets is not on for the chat, so no reply from there would reach it; nothing was sent';
  const h = await plugin(t, { send: async (o) => { if (refuse && o.trackReplies) throw new Error(why); } });
  assert.doesNotMatch(await h.status(), /swipe/);
  for (let n = 0; n < 2; n++) await h.ask();
  assert.equal(h.sent.length, 2);
  for (const s of h.sent) {
    assert.match(s.text, /To approve: \/secret approve /);
    assert.doesNotMatch(s.text, /[Ss]wipe/);
  }
  assert.equal(h.logs.filter((l) => l.includes('swipe answers are off')).length, 1, 'the reason once');
  assert.match(await h.status(), /\nNote: swipe answers are off, so approval messages ask for the code: trackReplies: plugin secrets is not on/);
  assert.equal((await h.check(h.cfg, '/x')).filter((l) => l.includes('swipe answers are off')).length, 1);
  refuse = false;
  await h.ask();
  assert.match(h.sent.at(-1).text, /Swipe and answer/);
  assert.doesNotMatch(await h.status(), /swipe/, 'it works again');
});

test('a send that failed part way is not sent again as a second text', async (t) => {
  let down = true;
  const tried = [];
  const h = await plugin(t, { send: async (o) => { tried.push(o.trackReplies); if (down) throw new Error('whatsapp: timed out'); } });
  await h.ask();
  assert.equal(h.sent.length, 0);
  assert.ok(tried.every(Boolean), 'never the version with the code');
  down = false;
  assert.equal(h.notices.length, 1, 'it stays at the broker for the next poll, as before');
  await h.flush();
  assert.equal(h.sent.length, 1);
  assert.equal(h.notices.length, 0);
});

test('each way in which no message goes out is told to the agent, until one does', async (t) => {
  const run = async (h) => {
    let got;
    await h['/plugins/secrets/run'].handler({ who: { kind: 'chat', key: OWNER }, token: 'x', body: { action: 'a', approvalId: `a${h.asks}` }, json: (json, status) => { got = { ...json, status }; } });
    return got;
  };
  let down = true;
  const h = await plugin(t, { send: async () => { if (down) throw new Error('whatsapp: not connected'); } });
  await h.ask();
  const lost = await run(h);
  assert.equal(lost.status, 409, 'the send failed');
  assert.match(lost.error, /the owner was not asked[^]*could not be sent/);
  down = false;
  assert.equal((await run(h)).status, 202, 'the next try went out');
  await h.ask(undefined, { left: -1 });
  assert.equal(h.sent.length, 1);
  assert.equal((await run(h)).status, 409, 'it ended before its message went out');

  const none = await plugin(t, { approvalChat: null });
  await none.ask();
  const r = await run(none);
  assert.equal(r.status, 409, 'no approval chat at all');
  assert.match(r.error, /approval_chat is not set to a chat/);
  assert.equal(none.logs.filter((l) => /messages are not sent/.test(l)).length, 1);
});

test('swipeProblem: one plain reason for each case', () => {
  const at = (o = {}, chat = OWNER, can = true) => swipeProblem({ plugins: { secrets: { enabled: true } }, profiles: { p: o.profile ?? {} }, routes: [{ platform: 'whatsapp', chat: o.chat ?? OWNER_ID, profile: 'p', ...o.route }], ...o.top }, chat, can);
  assert.equal(at(), null);
  assert.equal(at({ chat: `${OWNER_ID}@s.whatsapp.net` }), null);
  assert.match(at({}, OWNER, false), /newer than 0\.4\.48/);
  assert.match(at({}, 'whatsapp:120363000000000001@g.us'), /is a group/);
  assert.match(at({ profile: { plugins: { secrets: false } } }), /turned off for the approval chat \(profile "p"\)/);
  assert.equal(at({ profile: { plugins: { secrets: false } }, route: { plugins: { secrets: true } } }), null, 'the route wins');
  assert.match(at({ route: { plugins: { secrets: false } } }), /turned off/);
  assert.match(at({ top: { plugins: {} } }), /is not on for the approval chat/);
  assert.match(at({}, 'telegram:5'), /no route/);
  assert.match(at({}, 'whatsapp:15550100002'), /no route/);
  assert.equal(at({ chat: '15550100009@lid' }), null, 'perhaps the same person: only the daemon knows');
});
