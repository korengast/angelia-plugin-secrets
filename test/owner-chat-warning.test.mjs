// A WhatsApp chat is written 123@lid, and its sender arrives as 123. The warning about the approval chat knows
// that; what decides who may say yes does not get looser. And the texts of the sandbox check stay the same everywhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isListedOwnerId, listedOwner } from '../src/broker/policy.mjs';
import { checkSecretsConfig } from '../src/plugin/checks.mjs';
import { register } from '../src/plugin/index.mjs';
import { isInstanceOwnerDm } from '../src/plugin/owner-gate.mjs';
import { ownersFor } from '../src/setup/people.mjs';

const LID = '11111111111111';
const PHONE = '15550100001';

async function warned(owners, chat) {
  const cfg = { profiles: {}, routes: [], turn_origin: { owners } };
  const issues = await checkSecretsConfig(cfg, '/nowhere', { mode: 'broker', approval_chat: chat }, { platform: 'linux', skipSocketCheck: true });
  return issues.some((i) => i.includes('is not listed in authorized owners'));
}

test('the warning: an owner without @lid is right for the chat with @lid, and nobody else is', async () => {
  assert.equal(await warned([`whatsapp:${LID}`], `whatsapp:${LID}@lid`), false);
  assert.equal(await warned([`whatsapp:${LID}@lid`], `whatsapp:${LID}@lid`), false);
  assert.equal(await warned([`whatsapp:${PHONE}`], `whatsapp:${PHONE}@s.whatsapp.net`), false);
  assert.equal(await warned([`whatsapp:${PHONE}`], `whatsapp:${LID}@lid`), true);
  assert.equal(await warned([`telegram:${LID}`], `whatsapp:${LID}@lid`), true);
  assert.equal(await warned([`whatsapp:${LID}`], `whatsapp:${LID}@other`), true);
  assert.equal(await warned(['telegram:5'], 'telegram:5@lid'), true);
});

test('who may say yes is as strict as before', () => {
  // A @lid id with the digits of an owner's number is another person: still no.
  assert.equal(listedOwner([`whatsapp:${LID}`], 'whatsapp', `${LID}@lid`), false);
  assert.equal(isListedOwnerId([`whatsapp:${LID}`], `whatsapp:${LID}@lid`), false);
  const dm = (sender) => ({ inbound: { platform: 'whatsapp', sender, isGroup: false } });
  assert.equal(isInstanceOwnerDm(dm(`${LID}@lid`), {}, [`whatsapp:${LID}`]), false);
  assert.equal(isInstanceOwnerDm(dm(PHONE), {}, [`whatsapp:${LID}`]), false);
  assert.equal(isInstanceOwnerDm(dm(LID), {}, [`whatsapp:${LID}`]), true);
});

test('the setup writes owner ids that match the sender of a @lid chat, and asks when it cannot know', () => {
  const chat = { id: `whatsapp:${LID}`, chat: `whatsapp:${LID}@lid`, platform: 'whatsapp' };
  const facts = (owners, originOwners = []) => ({ owners, originOwners });
  const dm = (sender, owners) => isInstanceOwnerDm({ inbound: { platform: 'whatsapp', sender, isGroup: false } }, {}, owners);
  const [lid, phone, other] = [`whatsapp:${LID}`, `whatsapp:${PHONE}`, 'whatsapp:15550100002'];
  assert.deepEqual(ownersFor(chat, facts([])), { owners: [lid], perhaps: [] });
  assert.equal(dm(LID, ownersFor(chat, facts([])).owners), true);
  // One owner, of the other kind: Angelia names this person by the number once it knows it.
  assert.deepEqual(ownersFor(chat, facts([phone])), { owners: [lid, phone], perhaps: [] });
  assert.equal(dm(PHONE, ownersFor(chat, facts([phone])).owners), true);
  // The table has both ids of the owner: it can also be two people.
  for (const l of [lid, `${lid}@lid`]) {
    for (const f of [facts([phone, l]), facts([l, phone]), facts([phone], [l]), facts([l], [phone])]) assert.deepEqual(ownersFor(chat, f), { owners: [lid], perhaps: [phone] }, JSON.stringify(f));
  }
  assert.deepEqual(ownersFor(chat, facts([other, `${lid}@lid`, phone])), { owners: [lid], perhaps: [other, phone] });
  assert.deepEqual(ownersFor(chat, facts([phone, other])), { owners: [lid], perhaps: [phone, other] });
  assert.deepEqual(ownersFor(chat, facts([lid, 'whatsapp:22222222222222@lid'])), { owners: [lid], perhaps: [] }, 'two @lid ids are two people');
  const byPhone = { id: phone, chat: `${phone}@s.whatsapp.net`, platform: 'whatsapp' };
  assert.deepEqual(ownersFor(byPhone, facts([other])), { owners: [phone], perhaps: [] }, 'two numbers are two people');
  assert.deepEqual(ownersFor(byPhone, facts([phone, `${lid}@lid`])), { owners: [phone], perhaps: [lid] });
  assert.deepEqual(ownersFor({ id: 'telegram:5', chat: 'telegram:5', platform: 'telegram' }, facts(['telegram:6', phone])), { owners: ['telegram:5'], perhaps: [] });
});

test('the plugin tells the setup if the last /secret came from an owner', async () => {
  for (const [sender, isGroup, want] of [[PHONE, false, 'accepted'], ['15550100002', false, 'refused'], ['15550100002', true, undefined]]) {
    let status;
    let command;
    register({
      config: { mode: 'broker', agent_socket: '/nowhere/agent.sock', owners: [`whatsapp:${PHONE}`] }, cfg: { profiles: {}, routes: [] }, features: ['private-paths', 'cli-call'], stateDir: '/nowhere',
      registerStatusProvider: (f) => { status = f; }, registerChatCommand: (c) => { command = c; }, registerApiRoute: () => {},
    });
    assert.equal(status().secretCommand, undefined);
    await command.run({ args: 'policy nonsense', key: 'k', reply: async () => {}, inbound: { platform: 'whatsapp', sender, isGroup } });
    assert.equal(status().secretCommand, want, `${sender} ${isGroup}`);
  }
});

test('the sandbox check is the same command and the same advice in every place', () => {
  const read = (f) => readFileSync(new URL(`../${f}`, import.meta.url), 'utf8');
  const command = /^id -un; cat ~\/\.angelia\/api\.token;.*$/m.exec(read('docs/setup.md'))[0];
  assert.ok(read('docs/linux-guide.md').includes(`\n${command}\n`));
  assert.ok(read('src/setup/linux.mjs').includes(`'${command}'`));
  for (const f of ['docs/setup.md', 'docs/linux-guide.md']) {
    assert.match(read(f), /`Permission denied`.* are all good/);
    assert.match(read(f), /Do not check with `test -r`/);
  }
  assert.doesNotMatch(read('deploy/install-broker.sh'), /test ! -r/);
});
