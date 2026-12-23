// A WhatsApp chat is written 123@lid, and its sender arrives as 123. The warning about the approval chat knows
// that; what decides who may say yes does not get looser. And the texts of the sandbox check stay the same everywhere.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { isListedOwnerId, listedOwner } from '../src/broker/policy.mjs';
import { checkSecretsConfig } from '../src/plugin/checks.mjs';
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

test('the setup writes owner ids that match the sender of a @lid chat', () => {
  const chat = { id: `whatsapp:${LID}`, chat: `whatsapp:${LID}@lid`, platform: 'whatsapp' };
  const facts = (owners) => ({ owners, originOwners: [] });
  const dm = (sender, owners) => isInstanceOwnerDm({ inbound: { platform: 'whatsapp', sender, isGroup: false } }, {}, owners);
  assert.deepEqual(ownersFor(chat, facts([])), [`whatsapp:${LID}`]);
  assert.equal(dm(LID, ownersFor(chat, facts([]))), true);
  // Angelia names this person by the number once it knows it.
  assert.equal(dm(PHONE, ownersFor(chat, facts([`whatsapp:${PHONE}`]))), true);
  assert.deepEqual(ownersFor(chat, facts([`whatsapp:${PHONE}`, 'whatsapp:15550100002'])), [`whatsapp:${LID}`], 'two owners: nobody can tell');
  const phone = { id: `whatsapp:${PHONE}`, chat: `whatsapp:${PHONE}@s.whatsapp.net`, platform: 'whatsapp' };
  assert.deepEqual(ownersFor(phone, facts(['whatsapp:15550100002'])), [`whatsapp:${PHONE}`], 'two numbers are two people');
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
