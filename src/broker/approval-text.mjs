// The approval message, in English and Hebrew. The broker makes both, because it can run apart from the
// daemon; the plugin picks the language of the approval chat. Text only: nothing here decides anything.
//
// Each language gives { body, swipe, chat, code, subject, time }: the message is the body plus one of the endings.
// `swipe` is for a chat where a reply to this very message can answer; `code` works everywhere; `chat` is for a
// chat that others read, so it has the swipe line only and never a code or a link. `time` is the
// length in the endings: the plugin puts the time that is left in its place when it sends the message.

import { knownMoneySite } from './entry-select.mjs';

export const LANGS = Object.freeze(['en', 'he']);

// Text of others between isolates, so a right-to-left text cannot reorder what is next to it.
const iso = (s) => `⁨${s}⁩`;
// A code span, so a chat shows * _ ~ as they are; a ` inside would close it.
const code = (s) => iso(`\`${String(s).replaceAll('`', '%60')}\``);

const BLANK = /`|(?! )\p{Zs}|(?<![\p{Extended_Pictographic}\p{Emoji_Modifier}0-9#*])\uFE0F|(?!\uFE0F)\p{Default_Ignorable_Code_Point}|\u2800| {3,}/gu;
/**
 * A text of the agent, exactly and in one form only: a JSON string. What a chat would hide or use as a mark is written
 * as \uXXXX: a backtick, each space other than the plain one, each invisible character, and three or more spaces in a
 * row, which could push the rest to a new line that looks like one of ours. In a code span the chat leaves * _ ~ alone.
 */
export const shownArg = (s) => JSON.stringify(String(s)).replace(BLANK, (x) => x.split('').map((c) => `\\u${c.charCodeAt(0).toString(16).padStart(4, '0')}`).join(''));

// The start of a line that must read from right to left also when its first word is Latin.
const RTL = '‏';

const heCount = (n, one, two, many) => (n === 1 ? one : n === 2 ? two : `${n} ${many}`);
const enCount = (n, one) => `${n} ${one}${n === 1 ? '' : 's'}`;

function span(ms, he) {
  const min = Math.max(1, Math.round(ms / 60_000));
  if (min % 1440 === 0) return he ? heCount(min / 1440, 'יום אחד', 'יומיים', 'ימים') : enCount(min / 1440, 'day');
  if (min % 60 === 0) return he ? heCount(min / 60, 'שעה אחת', 'שעתיים', 'שעות') : enCount(min / 60, 'hour');
  return he ? heCount(min, 'דקה אחת', 'שתי דקות', 'דקות') : enCount(min, 'minute');
}

/** The time that is left, in hours and whole minutes, never more than there is (up to a few seconds for the way here). */
export function timeLeft(ms, lang) {
  const he = lang === 'he';
  const min = Math.floor((ms + 5_000) / 60_000);
  if (min < 1) return he ? 'פחות מדקה' : 'less than a minute';
  const minutes = (n) => (he ? heCount(n, 'דקה אחת', 'שתי דקות', 'דקות') : enCount(n, 'minute'));
  if (min < 120) return minutes(min);
  const h = Math.floor(min / 60);
  const hours = he ? heCount(h, 'שעה אחת', 'שעתיים', 'שעות') : enCount(h, 'hour');
  const rest = min % 60;
  if (rest === 0) return hours;
  return he ? `${hours} ו${rest > 2 ? '-' : ''}${minutes(rest)}` : `${hours} ${minutes(rest)}`;
}

const EN = {
  site: (host) => knownMoneySite(host)?.en ?? iso(host),
  login: (p, site) => `${p} wants to log in to ${site}`,
  otp: (p, site) => `${p} wants to fill in the login code at ${site}`,
  entryRun: (p, a, site) => `${p} wants to run ${a} with a vault entry${site ? ` for ${site}` : ''}`,
  run: (p, a) => `${p} wants to run ${a}`,
  onceDrop: (a, from) => `Request to run ${a} once with a secret that you type in (from ${from})`,
  delete: (x, from) => `Request to delete the secret ${x} (from ${from})`,
  'set-overwrite': (x, from) => `Request to replace the secret ${x} (from ${from})`,
  'set-create': (x, from) => `Request to make a new secret ${x} (from ${from})`,
  someEntry: 'a vault entry',
  args: 'Arguments',
  agentArgs: 'Arguments (text from the agent)',
  entry: 'Entry',
  pick: (n) => `${n} entries fit. Which one?`,
  inGroup: (g) => ` in ${g}`,
  page: 'Page',
  newPage: 'New page',
  siteLine: 'Site',
  hidden: (n) => `${enCount(n, 'parameter')} not shown`,
  part: (x) => `part after #: ${x}`,
  toHost: (hosts, more) => `sends to another host: ${hosts}${more ? ` and ${more} more` : ''}`,
  toUnread: 'holds another address that cannot be read',
  unchecked: 'the old login script does not check the page. Run scripts/setup-easy-login.mjs, then /restart',
  unknown: 'the login script cannot be read or does not match its pin',
  weak: (level) => `a bank, card or broker, and your level is ${level}`,
  request: (ref) => ` (request ${ref})`,
  scope: {
    once: (login) => `Your yes: for one ${login ? 'login' : 'run'} only`,
    window: (t, o) => `Your yes: for ${t}, ${o.command ? 'the same command' : 'this entry'}${o.host ? ' on this host' : ''}${o.pages ? ', on pages you approved' : ''}, without asking again`,
    free: 'Your yes: from now on I do not ask again on this page',
    browser: (t) => `, in a browser on the server that stays signed in for up to ${t}`,
  },
  swipe: (t) => `Swipe and answer yes or no (${t})`,
  swipePick: (t) => `Swipe and answer yes and the number, like "yes 2", or no (${t})`,
  backup: (cmd) => `${cmd} (instead of a swipe)`,
  byCode: (cmd, denyCmd, t) => `To approve: ${cmd}\nTo refuse: ${denyCmd}\n(${t})`,
  twoFactor: (url, t) => `Approve with 2FA (${t}): ${url}`,
  codeFirst: (cmd) => `First: ${cmd}`,
  formOpens: 'After the 2FA, the form for the secret opens on that page.',
  ownerTurn: 'It also needs a running turn of yours.',
};

const HE = {
  site: (host) => { const s = knownMoneySite(host); return s?.he ?? s?.en ?? iso(host); },
  // The letter in front of a word joins a Hebrew word, and takes a dash before a Latin one.
  to: (x) => (/^[א-ת]/.test(x) ? `ל${x}` : `ל-${x}`),
  login: (p, site) => `${p} מבקש להיכנס ${HE.to(site)}`,
  otp: (p, site) => `${p} מבקש למלא את קוד הכניסה ${HE.to(site)}`,
  entryRun: (p, a, site) => `${p} מבקש להריץ את ${a} עם רשומה מהכספת${site ? `, ${HE.to(site)}` : ''}`,
  run: (p, a) => `${p} מבקש להריץ את ${a}`,
  onceDrop: (a, from) => `בקשה להריץ את ${a} פעם אחת עם סוד שתקליד (מאת ${from})`,
  delete: (x, from) => `בקשה למחוק את הסוד ${x} (מאת ${from})`,
  'set-overwrite': (x, from) => `בקשה להחליף את הסוד ${x} (מאת ${from})`,
  'set-create': (x, from) => `בקשה ליצור סוד חדש ${x} (מאת ${from})`,
  someEntry: 'רשומה מהכספת',
  args: 'ארגומנטים',
  agentArgs: 'ארגומנטים (טקסט מהסוכן)',
  entry: 'רשומה',
  pick: (n) => `${n} רשומות מתאימות. איזו מהן?`,
  inGroup: (g) => ` בקבוצה ${g}`,
  page: 'עמוד',
  newPage: 'עמוד חדש',
  siteLine: 'אתר',
  hidden: (n) => (n === 1 ? 'פרמטר אחד לא מוצג' : `${n} פרמטרים לא מוצגים`),
  part: (x) => `חלק אחרי #: ${x}`,
  toHost: (hosts, more) => `שולח לאתר אחר: ${hosts}${more ? ` ועוד ${more}` : ''}`,
  toUnread: 'יש בו כתובת נוספת שאי אפשר לקרוא',
  unchecked: `סקריפט הכניסה הישן לא בודק את העמוד. הרץ ${iso('scripts/setup-easy-login.mjs')} ואז ${iso('/restart')}`,
  unknown: 'אי אפשר לקרוא את סקריפט הכניסה, או שהוא לא תואם למה שאושר',
  weak: (level) => `בנק, כרטיס אשראי או ברוקר, והרמה שהגדרת היא ${iso(level)}`,
  request: (ref) => ` (בקשה ${iso(ref)})`,
  scope: {
    once: (login) => `האישור: ${login ? 'לכניסה' : 'להרצה'} אחת בלבד`,
    window: (t, o) => `האישור: למשך ${t}, ${o.command ? 'לאותה פקודה' : 'לרשומה הזו'}${o.host ? ' באתר הזה' : ''}${o.pages ? ', בעמודים שאישרת' : ''}, בלי לשאול שוב`,
    free: 'האישור: מעכשיו לא אשאל שוב בעמוד הזה',
    browser: (t) => `, בדפדפן בשרת שנשאר מחובר עד ${t}`,
  },
  swipe: (t) => `החלק וענה כן או לא (${t})`,
  swipePick: (t) => `החלק וענה כן והמספר, למשל "כן 2", או לא (${t})`,
  // The command comes first: the line then reads from left to right, as it must be typed.
  backup: (cmd) => `${cmd} (במקום להחליק)`,
  byCode: (cmd, denyCmd, t) => `${cmd} (לאישור)\n${denyCmd} (לסירוב)\n(${t})`,
  twoFactor: (url, t) => `לאישור ב-2FA (${t}):\n${url}`,
  codeFirst: (cmd) => `קודם:\n${cmd}`,
  formOpens: 'אחרי ה-2FA נפתח באותו עמוד הטופס להקלדת הסוד.',
  ownerTurn: 'דרוש גם תור פעיל שלך.',
};

const T = { en: EN, he: HE };

function headline(t, r) {
  const v = r.view ?? {};
  const from = iso(r.chatKey || '?');
  if (r.kind === 'once-drop') return t.onceDrop(iso(r.action), from);
  if (r.kind !== 'action') return t[r.kind](iso(r.target), from);
  const who = iso(r.profile);
  const site = v.host ? t.site(v.host) : null;
  if (v.type === 'login' || v.type === 'otp') return t[v.type](who, site ?? t.someEntry);
  return v.type === 'entry' ? t.entryRun(who, iso(r.action), site) : t.run(who, iso(r.action));
}

/** The page line, and what goes into the one warning line. */
function pageParts(t, page) {
  const warn = [];
  let line = null;
  const hidden = page.hidden > 0 ? t.hidden(page.hidden) : '';
  if (page.isNew) {
    warn.push(`${t.newPage}: ${code(page.address)}`);
  } else {
    // The owner approved this exact address before.
    line = `${t.page}: ${code(page.address + (page.fragment ? `#${page.fragment}` : ''))}${hidden ? ` (${hidden})` : ''}`;
  }
  if (page.hosts.length > 0) warn.push(t.toHost(page.hosts.map(code).join(', '), page.moreHosts));
  if (page.unread) warn.push(t.toUnread);
  if (page.isNew && hidden) warn.push(hidden);
  if (page.isNew && page.fragment) warn.push(t.part(code(page.fragment)));
  return { line, warn };
}

function scopeLine(t, he, v) {
  const s = v.scope ?? { type: 'once' };
  const login = v.type === 'login' || v.type === 'otp';
  const first = s.type === 'window' ? t.scope.window(span(s.ms, he), s) : s.type === 'free' ? t.scope.free : t.scope.once(login);
  return s.browserMs ? `${first}${t.scope.browser(span(s.browserMs, he))}` : first;
}

function render(lang, r) {
  const t = T[lang];
  const he = lang === 'he';
  const v = r.view ?? {};
  const head = headline(t, r);
  const lines = [`${he ? RTL : ''}🔐 ${head}`];
  const entries = v.entries ?? [];
  const entryText = (e) => `${iso(e.title)}${e.user ? ` (${iso(e.user)})` : ''}${e.site ? `, ${iso(e.site)}` : ''}${e.group ? t.inGroup(iso(e.group)) : ''}`;
  if (entries.length === 1) lines.push(`${t.entry}: ${entryText(entries[0])}`);
  if (entries.length > 1) lines.push(t.pick(entries.length), ...entries.map((e, i) => `${he ? RTL : ''}${i + 1}) ${entryText(e)}`));
  const warn = [];
  if (v.page) {
    const p = pageParts(t, v.page);
    if (p.line) lines.push(p.line);
    warn.push(...p.warn);
  } else if (v.host) {
    lines.push(`${t.siteLine}: ${code(v.host)}`);
  }
  if (v.check === 'unchecked' || v.check === 'unknown') warn.push(t[v.check]);
  if (v.weakLevel) warn.push(t.weak(v.weakLevel));
  if (warn.length > 0) lines.push(`⚠️ ${warn[0].charAt(0).toUpperCase()}${warn[0].slice(1)}${warn.slice(1).map((w) => `; ${w}`).join('')}`);
  if (r.kind === 'action') lines.push(`${scopeLine(t, he, v)}${r.ref ? t.request(r.ref) : ''}`);

  const time = span(r.ttlMs, he);
  const approve = `/secret approve ${r.code}${r.choices ? ` <1-${r.choices}>` : ''}`;
  const twoFactor = r.required.includes('ask-2fa');
  const end = { swipe: null, chat: null, code: '' };
  if (twoFactor) {
    const more = [];
    if (r.code) more.push(t.codeFirst(approve));
    more.push(t.twoFactor(r.verifyUrl, time));
    if (['set-overwrite', 'set-create', 'once-drop'].includes(r.kind)) more.push(t.formOpens);
    end.code = more.join('\n');
  } else if (r.code) {
    end.code = t.byCode(approve, `/secret deny ${r.code}`, time);
    end.chat = r.choices ? t.swipePick(time) : t.swipe(time);
    end.swipe = `${end.chat}\n${t.backup(approve)}`;
  }
  if (r.required.includes('owner-turn') && !r.satisfied.includes('owner-turn')) lines.push(t.ownerTurn);
  // Below every line of ours, so the text of an agent cannot stand in for one of them.
  if (v.args?.length) lines.push(`${r.kind === 'action' ? t.agentArgs : t.args}: ${v.args.map((a) => `[${a.n}]=${iso(`\`${shownArg(a.text)}\``)}`).join(' ')}`);
  return { body: lines.join('\n'), ...end, subject: head, time };
}

// Messages to the owner that are no request: { text, texts } for emitNotice. `text` is the English one.
const both = (en, he) => ({ text: en, texts: { en, he: `${RTL}${he}` } });

const clean = (s) => iso(String(s).replace(/[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu, '?').replaceAll('`', "'").slice(0, 128));

/** A login was refused for the port in the address of its vault entry. The agent gets only the common answer. */
export function entryPortNotice({ title, port }) {
  return both(`Secrets: the entry ${clean(title)} was not used. Its address has port ${port}, and logins work only on the standard port (443). If the login page is on the standard port, take the port out of the address in the entry.`,
    `כספת: הרשומה ${clean(title)} לא שימשה. בכתובת שלה יש פורט ${port}, וכניסות עובדות רק בפורט הרגיל (443). אם עמוד הכניסה הוא בפורט הרגיל, מחק את הפורט מהכתובת שברשומה.`);
}

/** Why nobody can answer with 2FA here. */
export const TWO_FACTOR_OFF = Object.freeze({
  page: { en: 'this installation has no 2FA page (on a Mac there is none)', he: 'בהתקנה הזו אין עמוד 2FA (במק אין כזה)' },
  factor: { en: 'no passkey and no authenticator app is enrolled (in a terminal: angelia-secrets-admin 2fa enroll-passkey, or enroll-totp)', he: `לא נרשם מפתח גישה (passkey) או אפליקציית קודים (במסוף: ${iso('angelia-secrets-admin 2fa enroll-passkey')} או ${iso('enroll-totp')})` },
});

/** At the start: the policy asks for 2FA in `uses`, and it cannot work. */
export function twoFactorOffNotice({ uses, why }) {
  return both(`Secrets: the policy asks for 2FA (${uses.map(clean).join(', ')}), and that cannot work: ${TWO_FACTOR_OFF[why].en}. Until you change this, each of these requests is refused.`,
    `כספת: המדיניות דורשת 2FA (${uses.map(clean).join(', ')}), וזה לא יכול לעבוד: ${TWO_FACTOR_OFF[why].he}. עד שתשנה את זה, כל בקשה כזו נדחית.`);
}

/** A new passkey or authenticator app can approve from now on. */
export function newFactorNotice({ passkey, label, id = '' }) {
  const name = `${clean(label)}${id ? ` (id ${clean(id)})` : ''}`;
  return both(`Secrets: a new ${passkey ? 'passkey' : 'authenticator app'} was added for 2FA: ${name}. It can approve requests from now on. If this was not you, send /secret lock and check the server.`,
    `כספת: ${passkey ? 'נוסף מפתח גישה (passkey) חדש' : 'נוספה אפליקציית קודים חדשה'} ל-2FA: ${name}. מעכשיו אפשר לאשר איתו בקשות. אם זה לא אתה, שלח ${iso('/secret lock')} ובדוק את השרת.`);
}

/** A time that is left, never less than there is: minutes up to an hour, then hours. */
export function aboutTime(ms, lang) {
  const he = lang === 'he';
  const min = Math.max(1, Math.ceil(ms / 60_000));
  if (min < 60) return he ? heCount(min, 'דקה אחת', 'שתי דקות', 'דקות') : enCount(min, 'minute');
  const hours = Math.ceil(min / 60);
  return he ? heCount(hours, 'שעה אחת', 'שעתיים', 'שעות') : enCount(hours, 'hour');
}

/**
 * 2FA stopped after wrong answers. `lockedMs`: every answer, for so long; `codesOffMs`: only the codes of the app, after
 * too many in a day. 0: that one is not on. `passkeys`: how many there are.
 */
export function twoFactorLockNotice({ lockedMs, codesOffMs, passkeys }) {
  const cmd = 'angelia-secrets-admin 2fa reset-lockout';
  const [all, codes] = [lockedMs, codesOffMs].map((ms) => ({ en: aboutTime(ms, 'en'), he: aboutTime(ms, 'he') }));
  const en = [];
  const he = [];
  if (codesOffMs > 0) {
    en.push(`too many wrong 2FA codes in one day, so codes from the app are refused for the next ${codes.en}.`);
    he.push(`יותר מדי קודי 2FA שגויים ביום אחד, ולכן קודים מהאפליקציה נדחים. זמן שנשאר: ${codes.he}.`);
    if (passkeys > 0) {
      en.push(lockedMs > 0 ? `A passkey works again in ${all.en}.` : 'A passkey still works.');
      he.push(lockedMs > 0 ? `מפתח גישה (passkey) יחזור לעבוד בעוד ${all.he}.` : 'מפתח גישה (passkey) עדיין עובד.');
    } else {
      en.push('You have no passkey, so until then nothing can be approved with 2FA.');
      he.push('לא נרשם מפתח גישה (passkey), ולכן עד אז אי אפשר לאשר כלום ב-2FA.');
    }
  } else {
    en.push(`too many wrong 2FA answers, so 2FA is locked for ${all.en}. After that it works again by itself.`);
    he.push(`יותר מדי תשובות 2FA שגויות, ולכן ה-2FA נעול. זמן שנשאר: ${all.he}. אחר כך הוא חוזר לעבוד לבד.`);
  }
  return both(`Secrets: ${en.join(' ')} If this was not you, somebody has your 2FA links. To end it now, in a terminal: ${cmd}`,
    `כספת: ${he.join(' ')} אם זה לא אתה, למישהו יש את קישורי ה-2FA שלך. לסיום מיידי, במסוף: ${iso(cmd)}`);
}

/**
 * How a request with its own approval time ended, for the chat it came from: the agent may wait no more. Fixed words
 * only: never an argument, an output of the script or an error text.
 */
export function requestEndNotice({ action, ref, how, exitCode = null, profile = null }) {
  const name = `${profile ? `${clean(profile)}: ` : ''}${clean(action)}`;
  const en = `${name} (request ${clean(ref)})`;
  const he = `${name} (בקשה ${clean(ref)})`;
  const again = { en: 'If it is still needed, ask again.', he: 'אם זה עדיין נחוץ, צריך לבקש שוב.' };
  const check = { en: 'Check what it did before you ask again.', he: 'צריך לבדוק מה הוא עשה לפני שמבקשים שוב.' };
  const code = Number.isInteger(exitCode) ? { en: ` (exit code ${exitCode})`, he: ` (קוד יציאה ${exitCode})` } : { en: '', he: '' };
  const [e, h] = {
    done: [`${en} was approved and has run.`, `${he} אושר ורץ בהצלחה.`],
    failed: [`${en} ran and ended with an error${code.en}. ${check.en}`, `${he} רץ והסתיים בשגיאה${code.he}. ${check.he}`],
    timeout: [`${en} ran too long and was stopped. ${check.en}`, `${he} רץ יותר מדי זמן ונעצר. ${check.he}`],
    unknown: [`${en} started, and an error of the service hides its result. ${check.en}`, `${he} התחיל, ובגלל שגיאה בשירות התוצאה לא ידועה. ${check.he}`],
    denied: [`${en} was refused. It did not run.`, `${he} נדחה. הוא לא רץ.`],
    expired: [`Nobody answered ${en} in time. It did not run. ${again.en}`, `אף אחד לא ענה בזמן על ${he}. הוא לא רץ. ${again.he}`],
    unused: [`${en} was approved but could not start in time, so the yes has ended. It did not run. ${again.en}`, `${he} אושר אבל לא יכול היה להתחיל בזמן, ולכן האישור הסתיים. הוא לא רץ. ${again.he}`],
    locked: [`${en} was approved, but the vault is locked. It did not run. An owner must unlock the vault first. ${again.en}`, `${he} אושר, אבל הכספת נעולה. הוא לא רץ. קודם בעלים של הכספת צריך לפתוח אותה. ${again.he}`],
    changed: [`The script, the policy or the vault changed after ${en} was asked. It did not run. ${again.en}`, `הסקריפט, המדיניות או הכספת השתנו אחרי הבקשה ${he}. הוא לא רץ. ${again.he}`],
    'not-run': [`${en} could not start. It did not run. ${again.en}`, `${he} לא יכול היה להתחיל. הוא לא רץ. ${again.he}`],
  }[how];
  return both(`Secrets: ${e}`, `כספת: ${h}`);
}

/** The service started again: the requests of one chat that it lost. `running`: these had started. `profile` of one: name it too. */
export function lostRequestsNotice({ waiting, running }) {
  const names = (list, word) => list.map((r) => `${r.profile ? `${clean(r.profile)}: ` : ''}${clean(r.action)} (${word} ${clean(r.ref)})`).join(', ');
  const en = [];
  const he = [];
  if (waiting.length > 0) {
    en.push(`These requests have ended without a run, and nobody can answer them any more: ${names(waiting, 'request')}. Ask again for what is still needed.`);
    he.push(`הבקשות האלה הסתיימו בלי לרוץ, ואי אפשר יותר לענות עליהן: ${names(waiting, 'בקשה')}. מה שעדיין נחוץ, צריך לבקש שוב.`);
  }
  if (running.length > 0) {
    en.push(`These had started, and it is not known if they finished: ${names(running, 'request')}. Check what they did before you ask again.`);
    he.push(`אלה כבר התחילו, ולא ידוע אם הסתיימו: ${names(running, 'בקשה')}. צריך לבדוק מה הן עשו לפני שמבקשים שוב.`);
  }
  return both(`Secrets: the service started again. ${en.join(' ')}`, `כספת: השירות הופעל מחדש. ${he.join(' ')}`);
}

/** One text per language for a request. */
export function renderApproval(request) {
  return Object.fromEntries(LANGS.map((lang) => [lang, render(lang, request)]));
}
