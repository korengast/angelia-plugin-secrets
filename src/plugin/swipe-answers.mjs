// Swipe answers ("כן", "no", "approved", "yes 2") to approval messages.
//
// The core calls the plugin only for a reply to a message id that the plugin sent. This file keeps, in
// memory, which request each id stands for, and reads the answer. It decides nothing: a clear answer of an
// owner becomes the same /owner/approve request as the typed code. The code never leaves the daemon.

import { timeLeft } from '../broker/approval-text.mjs';

// More than the core keeps (500 ids in a chat for 24 hours, and 48 hours until it forgets them), so each reply that
// it passes on is still known here: a late "yes" gets a clear line and never becomes a message to the agent.
const MAX_TRACKED = 2000; // message ids; a long message has several
const KEEP_MS = 49 * 3_600_000;

const LINES = {
  en: {
    approved: (s) => `Approved: ${s}`,
    denied: (s) => `Refused: ${s}`,
    used: 'This request already has an answer. Nothing changed.',
    late: 'Too late: this request has ended. Nothing was approved. If it is still needed, let the agent ask again.',
    unclear: 'Nothing was approved. Swipe the message and answer only yes or no.',
    unclearPick: (n) => `Nothing was approved. Swipe the message and answer yes and a number from 1 to ${n}, like "yes 2", or no.`,
    notOwner: 'Nothing was approved. Only the owner can answer, in a private chat.',
    twoFactor: 'A swipe does not approve this request. It needs 2FA: open the link in the message.',
    unknown: 'I do not know yet if your answer counted. Swipe and answer again, or use the code in the message. A request counts only once.',
    slow: 'Your answer is still on its way. One more line follows.',
    busy: 'Your first answer to this request is still on its way. This one did nothing.',
    ended: 'This request has ended. I do not know if your earlier answer counted: the agent knows if the login ran.',
    refused: (why) => `Nothing changed: ${why}`,
  },
  he: {
    approved: (s) => `אושר: ${s}`,
    denied: (s) => `נדחה: ${s}`,
    used: 'הבקשה הזו כבר נענתה. שום דבר לא השתנה.',
    late: 'מאוחר מדי: הבקשה הסתיימה. שום דבר לא אושר. אם זה עדיין נחוץ, שהסוכן יבקש שוב.',
    unclear: 'שום דבר לא אושר. החלק את ההודעה וענה רק כן או לא.',
    unclearPick: (n) => `שום דבר לא אושר. החלק את ההודעה וענה כן ומספר מ-1 עד ${n}, למשל "כן 2", או לא.`,
    notOwner: 'שום דבר לא אושר. רק הבעלים יכול לענות, בצ\'אט פרטי.',
    twoFactor: 'אי אפשר לאשר את הבקשה הזו בהחלקה. היא דורשת 2FA: פתח את הקישור שבהודעה.',
    unknown: 'עוד לא ידוע אם התשובה נקלטה. החלק וענה שוב, או השתמש בקוד שבהודעה. כל בקשה נספרת פעם אחת בלבד.',
    slow: 'התשובה עדיין בדרך. תגיע עוד שורה אחת.',
    busy: 'התשובה הראשונה לבקשה הזו עדיין בדרך. התשובה הזו לא עשתה כלום.',
    ended: 'הבקשה הסתיימה. לא ידוע אם התשובה הקודמת נקלטה: הסוכן יודע אם הכניסה בוצעה.',
    refused: (why) => `שום דבר לא השתנה: ${why}`,
  },
};

// Other words in a profile's own approval chat: others read it, and there is no code in its messages.
const CHAT_LINES = {
  en: {
    ...LINES.en,
    late: 'Too late: this request has ended. This answer changed nothing.',
    notOwner: 'Nothing was approved. Only an owner of the vault can answer.',
    unknown: 'I do not know yet if your answer counted. Swipe and answer again. A request counts only once.',
  },
  he: {
    ...LINES.he,
    late: 'מאוחר מדי: הבקשה הסתיימה. התשובה הזו לא שינתה כלום.',
    notOwner: 'שום דבר לא אושר. רק בעלים של הכספת יכול לענות.',
    unknown: 'עוד לא ידוע אם התשובה נקלטה. החלק וענה שוב. כל בקשה נספרת פעם אחת בלבד.',
  },
};

/** Why a request came to the private chat and not to the profile's own approval chat. */
export const MOVED_WHY = Object.freeze({
  en: {
    'no-swipe': 'this version of Angelia cannot give a reply to a plugin (it needs one newer than 0.4.48)',
    'no-route': 'no route in the routing table takes that chat',
    'other-profile': 'that chat belongs to another profile in the routing table',
    off: 'the secrets plugin is turned off there',
    'no-kind': 'this version of Angelia does not say if a sender is a phone number or a lid (it needs 0.4.52 or newer)',
    'no-owner': 'no owner of the vault is an owner of that chat',
    'unclear-owner': 'the owner there is written as a number only, and it is not clear that it is a phone number. For a lid, add the id with "@lid" to owners of the plugin and of the policy',
    refused: 'Angelia refused to send it there',
    failed: 'the message there may not have gone out',
    text: 'its text looks like it has a code or a 2FA link',
    'day-full': 'it already had 40 requests there in 24 hours, which is the limit',
    restart: 'Angelia restarted, and the message there cannot be answered any more',
  },
  he: {
    'no-swipe': 'הגרסה הזו של Angelia לא מעבירה תשובות לתוסף (דרושה גרסה חדשה מ-0.4.48)',
    'no-route': 'אין בטבלת הניתוב מסלול לצ\'אט הזה',
    'other-profile': 'בטבלת הניתוב הצ\'אט הזה שייך לפרופיל אחר',
    off: 'תוסף הסודות כבוי שם',
    'no-kind': 'הגרסה הזו של Angelia לא אומרת אם השולח הוא מספר טלפון או lid (דרושה 0.4.52 ומעלה)',
    'no-owner': 'אף בעלים של הכספת הוא לא בעלים של הצ\'אט הזה',
    'unclear-owner': 'הבעלים שם רשום כמספר בלבד, ולא ברור שזה מספר טלפון. אם זה lid, הוסף את המזהה עם \u2068@lid\u2069 לבעלים של התוסף ושל המדיניות',
    refused: 'Angelia סירבה לשלוח לשם',
    failed: 'ייתכן שההודעה לא יצאה לשם',
    text: 'נראה שיש בטקסט קוד או קישור 2FA',
    'day-full': 'כבר היו לו שם 40 בקשות ב-24 שעות, וזו המגבלה',
    restart: 'Angelia הופעלה מחדש, ואי אפשר יותר לענות על ההודעה ששם',
  },
});

const movedLine = ({ profile, why }, lang) => (lang === 'he'
  ? `\u200fהבקשה הגיעה לכאן ולא לצ'אט של \u2068${profile}\u2069: ${MOVED_WHY.he[why]}.`
  : `Asked here and not in the chat of \u2068${profile}\u2069: ${MOVED_WHY.en[why]}.`);

/** An approval code or a 2FA link, in any form that our messages have. Nothing with one goes to a chat that others read. */
export function holdsApprovalSecret(text) {
  return /[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}/i.test(text) || /\/2fa\/|2fa-token:/i.test(text);
}

/** The message for a profile's own approval chat: no code, no link. Null when it cannot be made. */
export function sharedChatText(notice, { lang, now = Date.now() }) {
  const t = notice.reply?.texts?.[lang] ?? notice.reply?.texts?.en;
  if (typeof t?.body !== 'string' || typeof t.chat !== 'string' || !notice.reply.code) return null;
  const text = `${t.body}\n${withTimeLeft(t, t.chat, notice, lang, now)}`;
  return holdsApprovalSecret(text) || text.includes(notice.reply.code) ? null : text;
}

function withTimeLeft(t, end, notice, lang, now) {
  const left = Number(notice.reply.expiresAt) - now;
  return t.time && left > 0 ? end.replace(`(${t.time})`, () => `(${timeLeft(left, lang)})`) : end;
}

/** A chat with one person, as far as its key says. The answer itself is checked again when it comes. */
export function isPrivateChatKey(key) {
  if (key.startsWith('whatsapp:')) return !key.includes('@g.us');
  return key.startsWith('telegram:') && !key.startsWith('telegram:-');
}

/** The message in the chat's language, with the swipe line or with the code only, and with the time that is left now. */
export function noticeText(notice, { lang, swipe, now = Date.now() }) {
  const t = notice.reply?.texts?.[lang] ?? notice.reply?.texts?.en;
  if (typeof t?.body !== 'string') return notice.text;
  const end = (swipe && t.swipe) || t.code || '';
  const moved = notice.reply.moved ? movedLine(notice.reply.moved, lang) : '';
  return [t.body, withTimeLeft(t, end, notice, lang, now), moved].filter(Boolean).join('\n');
}

/** Codes and 2FA links of approval messages, as a quote brings them into an agent's turn. */
export function maskApprovalCodes(text) {
  return text
    .replace(/(\/secret\s+(?:approve|deny)\s+)[A-Z2-7]{4}(?:-[A-Z2-7]{4}){3}/g, '$1[hidden]')
    .replace(/(\/2fa\/(?:enroll\/)?|2fa-token:)[0-9a-f]{64}/g, '$1[hidden]');
}

/** { yes, choice } or null. Only the whole message counts: "yes, but ..." is not a yes. */
export function readAnswer(text) {
  const t = String(text ?? '').normalize('NFKC').replace(/\p{Cf}/gu, '').trim().replace(/[.!]+$/, '').trim().toLowerCase();
  if (t === 'no' || t === 'לא') return { yes: false, choice: null };
  const m = /^(?:yes|approved|כן)(?:[ ,]*([0-9]{1,3}))?$/.exec(t);
  return m ? { yes: true, choice: m[1] === undefined ? null : Number(m[1]) } : null;
}

export class SwipeAnswers {
  /** @type {Map<string, any>} message id -> the request it stands for (the parts of one message share it) */
  #byMessage = new Map();
  #now;

  constructor({ now = () => Date.now() } = {}) {
    this.#now = now;
  }

  /** For a message of ours: its language, and `shared` when it is in a profile's own approval chat. Else null. */
  about(id) {
    const req = this.#byMessage.get(String(id));
    return req ? { lang: req.lang, shared: req.shared } : null;
  }

  /** `ids`: one message of the approval chat; the core matched the reply to one of them in that chat. */
  track(ids, reply, lang, { shared = false } = {}) {
    if (!Array.isArray(ids) || ids.length === 0) return;
    const req = {
      lang, shared, code: reply.code ?? null, twoFactor: !reply.code, choices: Number(reply.choices) || 0,
      expiresAt: Number(reply.expiresAt) || 0, subject: reply.texts[lang]?.subject ?? '', sentAt: this.#now(),
      // open -> busy (an answer is on its way) -> used, or back to open. `unsure`: an answer went out and its result is not known.
      state: 'open', unsure: false, messages: new Set(),
    };
    for (const id of ids) this.#byMessage.set(String(id), req);
    for (const [id, r] of this.#byMessage) {
      if (this.#byMessage.size > MAX_TRACKED || this.#now() - r.sentAt > KEEP_MS) this.#byMessage.delete(id);
      else if (this.#now() > r.expiresAt) r.code = null;
    }
  }

  /**
   * The line for the chat; '' when there is nothing to say; null when the message is not one of these. Every
   * reply to one of these ends here and never goes to the agent, where a "yes" could answer something else.
   * The core can call this again for the same message, also at the same time. Never rejects.
   * @param {any} ctx @param {{ isOwner: boolean, decide: (body: any) => Promise<any> }} o
   */
  async answer(ctx, { isOwner, decide }) {
    const req = this.#byMessage.get(String(ctx.messageId));
    if (!req) return null;
    const lines = req.shared ? CHAT_LINES : LINES;
    const t = lines[req.lang] ?? lines.en;
    if (!isOwner) return t.notOwner;
    // The platform delivered an answer again that was taken already.
    const id = ctx.inbound?.id;
    if (id !== undefined && req.messages.has(id)) return '';
    if (req.state === 'used') return t.used;
    if (req.state === 'busy') return t.busy;
    if (this.#now() > req.expiresAt) {
      req.code = null;
      return req.unsure ? t.ended : t.late;
    }
    if (req.twoFactor) return t.twoFactor;
    const a = readAnswer(ctx.text);
    const unclear = req.choices > 1 ? t.unclearPick(req.choices) : t.unclear;
    if (!a) return unclear;
    // A number that this request does not have means another request, or a slip.
    if (a.yes && (req.choices > 1 ? !(a.choice >= 1 && a.choice <= req.choices) : a.choice !== null)) return unclear;
    // Before the first await, so another answer meanwhile does nothing.
    req.state = 'busy';
    if (id !== undefined) req.messages.add(id);
    let res;
    try {
      res = await decide({ code: req.code, decision: a.yes ? 'approve' : 'deny', ...(a.yes && a.choice !== null ? { choice: a.choice } : {}) });
    } catch {
      res = null;
    }
    if (res?.json?.ok) {
      req.state = 'used';
      req.code = null;
      return a.yes ? t.approved(req.subject) : t.denied(req.subject);
    }
    if (!res || res.status >= 500) {
      // The broker may have taken it. A second answer is safe: the code is of this one request, and the broker
      // takes it once (409 after that).
      req.state = 'open';
      req.unsure = true;
      return t.unknown;
    }
    if (res.status === 409) {
      req.state = 'used';
      req.code = null;
      return t.used;
    }
    req.state = 'open';
    // 404: a restarted broker, or a request that is gone. Not asked again: a wrong code counts there.
    if (res.status === 404 || res.status === 410) {
      req.code = null;
      req.expiresAt = 0;
      return req.unsure ? t.ended : t.late;
    }
    return t.refused(String(res.json?.error ?? res.status ?? '?').slice(0, 200));
  }
}

/** The line for an answer that takes long. */
export const slowLine = (lang) => (LINES[lang] ?? LINES.en).slow;
