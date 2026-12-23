import { StringDecoder } from 'node:string_decoder';

const MIN_SCRUB_BYTES = 6;

function escapeRegExp(str) {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function addVariant(set, str) {
  if (typeof str === 'string' && str.length >= MIN_SCRUB_BYTES) {
    set.add(str);
  }
}

function addBase64Alignments(b64Set, buf) {
  const len = buf.length;
  for (let offset = 0; offset < 3; offset++) {
    const padded = offset === 0 ? buf : Buffer.concat([Buffer.alloc(offset, 0), buf]);
    const b64 = padded.toString('base64');
    const b64u = padded.toString('base64url');
    const startChar = offset === 0 ? 0 : offset + 1;
    const fullGroupBytes = Math.floor((offset + len) / 3) * 3;
    const endChar = (fullGroupBytes / 3) * 4;
    if (endChar - startChar >= MIN_SCRUB_BYTES) {
      addVariant(b64Set, b64.slice(startChar, endChar));
      addVariant(b64Set, b64u.slice(startChar, endChar));
    }
    if (offset === 0) {
      addVariant(b64Set, b64);
      addVariant(b64Set, b64.replace(/=+$/, ''));
      addVariant(b64Set, b64u);
    }
  }
}

function collectVariantsForString(plainSet, b64Set, raw, buf) {
  addVariant(plainSet, raw);
  addBase64Alignments(b64Set, buf);
  const uriComp = encodeURIComponent(raw);
  addVariant(plainSet, uriComp);
  addVariant(plainSet, uriComp.replace(/%20/g, '+'));
  addVariant(plainSet, new URLSearchParams({ v: raw }).toString().slice(2));
  const jsonEscaped = JSON.stringify(raw).slice(1, -1);
  addVariant(plainSet, jsonEscaped);
  const hex = buf.toString('hex');
  addVariant(plainSet, hex);
  addVariant(plainSet, hex.toUpperCase());
}

export function buildScrubNeedles(secrets) {
  const plainSet = new Set();
  const b64Set = new Set();
  for (const item of secrets ?? []) {
    if (item === undefined || item === null) continue;
    const rawBuf = Buffer.isBuffer(item) ? item : Buffer.from(String(item), 'utf8');
    if (rawBuf.length < MIN_SCRUB_BYTES) continue;
    const rawStr = rawBuf.toString('utf8');
    collectVariantsForString(plainSet, b64Set, rawStr, rawBuf);

    const trimmed = rawStr.trim();
    if (trimmed !== rawStr) {
      const trimmedBuf = Buffer.from(trimmed, 'utf8');
      if (trimmedBuf.length >= MIN_SCRUB_BYTES) {
        collectVariantsForString(plainSet, b64Set, trimmed, trimmedBuf);
      }
    }

    if (rawStr.includes('\n') || rawStr.includes('\r')) {
      for (const rawLine of rawStr.split(/\r?\n/)) {
        const line = rawLine.trim();
        if (!line) continue;
        if (/^-----+(?:BEGIN|END)\b.*-----+$/.test(line)) continue;
        const lineBuf = Buffer.from(line, 'utf8');
        if (lineBuf.length >= MIN_SCRUB_BYTES) {
          collectVariantsForString(plainSet, b64Set, line, lineBuf);
        }
      }
    }
  }
  const sortDesc = (a, b) => b.length - a.length || (a < b ? -1 : a > b ? 1 : 0);
  return {
    plain: Array.from(plainSet).sort(sortDesc),
    b64: Array.from(b64Set).sort(sortDesc),
  };
}

function b64Pattern(needle) {
  return Array.from(needle, (ch) => escapeRegExp(ch)).join('(?:\\r?\\n)?');
}

const MAX_PARTIAL_AUTH_LOOKBACK = 4096;

export class RollingScrubber {
  #regex;
  #carryLen;
  #decoder;
  #pending = '';
  #suppressUntilNewline = false;

  constructor(secrets) {
    const { plain, b64 } = buildScrubNeedles(secrets);
    const parts = [
      '\\b(?:Proxy-)?Authorization:\\s*(?:Basic|Bearer|Digest|Token)\\s+[^\\r\\n]*',
      ...b64.map(b64Pattern),
      ...plain.map(escapeRegExp),
    ];
    this.#regex = new RegExp(parts.join('|'), 'gi');
    const maxPlain = plain.length ? plain[0].length : 0;
    const maxB64 = b64.length ? b64[0].length : 0;
    const maxWrapped = maxB64 * 3;
    this.#carryLen = Math.max(64, maxPlain - 1, maxWrapped - 1);
    this.#decoder = new StringDecoder('utf8');
  }

  #scrubPending(isFinal) {
    if (!this.#pending.length) return '';

    if (this.#suppressUntilNewline) {
      const nlIdx = this.#pending.search(/[\r\n]/);
      if (nlIdx < 0) {
        this.#pending = '';
        return '';
      }
      this.#suppressUntilNewline = false;
      this.#pending = this.#pending.slice(nlIdx);
    }

    this.#regex.lastIndex = 0;
    const outParts = [];
    let lastIndex = 0;
    let replacedLen = 0;
    let earliestDeferredReplacedIdx = Infinity;
    let endedWithAuthHead = false;
    let lastAuthStartInReplaced = -1;

    while (true) {
      const match = this.#regex.exec(this.#pending);
      if (!match) break;
      if (match.index > lastIndex) {
        const prefix = this.#pending.slice(lastIndex, match.index);
        outParts.push(prefix);
        replacedLen += prefix.length;
      }
      const matchText = match[0];
      const authHead = /^((?:Proxy-)?Authorization:\s*(?:Basic|Bearer|Digest|Token)\s+)/i.exec(matchText);
      if (authHead) {
        if (!isFinal && matchText.length > 0 && match.index + matchText.length === this.#pending.length) {
          endedWithAuthHead = true;
          lastAuthStartInReplaced = replacedLen;
        }
        const rep = `${authHead[1]}[REDACTED]`;
        outParts.push(rep);
        replacedLen += rep.length;
      } else if (!isFinal && this.#pending.length - match.index <= this.#carryLen) {
        earliestDeferredReplacedIdx = Math.min(earliestDeferredReplacedIdx, replacedLen);
        outParts.push(matchText);
        replacedLen += matchText.length;
      } else {
        outParts.push('[REDACTED]');
        replacedLen += 10;
      }
      lastIndex = match.index + matchText.length;
      if (matchText.length === 0) {
        this.#regex.lastIndex += 1;
      }
    }

    if (lastIndex < this.#pending.length) {
      outParts.push(this.#pending.slice(lastIndex));
    }
    const replaced = outParts.join('');

    if (isFinal) {
      this.#pending = '';
      return replaced;
    }

    if (endedWithAuthHead && earliestDeferredReplacedIdx === Infinity && lastAuthStartInReplaced >= 0) {
      if (replaced.length - lastAuthStartInReplaced > MAX_PARTIAL_AUTH_LOOKBACK) {
        this.#suppressUntilNewline = true;
        this.#pending = '';
        return replaced;
      }
    }

    let emitCount = Math.max(0, Math.min(replaced.length - this.#carryLen, earliestDeferredReplacedIdx));
    if (endedWithAuthHead && lastAuthStartInReplaced >= 0) {
      emitCount = Math.min(emitCount, lastAuthStartInReplaced);
    }
    const tailOffset = Math.max(0, replaced.length - MAX_PARTIAL_AUTH_LOOKBACK);
    const tailSlice = replaced.slice(tailOffset);
    const authHeaderRe = /\b(?:Proxy-)?Authorization:/gi;
    let lastAuthHeader = null;
    while (true) {
      const m = authHeaderRe.exec(tailSlice);
      if (!m) break;
      lastAuthHeader = m;
    }
    if (lastAuthHeader) {
      const afterColon = tailSlice.slice(lastAuthHeader.index + lastAuthHeader[0].length);
      if (/^\s*(?:(?:Basic|Bearer|Digest|Token)\s*)?$/i.test(afterColon)) {
        emitCount = Math.min(emitCount, tailOffset + lastAuthHeader.index);
      }
    }

    if (emitCount === 0) {
      this.#pending = replaced;
      return '';
    }
    const out = replaced.slice(0, emitCount);
    this.#pending = replaced.slice(emitCount);
    return out;
  }

  push(chunk) {
    const piece = Buffer.isBuffer(chunk) ? this.#decoder.write(chunk) : String(chunk ?? '');
    if (!piece.length) return '';
    this.#pending += piece;
    return this.#scrubPending(false);
  }

  end() {
    const tail = this.#decoder.end();
    this.#pending += tail;
    return this.#scrubPending(true);
  }
}

export function scrubText(text, secrets) {
  const scrubber = new RollingScrubber(secrets);
  return scrubber.push(String(text ?? '')) + scrubber.end();
}
