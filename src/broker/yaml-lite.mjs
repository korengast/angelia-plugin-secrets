const FORBIDDEN_KEYS = new Set(['__proto__', 'constructor', 'prototype']);
const MAX_YAML_BYTES = 256 * 1024;
const MAX_DEPTH = 16;

function safeSet(obj, key, value) {
  if (typeof key !== 'string' || !key.length) {
    throw new Error('YAML mapping key must be a non-empty string');
  }
  if (FORBIDDEN_KEYS.has(key)) {
    throw new Error(`forbidden YAML key: ${key}`);
  }
  if (Object.hasOwn(obj, key)) {
    throw new Error(`duplicate YAML key: ${key}`);
  }
  Object.defineProperty(obj, key, {
    value,
    enumerable: true,
    writable: true,
    configurable: true,
  });
}

// A quote opens a quoted scalar only where a scalar starts: at the start of the
// text, after "[", "{" or ",", or after a space that follows ":" or "-".
// Elsewhere (for example "note: don't") it is a plain character.
function quoteOpens(text, i) {
  let j = i - 1;
  while (j >= 0 && text[j] === ' ') j--;
  if (j < 0) return true;
  const prev = text[j];
  if (prev === '[' || prev === '{' || prev === ',') return true;
  return j < i - 1 && (prev === ':' || prev === '-');
}

function stripComment(raw) {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < raw.length; i++) {
    const ch = raw[i];
    if (inSingle) {
      if (ch === "'") {
        if (raw[i + 1] === "'") i++;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if ((ch === "'" || ch === '"') && quoteOpens(raw, i)) {
      if (ch === "'") inSingle = true;
      else inDouble = true;
      continue;
    }
    if (ch === '#' && (i === 0 || /\s/.test(raw[i - 1]))) {
      return raw.slice(0, i).trimEnd();
    }
  }
  if (inSingle || inDouble) {
    throw new Error('unterminated quoted string in YAML');
  }
  return raw.trimEnd();
}

function unquoteDouble(str) {
  let out = '';
  for (let i = 1; i < str.length - 1; i++) {
    const ch = str[i];
    if (ch !== '\\') {
      out += ch;
      continue;
    }
    i++;
    if (i >= str.length - 1) throw new Error('trailing backslash in double-quoted YAML string');
    const esc = str[i];
    switch (esc) {
      case '\\': out += '\\'; break;
      case '"': out += '"'; break;
      case '/': out += '/'; break;
      case '0': out += '\0'; break;
      case 'b': out += '\b'; break;
      case 'f': out += '\f'; break;
      case 'n': out += '\n'; break;
      case 'r': out += '\r'; break;
      case 't': out += '\t'; break;
      case 'u': {
        const hex = str.slice(i + 1, i + 5);
        if (!/^[0-9a-fA-F]{4}$/.test(hex)) {
          throw new Error(`invalid \\u escape in YAML string: \\u${hex}`);
        }
        out += String.fromCharCode(Number.parseInt(hex, 16));
        i += 4;
        break;
      }
      default:
        throw new Error(`unsupported escape sequence \\${esc} in double-quoted YAML string`);
    }
  }
  return out;
}

function unquoteSingle(str) {
  return str.slice(1, -1).replace(/''/g, "'");
}

function checkUnsupportedConstructs(trimmed) {
  if (!trimmed.length) return;
  const first = trimmed[0];
  if (first === '&' || first === '*' || first === '!') {
    throw new Error(`unsupported YAML construct starting with "${first}"`);
  }
}

function splitFlowItems(inner, openChar, closeChar) {
  const items = [];
  let start = 0;
  let depth = 0;
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < inner.length; i++) {
    const ch = inner[i];
    if (inSingle) {
      if (ch === "'") {
        if (inner[i + 1] === "'") i++;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'" && quoteOpens(inner, i)) inSingle = true;
    else if (ch === '"' && quoteOpens(inner, i)) inDouble = true;
    else if (ch === '[' || ch === '{') depth++;
    else if (ch === ']' || ch === '}') {
      depth--;
      if (depth < 0) throw new Error(`unexpected "${ch}" in flow collection`);
    } else if (ch === ',' && depth === 0) {
      const part = inner.slice(start, i).trim();
      if (!part.length) throw new Error(`empty element in ${openChar}...${closeChar}`);
      items.push(part);
      start = i + 1;
    }
  }
  if (inSingle || inDouble || depth !== 0) {
    throw new Error(`unclosed ${openChar}...${closeChar} in YAML`);
  }
  const tail = inner.slice(start).trim();
  if (tail.length) items.push(tail);
  return items;
}

function splitMappingLine(text) {
  let inSingle = false;
  let inDouble = false;
  let flowDepth = 0;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inSingle) {
      if (ch === "'") {
        if (text[i + 1] === "'") i++;
        else inSingle = false;
      }
      continue;
    }
    if (inDouble) {
      if (ch === '\\') {
        i++;
        continue;
      }
      if (ch === '"') inDouble = false;
      continue;
    }
    if (ch === "'" && quoteOpens(text, i)) inSingle = true;
    else if (ch === '"' && quoteOpens(text, i)) inDouble = true;
    else if (ch === '[' || ch === '{') flowDepth++;
    else if (ch === ']' || ch === '}') flowDepth--;
    else if (ch === ':' && flowDepth === 0) {
      const next = text[i + 1];
      if (next === undefined || next === ' ') {
        const rawKey = text.slice(0, i).trim();
        const rest = next === undefined ? '' : text.slice(i + 2).trim();
        return { rawKey, rest };
      }
    }
  }
  return null;
}

function parseScalar(raw, depth = 0) {
  if (depth > MAX_DEPTH) throw new Error('YAML nesting depth exceeded');
  const s = raw.trim();
  if (s === '') return null;
  checkUnsupportedConstructs(s);

  if (s.startsWith('"') && s.endsWith('"') && s.length >= 2) {
    return unquoteDouble(s);
  }
  if (s.startsWith("'") && s.endsWith("'") && s.length >= 2) {
    return unquoteSingle(s);
  }
  const first = s[0];
  const closer = { '[': ']', '{': '}', '"': '"', "'": "'" }[first];
  if (closer && (s.length < 2 || !s.endsWith(closer))) {
    throw new Error(`text after a quoted or flow value is not supported: ${s}`);
  }
  if (s.startsWith('[') && s.endsWith(']')) {
    const inner = s.slice(1, -1).trim();
    if (!inner.length) return [];
    return splitFlowItems(inner, '[', ']').map((item) => parseScalar(item, depth + 1));
  }
  if (s.startsWith('{') && s.endsWith('}')) {
    const inner = s.slice(1, -1).trim();
    if (!inner.length) return {};
    const out = {};
    for (const entry of splitFlowItems(inner, '{', '}')) {
      const split = splitMappingLine(entry);
      if (!split) throw new Error(`invalid flow mapping entry: ${entry}`);
      const key = decodeKey(split.rawKey);
      safeSet(out, key, parseScalar(split.rest, depth + 1));
    }
    return out;
  }

  if (s === 'true') return true;
  if (s === 'false') return false;
  if (s === 'null' || s === '~') return null;

  if (/^0o[0-7]+$/.test(s)) {
    return Number.parseInt(s.slice(2), 8);
  }
  if (/^-?0[0-9]+$/.test(s)) {
    throw new Error(`ambiguous leading-zero integer "${s}"; use 0o... for octal or quote as string`);
  }
  if (/^-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$/.test(s)) {
    const num = Number(s);
    if (!Number.isFinite(num)) throw new Error(`non-finite number: ${s}`);
    return num;
  }
  if (s === '|' || s === '>' || s === '|-' || s === '>-') {
    throw new Error(`unsupported block scalar "${s}" in YAML`);
  }
  return s;
}

function decodeKey(rawKey) {
  if (!rawKey.length) throw new Error('empty YAML mapping key');
  if (rawKey === '<<') throw new Error('unsupported YAML merge key "<<"');
  if (rawKey.startsWith('"') && rawKey.endsWith('"') && rawKey.length >= 2) {
    return unquoteDouble(rawKey);
  }
  if (rawKey.startsWith("'") && rawKey.endsWith("'") && rawKey.length >= 2) {
    return unquoteSingle(rawKey);
  }
  checkUnsupportedConstructs(rawKey);
  return rawKey;
}

function isDashItem(text) {
  return text === '-' || text.startsWith('- ');
}

export function parseYamlLite(rawText) {
  if (typeof rawText !== 'string') throw new Error('YAML input must be a string');
  if (Buffer.byteLength(rawText, 'utf8') > MAX_YAML_BYTES) {
    throw new Error(`YAML input exceeds ${MAX_YAML_BYTES} bytes`);
  }
  const normalized = rawText.replace(/\r\n?/g, '\n');
  const rawLines = normalized.split('\n');
  const tokens = [];

  for (let i = 0; i < rawLines.length; i++) {
    const lineNo = i + 1;
    const rawLine = rawLines[i];
    const matchIndent = /^([ \t]*)/.exec(rawLine);
    const leading = matchIndent ? matchIndent[1] : '';
    if (leading.includes('\t')) {
      throw new Error(`tabs are not allowed for YAML indentation (line ${lineNo})`);
    }
    const indent = leading.length;
    const cleaned = stripComment(rawLine.slice(indent));
    if (!cleaned.trim().length) continue;

    if (cleaned === '---') {
      if (tokens.length > 0) throw new Error(`multi-document YAML is not supported (line ${lineNo})`);
      continue;
    }
    if (cleaned === '...') {
      throw new Error(`YAML document end marker "..." is unsupported (line ${lineNo})`);
    }
    tokens.push({ indent, text: cleaned.trim(), lineNo });
  }

  if (tokens.length === 0) return {};

  let idx = 0;

  function parseBlock(minIndent, depth) {
    if (depth > MAX_DEPTH) throw new Error('YAML nesting depth exceeded');
    if (idx >= tokens.length) return {};
    const first = tokens[idx];
    if (first.indent < minIndent) return {};
    if (first.text === '-' || first.text.startsWith('- ')) {
      return parseSequence(first.indent, depth);
    }
    return parseMapping(first.indent, depth);
  }

  function parseSequence(seqIndent, depth) {
    if (depth > MAX_DEPTH) throw new Error('YAML nesting depth exceeded');
    const arr = [];
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < seqIndent) break;
      if (tok.indent > seqIndent) {
        throw new Error(`unexpected indentation in YAML sequence (line ${tok.lineNo})`);
      }
      if (tok.text !== '-' && !tok.text.startsWith('- ')) break;

      const afterDash = tok.text === '-' ? '' : tok.text.slice(2).trim();
      if (isDashItem(afterDash)) {
        throw new Error(`nested inline sequence "- -" is not supported (line ${tok.lineNo})`);
      }
      idx++;
      if (!afterDash.length) {
        if (idx < tokens.length && tokens[idx].indent > seqIndent) {
          arr.push(parseBlock(tokens[idx].indent, depth + 1));
        } else {
          arr.push(null);
        }
        continue;
      }

      const inlineMap = splitMappingLine(afterDash);
      if (inlineMap) {
        const obj = {};
        const itemIndent = seqIndent + 2;
        const k = decodeKey(inlineMap.rawKey);
        if (inlineMap.rest.length) {
          safeSet(obj, k, parseScalar(inlineMap.rest, depth + 1));
        } else if (idx < tokens.length && tokens[idx].indent > itemIndent) {
          safeSet(obj, k, parseBlock(tokens[idx].indent, depth + 1));
        } else if (idx < tokens.length && tokens[idx].indent === itemIndent && isDashItem(tokens[idx].text)) {
          // "- key:" followed by " - item" lines at the key's indent.
          safeSet(obj, k, parseSequence(itemIndent, depth + 1));
        } else {
          safeSet(obj, k, null);
        }
        if (idx < tokens.length && tokens[idx].indent === itemIndent && tokens[idx].text !== '-' && !tokens[idx].text.startsWith('- ')) {
          const more = parseMapping(itemIndent, depth + 1);
          for (const mk of Object.keys(more)) {
            safeSet(obj, mk, more[mk]);
          }
        }
        arr.push(obj);
        continue;
      }

      arr.push(parseScalar(afterDash, depth + 1));
    }
    return arr;
  }

  function parseMapping(mapIndent, depth) {
    if (depth > MAX_DEPTH) throw new Error('YAML nesting depth exceeded');
    const obj = {};
    while (idx < tokens.length) {
      const tok = tokens[idx];
      if (tok.indent < mapIndent) break;
      if (tok.indent > mapIndent) {
        throw new Error(`unexpected indentation in YAML mapping (line ${tok.lineNo})`);
      }
      if (tok.text === '-' || tok.text.startsWith('- ')) break;

      const split = splitMappingLine(tok.text);
      if (!split) {
        throw new Error(`invalid YAML mapping line ${tok.lineNo}: ${tok.text}`);
      }
      const key = decodeKey(split.rawKey);
      idx++;
      if (split.rest.length) {
        safeSet(obj, key, parseScalar(split.rest, depth + 1));
      } else if (idx < tokens.length && tokens[idx].indent > mapIndent) {
        safeSet(obj, key, parseBlock(tokens[idx].indent, depth + 1));
      } else if (idx < tokens.length && tokens[idx].indent === mapIndent && isDashItem(tokens[idx].text)) {
        // "key:" followed by "- item" lines at the same indent as the key.
        safeSet(obj, key, parseSequence(mapIndent, depth + 1));
      } else {
        safeSet(obj, key, null);
      }
    }
    return obj;
  }

  const root = parseBlock(0, 0);
  if (idx < tokens.length) {
    throw new Error(`unexpected trailing YAML content at line ${tokens[idx].lineNo}`);
  }
  return root;
}
