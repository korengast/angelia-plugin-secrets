#!/usr/bin/python3 -I
"""Pinned action: fill a login (or its TOTP code) from one vault entry into a Chrome tab.

Used by two entry-parametric actions (policy `entry_arg: 0`, `inject: stdin`):

    chrome-login  secrets: ["$ENTRY#UserName?", "$ENTRY#Password", "$ENTRY#URL"]
    chrome-totp   secrets: ["$ENTRY#URL", "$ENTRY#otp?", "$ENTRY#TimeOtp-Secret-Base32?",
                           "$ENTRY#TimeOtp-Length?", "$ENTRY#TimeOtp-Period?", "$ENTRY#TimeOtp-Algorithm?"]

    args: <entry title> <tab id> <host> [<user-ref|-> <password-ref|->]   (login)
          <entry title> <tab id> <host> [<code-ref>]                      (totp)

Login also works for two-step forms: with no refs, a page with a password box and no user
box gets the password only, and a page with no password box gets the user name only. With
refs, "-" skips that field.

<host> is the site host the owner approves; it shows in the approval notice. It must be
the entry URL's host (a leading "www." is ignored) or a subdomain of it (never below a public
or shared-hosting suffix), or one of the exact hosts in the entry's optional custom field
`AngeliaHosts` (comma separated; add "$ENTRY#AngeliaHosts?" to the action's secrets), or a
domain (or its subdomain) that the policy's `host_aliases` gives this entry title (the broker
passes them as "$ENTRY#AngeliaAliases?"; without that ref only the exact hosts fit). The tab's page must be on exactly <host>, port 443.

The page itself: the broker reads the tab's URL, asks the owner about a page that is new for the
entry, and passes the exact URL as "$ENTRY#AngeliaPage?" (policy `tab_arg: 1`). This script fills
only while the tab is on that URL, and refuses to run without it.

This file is self-contained on purpose: it imports only the standard library, runs
/usr/bin/osascript by absolute path, and sends the AppleScript on stdin. No helper outside
the pin sees a value. The tab URL is checked in AppleScript first; then the
exact URL, https, host, port and top-frame checks run inside the page with primitive comparisons only
(no method a page could override), in the same JavaScript call that sets the values, so a redirect between check and fill cannot move a
value to another page. Refs are the ids that a browser tool put on the fields as `data-eo-ref`
(`e<number>`); without refs the page script finds the fields itself. The password goes only
into an <input type=password>. Output is one JSON line with fixed error codes, never a value.

Limit: an agent that can run its own JavaScript in that Chrome tab can read a filled field
back. Each approved login releases that one password to such an agent; a TOTP seed is never
put in the page, only the current code.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import struct
import subprocess
import sys
import time
from urllib.parse import parse_qs, unquote, urlparse

OSASCRIPT = "/usr/bin/osascript"
TAB_RE = re.compile(r"^[0-9]{1,12}$")
REF_RE = re.compile(r"^(?:e[0-9]{1,5}|-)$")
HOST_RE = re.compile(r"^(?=.{1,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$")

PUBLIC_2LD = {
    "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il", "k12.il", "idf.il", "org.uk",
    "co.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz", "co.za", "com.br",
    "co.jp", "com.cn", "com.tr", "co.in", "github.io", "herokuapp.com", "vercel.app",
    "netlify.app", "pages.dev", "workers.dev", "web.app", "firebaseapp.com", "blogspot.com",
    "appspot.com", "azurewebsites.net", "cloudfront.net", "s3.amazonaws.com",
}

# Added by hand to the Public Suffix List: hosts where anybody can get a subdomain, so an entry
# stored on one of them fits only that exact host. Same lists as src/broker/entry-select.mjs (a test compares them).
SHARED_HOSTING = {
    "netlify.com", "bandcamp.com", "zendesk.com", "freshdesk.com", "atlassian.net", "statuspage.io",
    "my.site.com", "my.salesforce.com", "nip.io", "sslip.io", "pythonanywhere.com",
    "wordpress.com", "wpcomstaging.com", "wpengine.com", "wpenginepowered.com", "pantheonsite.io",
    "kinsta.cloud", "tumblr.com", "substack.com", "medium.com", "ghost.io", "bearblog.dev", "hatenablog.com",
    "hatenablog.jp", "livejournal.com", "wixsite.com", "wixstudio.com", "wixstudio.io", "editorx.io",
    "weebly.com", "weeblysite.com", "square.site", "squarespace.com", "webflow.io", "framer.app",
    "framer.website", "framer.ai", "carrd.co", "strikingly.com", "mystrikingly.com", "jimdosite.com",
    "jimdofree.com", "site123.me", "notion.site", "super.site", "softr.app", "bubbleapps.io", "glide.page",
    "durable.co", "myshopify.com", "bigcartel.com", "ecwid.com", "gumroad.com", "itch.io", "neocities.org",
    "surge.sh", "tilda.ws", "gitlab.io", "bitbucket.io", "codeberg.page", "githubusercontent.com",
    "githubpreview.dev", "github.dev", "gitbook.io", "readthedocs.io", "readthedocs.org", "sourceforge.net",
    "sourceforge.io", "codepen.io", "codepen.app", "csb.app", "stackblitz.io", "webcontainer.io",
    "jsfiddle.net", "glitch.me", "repl.co", "replit.app", "replit.dev", "lovable.app", "bolt.host", "v0.app",
    "claude.app", "claudeusercontent.com", "hf.space", "streamlit.app", "gradio.live", "figma.site",
    "canva.site", "sites.google.com", "googleusercontent.com", "withgoogle.com", "translate.goog", "run.app",
    "cloudfunctions.net", "firebaseio.com", "codespot.com", "googlecode.com", "googleapis.com", "cloud.goog",
    "cloudworkstations.dev", "trycloudflare.com", "r2.dev", "cloudflare.net", "cdn.cloudflare.net",
    "vercel.dev", "now.sh", "fly.dev", "onrender.com", "railway.app", "deno.dev", "deno.net",
    "edgecompute.app", "ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "loca.lt",
    "lhr.life", "serveo.net", "devtunnels.ms", "ts.net", "amplifyapp.com", "elasticbeanstalk.com",
    "awsapprunner.com", "lightsail.aws", "on.aws", "awsapps.com", "azurestaticapps.net",
    "azurecontainerapps.io", "azure-api.net", "azureedge.net", "azurefd.net", "cloudapp.net",
    "cloudapp.azure.com", "windows.net", "trafficmanager.net", "sharepoint.com", "ondigitalocean.app",
    "digitaloceanspaces.com", "linodeusercontent.com", "linodeobjects.com", "backblazeb2.com", "herokussl.com",
    "cloudaccess.net", "dreamhosters.com", "altervista.org", "alwaysdata.net", "000webhostapp.com",
    "infinityfreeapp.com", "hostingersite.com", "plesk.page", "duckdns.org", "dynu.net", "dyndns.org",
    "no-ip.org", "ddns.net", "hopto.org", "zapto.org", "sytes.net", "eu.org", "myqnapcloud.com", "synology.me",
    "quickconnect.to", "co.com", "uk.com", "us.com", "eu.com", "de.com", "br.com", "cn.com", "za.com",
    "ru.com", "sa.com", "jpn.com", "mex.com", "gr.com", "com.de", "com.se", "gb.net", "uk.net", "hu.net",
    "jp.net", "se.net", "in.net", "ae.org", "us.org", "me.uk", "ltd.uk", "plc.uk", "nhs.uk", "police.uk",
    "web.id", "my.id", "gen.tr", "web.tr", "info.tr", "idv.tw", "idv.hk",
}
CC_SECOND_LEVEL = {
    "ac", "co", "com", "edu", "go", "gob", "gouv", "gov", "gv", "k12", "mil", "ne", "net", "nom", "or", "org",
    "sch",
}

# scripts/setup-easy-login.mjs puts the text of vendor/public-suffixes.txt here, so the pin covers it.
# Empty or damaged: no entry fits a subdomain, only its exact hosts.
PUBLIC_SUFFIX_DATA = ""


def public_suffix_rules(text: str) -> frozenset[str] | None:
    head, mark, body = text.partition("\n// ===RULES===\n")
    m = re.search(r"^// RULES-SHA256: ([0-9a-f]{64})$", head, re.M)
    if not mark or not body or not m or hashlib.sha256(body.encode()).hexdigest() != m[1]:
        return None
    return frozenset(body.rstrip().split("\n"))


PUBLIC_SUFFIX_RULES = public_suffix_rules(PUBLIC_SUFFIX_DATA)


def out(res: dict) -> None:
    print(json.dumps(res, ensure_ascii=False))
    sys.exit(0 if res.get("ok") else 1)


def norm_host(h: str) -> str:
    h = (h or "").strip().lower().rstrip(".")
    return h[4:] if h.startswith("www.") else h


def safe_domain(h: str) -> bool:
    labels = h.split(".")
    if not h or len(labels) < 2 or any(not part for part in labels):
        return False
    return h not in PUBLIC_2LD


def entry_host(url: str) -> str:
    host, port = entry_url(url)
    return host if port in (None, 443) else ""


def entry_url(url: str) -> tuple[str, int | None]:
    """Host and port of the entry's https address; the host is "" when it cannot be used."""
    u = (url or "").strip()
    if not u:
        return "", None
    if "://" not in u:
        u = "https://" + u
    try:
        p = urlparse(u)
        port = p.port  # a bad port raises, as in the broker's URL parser
    except ValueError:
        return "", None
    # The host from the raw text, as the broker reads it: urlparse drops tabs and takes the last "@".
    m = re.match(r"https://(?:[^@/?#\\]*@)?([^:/?#\\]*)", u, re.I)
    if p.scheme != "https" or not m:
        return "", None
    h = norm_host(m[1])
    return (h if safe_domain(h) else ""), port


def ascii_host(h: str) -> str:
    """The host if it is plain ASCII (punycode for IDN), else ""."""
    # ASCII only (punycode in the vault): Python's IDNA2003 maps some names (straße) to
    # another domain than Chrome does.
    a = (h or "").lower()
    return a if a.isascii() and HOST_RE.match(a) else ""


def allowed_hosts(url: str, extra: str) -> set[str]:
    """The entry's own exact hosts: its URL host, plus AngeliaHosts."""
    hosts = set()
    d = ascii_host(entry_host(url))
    if d:
        hosts.add(d)
    for item in (extra or "").split(","):
        h = ascii_host(norm_host(item))
        if h and safe_domain(h):
            hosts.add(h)
    return hosts


def is_shared_suffix(h: str) -> bool:
    rules = PUBLIC_SUFFIX_RULES
    if rules is None:
        return True
    parent = h.partition(".")[2]
    if "!" + h not in rules and (not parent or h in rules or "*." + parent in rules):
        return True
    if h in PUBLIC_2LD or h in SHARED_HOSTING or h == "amazonaws.com" or h.endswith(".amazonaws.com"):
        return True
    labels = h.split(".")
    return len(labels) == 2 and len(labels[1]) == 2 and labels[0] in CC_SECOND_LEVEL


def is_subdomain_of(host: str, domain: str) -> bool:
    """A subdomain with a dot boundary, and no public or shared suffix from `host` up to `domain`."""
    if not safe_domain(domain) or not host.endswith("." + domain):
        return False
    if re.search(r"(^|\.)[0-9]+$", domain):  # an IP address has no subdomains
        return False
    p = host
    while len(p) >= len(domain):
        if is_shared_suffix(p):
            return False
        if p == domain:
            return True
        p = p.partition(".")[2]
    return False


def page_ok(page: str, host: str) -> bool:
    """The broker's page URL: plain ASCII, https, on exactly this host (or its www), port 443."""
    return bool(re.fullmatch(r"[\x21-\x7e]+", page)) and page.startswith((f"https://{host}/", f"https://www.{host}/"))


def alias_domains(raw: str) -> list[str]:
    hosts = [ascii_host(norm_host(item)) for item in (raw or "").split(",")]
    return [h for h in hosts if h and safe_domain(h)]


def host_allowed(host: str, url: str, extra: str, aliases: str) -> bool:
    """The entry's own hosts, its site's subdomains, and the policy's alias domains with theirs."""
    site = ascii_host(entry_host(url))
    domains = alias_domains(aliases)
    return (host in allowed_hosts(url, extra) or host in domains
            or any(is_subdomain_of(host, d) for d in [site, *domains] if d))


OTP_PARAMS = {"secret", "issuer", "algorithm", "digits", "period"}
ALGOS = {"sha1": "sha1", "sha256": "sha256", "sha512": "sha512",
         "hmac-sha-1": "sha1", "hmac-sha-256": "sha256", "hmac-sha-512": "sha512"}


def hotp(secret: str, digits: int, period: int, algo: str) -> str | None:
    secret = secret.replace(" ", "").upper()
    if not secret or algo not in ("sha1", "sha256", "sha512") or not 6 <= digits <= 10 or not 1 <= period <= 300:
        return None
    try:
        key = base64.b32decode(secret + "=" * (-len(secret) % 8))
    except (ValueError, TypeError):
        return None
    mac = hmac.new(key, struct.pack(">Q", int(time.time()) // period), getattr(hashlib, algo)).digest()
    o = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[o:o + 4])[0] & 0x7FFFFFFF) % (10 ** digits)
    return str(code).zfill(digits)


def totp_now(otp: str) -> str | None:
    """Only an otpauth://totp/ URI with known parameters; anything else is refused, never guessed."""
    s = (otp or "").strip()
    if not s.startswith("otpauth://totp/"):
        return None
    try:
        q = parse_qs(urlparse(s).query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    if set(q) - OTP_PARAMS or any(len(v) != 1 for v in q.values()):
        return None
    try:
        digits = int(q.get("digits", ["6"])[0])
        period = int(q.get("period", ["30"])[0])
    except ValueError:
        return None
    algo = ALGOS.get(q.get("algorithm", ["SHA1"])[0].lower())
    return hotp(unquote(q.get("secret", [""])[0]), digits, period, algo or "")


def keepass_totp_now(vals: dict) -> str | None:
    """KeePass 2 TimeOtp-* fields; the settings must have been requested so they are honored."""
    keys = ("$ENTRY#TimeOtp-Length?", "$ENTRY#TimeOtp-Period?", "$ENTRY#TimeOtp-Algorithm?")
    if not all(k in vals for k in keys):
        return None
    try:
        digits = int(vals[keys[0]] or "6")
        period = int(vals[keys[1]] or "30")
    except ValueError:
        return None
    algo = ALGOS.get((vals[keys[2]] or "HMAC-SHA-1").lower())
    return hotp(vals.get("$ENTRY#TimeOtp-Secret-Base32?", ""), digits, period, algo or "")


# One page script for both modes. Everything it gets is a JSON literal; the result is JSON
# with fixed codes only.
PAGE_JS = r"""
(() => {
  'use strict';
  // Strict mode: a page hook (Error.prepareStackTrace, .caller) cannot reach this function or
  // its source. Before the checks pass, failures return string literals and nothing the page
  // can override is called.
  const A = __ARGS__;
  // Primitive comparisons only: location and window.top are unforgeable, `===` cannot be
  // overridden, and no String or Object method runs before these checks pass.
  const H = location.hostname;
  if (window.top !== window) return '{"ok":false,"error":"not_top_frame"}';
  if (location.protocol !== 'https:') return '{"ok":false,"error":"not_https"}';
  if (location.port !== '') return '{"ok":false,"error":"wrong_port"}';
  if (H !== A.host && H !== A.wwwHost) return '{"ok":false,"error":"wrong_host"}';
  // The exact page the owner approved (location.href is unforgeable too).
  if (location.href !== A.page) return '{"ok":false,"error":"wrong_page"}';
  const r = (o) => JSON.stringify(o);
  const all = (root, sel, acc) => {
    root.querySelectorAll(sel).forEach((e) => acc.push(e));
    root.querySelectorAll('*').forEach((e) => { if (e.shadowRoot) all(e.shadowRoot, sel, acc); });
    return acc;
  };
  const visible = (e) => { if (!e.getClientRects().length) return false; const s = getComputedStyle(e); return s.visibility !== 'hidden' && s.display !== 'none'; };
  const byRef = (ref) => all(document, 'input[data-eo-ref="' + ref + '"]', [])[0] || null;
  const typ = (e) => (e.getAttribute('type') || 'text').toLowerCase();
  const TEXTY = ['text', 'email', 'tel', 'number', ''];
  const inputs = () => all(document, 'input', []).filter((e) => visible(e) && !e.disabled && !e.readOnly);
  const set = (e, v) => {
    if (e.focus) e.focus();
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value').set.call(e, v);
    e.dispatchEvent(new InputEvent('input', {bubbles: true, composed: true, inputType: 'insertText'}));
    e.dispatchEvent(new Event('change', {bubbles: true, composed: true}));
    if (e.blur) e.dispatchEvent(new FocusEvent('blur', {bubbles: false}));
  };
  if (A.mode === 'login') {
    let u = null, p = null;
    if (A.refs) {
      if (A.pwRef !== '-') { p = byRef(A.pwRef); if (!p) return r({ok: false, error: 'unknown_ref'}); }
      if (A.userRef !== '-') { u = byRef(A.userRef); if (!u) return r({ok: false, error: 'unknown_ref'}); }
      if (!p && !u) return r({ok: false, error: 'bad_ref'});
    } else {
      const list = inputs();
      const i = list.findIndex((e) => typ(e) === 'password');
      if (i >= 0) {
        p = list[i];
        for (let j = i - 1; j >= 0; j--) { if (TEXTY.includes(typ(list[j]))) { u = list[j]; break; } }
      } else {
        // Identifier-only step: a box marked for the user name, else the only text box.
        const texty = list.filter((e) => TEXTY.includes(typ(e)));
        u = texty.find((e) => /username|email/.test(e.getAttribute('autocomplete') || '')) ||
          texty.find((e) => typ(e) === 'email') || (texty.length === 1 ? texty[0] : null);
        if (!u) return r({ok: false, error: 'login_form_not_found'});
      }
    }
    if (p && typ(p) !== 'password') return r({ok: false, error: 'password_target_not_password'});
    if (u && !TEXTY.includes(typ(u))) return r({ok: false, error: 'user_target_not_text'});
    let step = '';
    if (u && A.user) { set(u, A.user); step = 'identifier'; }
    if (p) { set(p, A.password); step = step ? 'both' : 'password'; }
    if (!step) return r({ok: false, error: 'entry_has_no_username'});
    return r({ok: true, step});
  }
  let c = null;
  if (A.codeRef) {
    c = byRef(A.codeRef);
    if (!c) return r({ok: false, error: 'unknown_ref'});
  } else {
    const list = inputs().filter((e) => TEXTY.includes(typ(e)));
    c = list.find((e) => (e.getAttribute('autocomplete') || '').includes('one-time-code'))
      || list.find((e) => /^(numeric|decimal)$/.test(e.getAttribute('inputmode') || ''))
      || list.find((e) => { const m = Number(e.getAttribute('maxlength')); return m >= 6 && m <= 10; })
      || (list.length === 1 ? list[0] : null);
    if (!c) return r({ok: false, error: 'code_box_not_found'});
  }
  if (!TEXTY.includes(typ(c))) return r({ok: false, error: 'code_target_not_text'});
  set(c, A.code);
  return r({ok: true});
})()
"""


def as_str(value: str) -> str:
    """An AppleScript string literal (ASCII-only source)."""
    v = value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n").replace("\r", "\\r").replace("\t", "\\t")
    return f'"{v}"'


def run_page_js(tab: str, page: str, payload: dict) -> dict:
    # ensure_ascii keeps the AppleScript source ASCII; JSON is a valid JS literal.
    js = PAGE_JS.replace("__ARGS__", json.dumps(payload, ensure_ascii=True))
    script = (
        'tell application id "com.google.Chrome"\n'
        "  repeat with w in windows\n"
        "    repeat with t in tabs of w\n"
        # Chrome's AppleScript tab id is text, not a number: compare as text.
        f"      if ((id of t) as text) = \"{int(tab)}\" then\n"
        f"        set u to URL of t\n"
        # AppleScript ignores case unless told otherwise.
        "        considering case\n"
        f"          if u is not {as_str(page)} then return \"__WRONG_PAGE__\"\n"
        "        end considering\n"
        f"        return execute t javascript {as_str(js)}\n"
        "      end if\n"
        "    end repeat\n"
        "  end repeat\n"
        '  return "__NOT_FOUND__"\n'
        "end tell\n"
    )
    try:
        proc = subprocess.run([OSASCRIPT, "-"], input=script, capture_output=True, text=True, timeout=30,
                              env={"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"})
    except (OSError, subprocess.TimeoutExpired):
        return {"ok": False, "error": "chrome_unreachable"}
    del js, script
    if proc.returncode != 0:
        return {"ok": False, "error": "chrome_script_failed"}
    res = proc.stdout.strip()
    if res == "__NOT_FOUND__":
        return {"ok": False, "error": "tab_not_found"}
    if res == "__WRONG_PAGE__":
        return {"ok": False, "error": "wrong_page"}
    try:
        data = json.loads(res)
    except ValueError:
        return {"ok": False, "error": "chrome_bad_result"}
    if not isinstance(data, dict):
        return {"ok": False, "error": "chrome_bad_result"}
    # Pass on only known keys, so nothing from the page reaches stdout but a code and a host.
    clean = {"ok": data.get("ok") is True}
    if isinstance(data.get("error"), str) and re.fullmatch(r"[a-z_]{1,40}", data["error"]):
        clean["error"] = data["error"]
    if clean["ok"] and data.get("step") in ("both", "password", "identifier"):
        clean["step"] = data["step"]
    if not clean["ok"] and "error" not in clean:
        clean["error"] = "fill_failed"
    return clean


def main() -> None:
    args = sys.argv[1:]
    try:
        vals = json.loads(sys.stdin.readline() or "{}")
    except ValueError:
        out({"ok": False, "error": "bad_secret_payload"})
    if not isinstance(vals, dict) or not all(isinstance(v, str) for v in vals.values()):
        out({"ok": False, "error": "bad_secret_payload"})
    login = "$ENTRY#Password" in vals
    if len(args) not in ((3, 5) if login else (3, 4)):
        out({"ok": False, "error": "bad_arg_count"})
    tab, host = args[1], norm_host(args[2])
    refs = args[3:]
    if not TAB_RE.match(tab):
        out({"ok": False, "error": "bad_tab_id"})
    if not HOST_RE.match(host):
        out({"ok": False, "error": "bad_host"})
    if any(not REF_RE.match(x) for x in refs):
        out({"ok": False, "error": "bad_ref"})
    url, aliases = vals.get("$ENTRY#URL", ""), vals.get("$ENTRY#AngeliaAliases?", "")
    other_port = entry_url(url)[1] not in (None, 443)
    if not entry_host(url) and not alias_domains(aliases):
        out({"ok": False, "error": "entry_port_not_supported" if other_port else "entry_has_no_https_url"})
    extra = vals.get("$ENTRY#AngeliaHosts?", "")
    # The broker allows the aliases ref only with host_arg. Without it the broker never saw the
    # page host, so only the entry's own exact hosts fit.
    broker_checked_host = "$ENTRY#AngeliaAliases?" in vals
    if not (host_allowed(host, url, extra, aliases) if broker_checked_host else host in allowed_hosts(url, extra)):
        out({"ok": False, "error": "entry_port_not_supported" if other_port else "host_not_allowed_for_entry"})
    www_host = "www." + host
    page = vals.get("$ENTRY#AngeliaPage?", "")

    if login:
        password = vals.get("$ENTRY#Password", "")
        if not password:
            out({"ok": False, "error": "entry_has_no_password"})
        payload = {"mode": "login", "page": page, "host": host, "wwwHost": www_host, "user": vals.get("$ENTRY#UserName?", ""), "password": password,
                   "refs": bool(refs), "userRef": refs[0] if refs else None, "pwRef": refs[1] if refs else None}
    else:
        otp = vals.get("$ENTRY#otp?", "")
        if not otp and not vals.get("$ENTRY#TimeOtp-Secret-Base32?", ""):
            out({"ok": False, "error": "entry_has_no_totp"})
        code = totp_now(otp) if otp else keepass_totp_now(vals)
        if not code:
            out({"ok": False, "error": "totp_unreadable"})
        payload = {"mode": "totp", "page": page, "host": host, "wwwHost": www_host, "code": code, "codeRef": refs[0] if refs else None}
    if not page_ok(page, host):
        out({"ok": False, "error": "page_not_checked_by_broker"})
    res = run_page_js(tab, page, payload)
    payload.clear()
    vals.clear()
    if not res["ok"]:
        out(res)
    # Only {"ok": true} (and the fixed login step): entry fields are scrub needles, so echoing the host or title could be
    # redacted, and the agent already knows both.
    out({"ok": True, **({"step": res["step"]} if "step" in res else {})})


if __name__ == "__main__":
    main()
