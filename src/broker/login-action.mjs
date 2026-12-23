// What `builtin: login-browser` in the policy stands for. Data only: web-login.mjs does the login.

import { createHash } from 'node:crypto';
import { LOGIN_MS } from '../login-browser/request.mjs';

export const LOGIN_BUILTIN = 'login-browser';

/** Optional custom fields of an entry -> the service's selectors. They come from the vault only, never from the agent. */
export const SELECTOR_FIELDS = Object.freeze({
  AngeliaUserSelector: 'user',
  AngeliaPasswordSelector: 'password',
  AngeliaCodeSelector: 'code',
  AngeliaSubmitSelector: 'submit',
  AngeliaSuccessSelector: 'success',
});

/**
 * The parts of a policy action that a builtin login fixes. Arguments: <entry> <page address>. The address is
 * also the host argument: the host is read from it. The "script pin" is a constant: the code is the broker's own.
 */
export const LOGIN_ACTION = Object.freeze({
  builtin: LOGIN_BUILTIN,
  script: null,
  sha256: createHash('sha256').update('angelia-secrets builtin login-browser 1').digest('hex'),
  secrets: Object.freeze([
    '$ENTRY#Password', '$ENTRY#UserName?', '$ENTRY#AngeliaAliases?', '$ENTRY#otp?',
    '$ENTRY#TimeOtp-Secret-Base32?', '$ENTRY#TimeOtp-Length?', '$ENTRY#TimeOtp-Period?', '$ENTRY#TimeOtp-Algorithm?',
    ...Object.keys(SELECTOR_FIELDS).map((f) => `$ENTRY#${f}?`),
  ]),
  inject: 'stdin',
  allow_args: Object.freeze(['[^\\x00-\\x1f]{1,2048}']),
  timeout_seconds: LOGIN_MS / 1000 + 30,
  entry_arg: 0,
  host_arg: 1,
  url_arg: 1,
  tab_arg: null,
});
