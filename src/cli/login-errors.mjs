// What to do about each result code of the Linux website login: one plain sentence for the agent.
// The codes are fixed (src/login-browser/request.mjs, src/broker/web-login.mjs); a test checks that none is missing.

const FIELD = (name, what) => `the entry needs the field ${name}, a CSS selector for ${what}. The server admin runs: sudo angelia-secrets-admin field <entry> ${name} '<selector>'`;
const OPEN_ADDRESS = 'Give the address where the login form really is (open the login page, then copy the address bar)';
const ADMIN = 'The server admin has to look at the log: journalctl -u angelia-login-browser';
const AGAIN = 'Nobody is signed in. Try again once';

export const LOGIN_ERRORS = Object.freeze({
  // the request
  bad_request: 'The entry has a value that the login browser does not take (too long, or a selector that is empty or over 300 characters).',
  bad_url: 'The page address is not one that a browser shows.',
  bad_selector: 'A selector field of the vault entry (AngeliaUserSelector and the like) is not a valid CSS selector. The owner has to correct it.',
  user_needed: 'The page asks for a user name, and the vault entry has none. The owner has to add it.',
  code_needed: 'The site asks for a one-time code, and the vault entry has no TOTP (field otp). A code by SMS or e-mail is not supported.',
  code_later: 'The one-time code of this entry went out in the last login, and the next code starts in more than a minute. Wait for it (at most 5 minutes), then run the command again.',
  busy: 'Another login runs, or both open sessions are in use. End one (angelia-secrets close all), or try again in a minute.',
  cancelled: `The login was stopped. ${AGAIN}.`,
  // the browser and the machine
  chrome_unsafe: 'Chrome on this server can be changed by a user that is not root. The server admin has to run the installer again; it says what to do.',
  chrome_start_failed: `Chrome did not start. ${ADMIN}.`,
  sandbox_off: `Chrome's sandbox is off, so no password was used. ${ADMIN}.`,
  browser_closed: `Chrome ended during the login. ${AGAIN}.`,
  timeout: `The login took more than 2 minutes. ${AGAIN}.`,
  internal: `The login browser has an error of its own. ${ADMIN}.`,
  profile_left: `An old browser profile could not be removed. ${ADMIN}.`,
  dns_failed: `The server cannot resolve names. ${ADMIN}.`,
  ip_rules_off: `The network rules of the login browser are off. ${ADMIN}.`,
  limits_off: `The memory limits of the login browser are off. ${ADMIN}.`,
  // the page
  page_load_failed: 'The page did not load. Check the address. An address in a private network is blocked.',
  site_error: 'The site answered with an error page. It can also refuse this browser or this server.',
  wrong_scheme: `The site led to another address before the login. ${OPEN_ADDRESS}.`,
  wrong_host: `The site led to another host before the login. ${OPEN_ADDRESS}.`,
  wrong_port: `The site led to another port before the login. ${OPEN_ADDRESS}.`,
  wrong_path: `The site led to another page before the login. ${OPEN_ADDRESS}.`,
  wrong_page: `The site led to another page before the login. ${OPEN_ADDRESS}.`,
  not_top_frame: 'The login form is in a frame of another page. This is not supported.',
  page_unreadable: `The page changed all the time and could not be read. ${AGAIN}.`,
  login_form_not_found: `No login box was found. ${OPEN_ADDRESS}. If it is the right page: ${FIELD('AngeliaUserSelector', 'the user name box')} (AngeliaPasswordSelector for the password box).`,
  user_target_not_text: `The user name box is not a text box: ${FIELD('AngeliaUserSelector', 'the right box')}.`,
  password_target_not_password: `The password box is not a password box: ${FIELD('AngeliaPasswordSelector', 'the right box')}.`,
  code_target_not_text: `The code box is not a text box: ${FIELD('AngeliaCodeSelector', 'the right box')}.`,
  // the outcome
  user_name_rejected: `The site did not go on after the user name. If the name is right, ${FIELD('AngeliaSubmitSelector', 'the button that sends the form')}.`,
  login_rejected: `The site still shows the login box, so it did not take the user name or the password. Do not try again and again: the site can lock the account. If both are right: ${FIELD('AngeliaSubmitSelector', 'the button that sends the form')}.`,
  code_rejected: 'The site did not take the one-time code. Check the TOTP of the vault entry and the clock of the server. A code by SMS or e-mail is not supported.',
  not_confirmed: 'The element of the field AngeliaSuccessSelector did not show up after the login. No session was kept. The owner has to check the selector.',
  extra_step: `The site asks for a step that only a person can do (a CAPTCHA, "verify it is you", a code by SMS or e-mail, a yes on a phone). No session was kept. If the page was in fact signed in: ${FIELD('AngeliaSuccessSelector', 'something that only a signed-in page has')}.`,
  session_lost: 'The login worked, but the site asked for it again when its page was loaded once more. This site keeps the session only in the open page, and that is not supported.',
  password_exposed: 'The login worked, but the site keeps the password where page scripts can read it. The browser was closed, so that nobody gets it.',
  check_incomplete: `The login worked, but the check that the password is gone could not finish. The browser was closed. ${AGAIN}; if it stays, this site is not supported.`,
  // the broker
  no_login_service: 'The login browser does not run on this server. The server admin runs: sudo deploy/install-broker.sh --login-browser --enable',
  login_service_failed: `The login browser gave no answer that can be used. ${ADMIN}.`,
  totp_unreadable: 'The site asks for a one-time code, and the TOTP of the vault entry has a form that is not supported (otpauth://totp/ with 6 to 10 digits).',
});
