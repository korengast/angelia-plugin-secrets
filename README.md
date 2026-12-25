# angelia-plugin-secrets

Secrets broker and plugin for Angelia.

**To set it up, one command asks a few questions and does the rest: [docs/setup.md](docs/setup.md)** (macOS and Ubuntu). The rest of this file is reference.

## Prerequisites

- **Node.js `>=24.7.0`** (`type: "module"`, zero runtime npm dependencies: `"dependencies": {}`).
- **Python 3 (`python3`)** for Unix socket peer identity (`SO_PEERCRED` + `SO_PEERPIDFD` on Linux, which needs **Linux 6.5 or later**) on daemon-only routes, and for the daemon's check of its own turn-origin listener.
- **`setpriv`** (`/usr/bin/setpriv` or `/bin/setpriv`) on Linux so action runners strip all inheritable/ambient/bounding capabilities and set `NoNewPrivs=1` (and drop to the runner UID/GID when configured).
- **systemd** on Linux (`daemon_systemd_unit`, `LISTEN_FDS` / `LISTEN_FDNAMES`) when running separate-user broker mode. The separate-user broker is Linux only; macOS runs Mode A (`mode: "local"`). OS service units and installers: see [Installing](#installing).
- **Optional transports / login CLIs:** `tailscale` (`tailscale serve` for HTTPS tailnet drops and `ask-2fa`), `cloudflared` (`cloudflared tunnel --url` for ephemeral quick tunnels — disallowed for `unlock`, `auto-unlock`, `ask-2fa` and the login form), `tmux` (for daemon-side `/secret once claude-login`), and `gh` (for daemon-side `/secret once gh-login`).

## Components

- `angelia-secrets-broker` (`bin/angelia-secrets-broker.mjs`): Root/dedicated-user daemon owning the vault, `policy.yaml`, approval engine, WebAuthn/TOTP `ask-2fa` HTTP server, audit log, and action execution.
- `angelia-login-browser` (`bin/angelia-login-browser.mjs`, Linux, optional): signs in to websites in a clean Chrome under its own user, and gives the agent the signed-in browser through a filter. The action `web-login` starts a login; see [Login browser on Linux](#login-browser-on-linux). To set it up, follow the [guide](docs/linux-guide.md).
- `angelia-secrets` (`bin/angelia-secrets.mjs`): Agent CLI for vault logins (`login`, `totp`, `match`; on Linux also `sessions` and `close`) over `angelia call`; see [One-command logins](#one-command-logins-approval-levels-policy-from-the-chat).
- `angelia-secrets-admin` (`bin/angelia-secrets-admin.mjs`): Admin CLI over `admin.sock` (`--socket <path>` or `ANGELIA_SECRETS_ADMIN_SOCKET`). Commands:
  - `status`, `list`, `lock`, `sync`, `rebootstrap [--offline --policy <path> --state-dir <dir> [--workspace-dir <dir>] [--no-policy-root-check]]`, `reload-policy`, `notices [--drain]`
  - `set <name> [--notes <text>] [--stdin]`, `field <entry> <field> <value>` (a login field of an entry, see [Login browser on Linux](#login-browser-on-linux)), `delete <name>`, `unlock [--create] [--stdin]` (a vault file that is missing is an error; only `--create` makes a new, empty vault)
  - `drop set <name> [--via <localhost|tailscale|cloudflared>] [--ttl <sec>]`, `drop unlock [--via <localhost|tailscale>]`, `drop once <action> [--secret-name <name>] [--via <...>] [-- <args...>]`, `drop list`, `drop cancel <id|all>`
  - `export-env <target>`, `export-angelia-env --dest <path> --keys <k1,k2> [--owner <user>]`
  - `2fa status`, `2fa enroll-totp [--label <label>] [--stdin]`, `2fa enroll-passkey [--label <label>] [--origin <url>] [--rp-id <host>]` (waits for the new passkey, and asks you in the terminal to confirm its id), `2fa reset-lockout`
  - `audit [--limit <n>]`, `audit-prune [--keep <n>] [--offline --local-dir <dir>]` (defaults to `--keep 4`; sequence numbers persist monotonically across prunes; offline commands must run stopped and as the state-dir owner)
  Secret input is read only via `--stdin` or interactive `/dev/tty` prompts (argv secret flags are rejected).
- `src/plugin/index.mjs`: Angelia host plugin wiring `/secret` (`status|list [prefix]|set [login]|once|unlock|sync|approve|deny|lock|delete|cancel|policy|pages`), `/plugins/secrets/*` routes, daemon-side `claude-login` / `gh-login` consumers (`src/plugin/claude-login.mjs`), sync status snapshots, config checks, runtime Mode A (`mode: "local"`) enforcement, and out-of-band notice delivery. Plugin config keys (`plugins.secrets.config`): `mode` (`"broker"` | `"local"`), `agent_socket`, `socket_timeout_ms`, `approval_chat`, `owners`, `broker_group`, `agent_group`, `runner_group`, `policy_path`, `local_dir`, `unlock`, `claude_login_tmux_target`, `tmux_socket`, `tmux_bin`, `tmux_bracketed_paste`, `tmux_send_enter`, `skip_tmux_pane_precheck`, `gh_git_protocol`, `gh_bin`.
  - **H8 URL & transport guardrails:** Ephemeral web-drop URLs carry the ephemeral ECDH public key and submit token only in the `#fragment` (browser WebCrypto P-256 ECDH + HKDF-SHA256 + AES-256-GCM + HMAC proof, `GET`-safe against link previewers, a wrong proof only makes the next wrong one wait, and 5 failures of somebody who holds the whole link end it, `72 KiB` HTTP envelope cap accommodating `48 KiB` base64url ciphertext + JSON overhead), are returned strictly via owner DM `ctx.reply` (never `notify()` or agent `request`), and `unlock` / `ask-2fa` / the login form are blocked over `cloudflared`. **A drop over `cloudflared` is not end-to-end encrypted against Cloudflare:** Cloudflare ends the TLS and passes on the page that encrypts, so it could change that page and read the value. The reply with such a link says so; prefer `tailscale`. Each active transport (`localhost`, `tailscale`, `cloudflared`) binds its own dedicated loopback `DropServer` listener for structural host isolation. `claude-login` feeds single-line codes via `tmux load-buffer -b ... -` (stdin only, zero `argv`) + `paste-buffer`.
  - **Broker `agent.sock` daemon-peer / owner routes:** `/owner/list`, `/owner/lock` (returns `409` when `unlock: "unattended"` since unattended brokers cannot re-unlock over chat), `/owner/approve`, `/owner/delete`, `/owner/sync`, `/owner/drop/create`, `/owner/drop/cancel`, `/owner/policy`, `/owner/pages`, `/daemon/notices`, `/daemon/drop-claim`, `/daemon/origin/poll` and `/daemon/origin/answer` (plus agent `/status`, `/config-summary`, `/list`, `/request`, `/run`, `/run-result`). All `/daemon/*` and `/owner/*` routes verify that the caller is the current daemon process (peer process identity against `daemon_systemd_unit`, see "Daemon identity") (no separate turn-origin proof on `/owner/*` chat commands).
  - **After a crash:** a broker that dies with an open drop leaves its entry in `tailscale serve`. `ExecStopPost=` of the Linux unit takes it away, and only that entry (its port and target are in `tailscale-serve.json` in the state folder). On a Mac the next start of Angelia does the same.
  - **Tailscale operator rights:** If the broker runs as a non-root OS user (`angelia-secrets`) and uses `tailscale serve` for drops, grant operator permissions once with `sudo tailscale set --operator=angelia-secrets` (or run `tailscale` via root setup). The Linux unit starts `/usr/bin/tailscale` (`ANGELIA_SECRETS_TAILSCALE_BIN`); for another place, set that variable in a drop-in.

3rd-UID script isolation:
- Actions with `runner.uid_user` or numeric `runner.uid` + `runner.gid` serialize per runner UID, run under `setpriv` capability clearing (`--no-new-privs`) on Linux when the broker runs as `root` or holds ambient `CAP_SETUID`/`CAP_SETGID` plus `CAP_CHOWN`/`CAP_KILL`/`CAP_DAC_OVERRIDE`. The configured runner UID must be exclusive to this broker instance (never share `angelia-secrets-run` with cron jobs or other services).
- `vault.unlock: "unattended"` requires `auto_relock_minutes: 0` (an unattended broker has no interactive owner passphrase prompt to re-unlock once relocked).
- On Linux, 3rd-UID runs require a writable cgroup v2 root (`Delegate=yes` or `runner.cgroup_dir`) so each action runs in a fresh `run-<id>` cgroup that is torn down atomically via `cgroup.freeze`, `cgroup.kill`, and empty `cgroup.events` + `rmdir` before removing `runDir` and releasing the UID lock (failing closed and poisoning the runner UID if teardown fails). When `--allow-no-cgroup` is set for non-production tests the broker parent performs multi-pass `/proc/<pid>/task/*/status` (`SIGSTOP`/`SIGKILL`) sweeps and poisons the UID on failure.

## Chat use: drops, status, config scope

- **Config lives in the instance block only.** The plugin reads `plugins.secrets.config` (one broker per daemon). `mode`, `agent_socket`, `policy_path`, `local_dir`, `unlock`, `approval_chat`, `broker_group`, `agent_group` and `runner_group` in a `profiles.<name>.plugins.secrets` or route block are never used. When such a value differs from what the plugin uses (the instance block over the defaults, `mode: "broker"`), `check-config` fails, and at start the plugin logs `secrets config error: ...`, adds `configErrors` to its status and tells `approval_chat` once. `/secret status` checks the live table again each time. Per-chat keys (`owners`, `socket_timeout_ms`, tmux and gh keys) may still sit in a profile or route block.
- **Broker poll back-off.** In broker mode the plugin polls `/status` and notices every 3 s while the broker answers. When the socket is missing it backs off exponentially to 5 min and logs one line per state change (down, a new error class, up again), not one per poll. Error text in the log is cut to 200 characters on one line. Any `/secret` request that reaches the broker while the poll backs off starts a poll at once, so queued notices do not wait. Plugin start waits only for a short status read.
- **`/secret set <name> login`** opens a login form (username, password, URL, optional TOTP as an `otpauth://totp` URI or a base32 seed). Values are encrypted in the browser as in every drop (key in the `#fragment`); the form is bound into the encryption, so a link with `f=login` added or removed fails. On the `kdbx` backend it writes the whole login into one entry: `UserName`, `Password`, `URL` (http or https only) and `otp` (a protected `otpauth://totp` URI built again from checked parts, the KeePassXC format). A field left empty (username, URL, TOTP, notes) is removed from an existing entry (the old values stay in the entry history). The URL must be a full `http://` or `https://` address with no user name or password in it. `local-aes` stores only Password and Notes, so a login drop is refused there; use `/secret set <name>` for the password alone. A mistyped login field is checked in the page first; the broker answers 422 without counting a failed attempt, and the page keeps the typed values. Audit lines name the fields written, never values. Login fields sent to a plain set drop are refused.
- **`/secret status`** also lists, by name only, the secrets that pinned actions need and that the vault lacks (`echo-test needs TEST_KEY: missing`). It does not check while the vault is locked. Broker route: `POST /owner/action-secrets` (daemon peer and configured owner, like `/owner/list`; audited; 30 calls a minute).
- **Drop-link leak guard.** Every reply with a drop link ends with `Open it only from here. Never forward or paste this link into any chat.` Before each turn the plugin scans the turn text (envelope, quote and message; the hook's `prompt` replaces exactly that text). It looks for drop paths (`/d/<64 hex>`, also `%2F`-encoded), the bare 64-hex ids and fragment tokens (`k=`/`t=`) of the links it handed out, also after NFKC, removal of invisible characters, %-decoding and removal of line breaks. Every drop path (with the rest of its word) and every tracked token is masked as `[secret drop link removed]`; `t=`/`k=` values of other links stay. When a drop path, or a tracked id or token, is still detectable after masking (a split or encoded form), the turn is cancelled instead. The path ids are sent to the broker (`POST /owner/drop/cancel-leaked`, daemon-peer proof; an `ownerId`, when sent, must be a configured owner; at most 16 ids), which cancels every matching live drop, whoever made it: owner chat, 2FA page, admin CLI, or before a daemon restart. A bare 64-hex string (a sha256) that is not a tracked id is not sent. The chat that asked for the drop (else `approval_chat`) gets one notice: SECURITY when a live drop was cancelled, a plain note when the drop was already used (often the owner's own reply to the drop message), nothing when it had expired. When the cancel request fails, `approval_chat` is told to run `/secret cancel all`, and the log says so once per state change. The cancel runs after the turn is masked, so slow I/O cannot let a link through. A masked turn carries "a plugin's prompt" as an origin in Angelia's turn ledger, so it no longer counts as a clean owner turn.
- **Limits of the guard.** A message typed into a running turn (tmux mode, `midturn`) gets no `beforeTurn`: the plugin cancels the drop from the chat `turn` event at once, but the agent sees that one message unmasked, and the event carries only the message text, so a link inside a quoted reply typed mid-turn is neither masked nor cancelled. Chats where the plugin is off get no masking; the `turn` event still cancels the drop. Chat history and new-session briefs keep the original text (the drop is already dead). The owner gets the notice for an untracked drop only through `approval_chat`. Angelia gives each turn hook the original text and keeps the last `prompt`: a plugin whose hook runs after this one and returns its own `prompt` undoes the mask (and this hook replaces an earlier plugin's `prompt`). Host changes that would close these: a quote in the `turn` event, and the running prompt passed to the next hook.

## Broker Policy & Transport

Key fields in `policy.yaml`:

- `version`: Schema version (must be `1`).
- `angelia_user`, `workspace_dirs`: Daemon account and agent workspace roots protected from `env_targets` writes, `policy_path` placement, pinned scripts, and direct vault exposure.
- `owners`: Owner chat IDs allowed to run `/secret` DM admin commands. WhatsApp has two ids for one person, a phone number and a lid. `whatsapp:123` counts in a private chat as either one, and in a profile's own approval chat only as a phone number. `whatsapp:123@lid` is only a lid, and `whatsapp:123@s.whatsapp.net` only a phone number, in every chat. Write the same ids here and in the plugin's `owners`.
- `vault`: `{ backend ("local-aes" | "kdbx"), path, unlock ("unattended" | "sealed"), keyfile?, kdbx_keyfile?, kdbx_group?, kdbx_cipher? ("aes-256" | "chacha20"), kdbx_kdf? ("argon2id" | "argon2d"), kdbx_max_argon2_memory_kib? (64..262144), kdbx_max_argon2_iterations? (1..64), kdbx_max_argon2_parallelism? (1..16), kdbx_max_argon2_cost_product? (64..4194304), kdbx_remote_cost_multiplier? (1..8, default 4), auto_relock_minutes?, require_2fa_for_new_set?, sync? ({ kind: "none" | "gdrive", file_id?, credentials_path?, scope? ("drive.file" | "drive"), auto_sync_on_write? }) }`. (Setting `require_2fa_for_new_set: true` gates creating brand-new secrets via `/secret set` behind `ask-2fa`, in addition to existing-secret overwrites.)
  - **KDBX 4 & Google Drive v3 sync:** `kdbx` backend uses the zero-dep vendored `vendor/kdbxweb.mjs` bundle (verified via `node scripts/build-vendor-kdbxweb.mjs --verify` against `vendor/kdbxweb.manifest.json` and `vendor/xmldom-compat.mjs`) with Node 24 native `node:crypto` Argon2d/Argon2id (enforcing KDBX 4 + Argon2 bounds pre-KDF on binary TLV/VarDictionary headers plus `kdbx_remote_cost_multiplier` relative caps), optional `kdbx_keyfile`, optional `kdbx_group` scoping (`check-config` warns when omitted under `gdrive`), Recycle Bin / template exclusion (note: broker `delete` emits permanent `KdbxDeletedObjects` tombstones rather than moving entries to a client Recycle Bin, while entries moved to a Recycle Bin by external apps like Strongbox are excluded automatically), pre-save re-read CRDT UUID merge with `KdbxDeletedObjects` tombstones (**delete-always-wins** across devices even if another offline replica edited the entry later), and direct broker-owned single-file Google Drive v3 REST sync (`gdrive`, supporting `authorized_user` and `service_account` credentials inside `0700` parent dirs, quarantined `.bootstrap` promoted only after first valid unlock plus online/offline `angelia-secrets-admin rebootstrap`, root-UUID pin verification, bounded detached `auto_sync_on_write`, durable post-upload multi-revision conflict recovery, `/secret sync` queueing non-blocking notice delivery while `angelia-secrets-admin sync` blocks for the terminal summary). Opt-in live Drive verification against a disposable test copy runs via `node scripts/verify-live-gdrive.mjs`. Note: if remote KDF parameters exceed `kdbx_remote_cost_multiplier` (`409 remoteKdfOverLimit` + `gdrive-remote-kdf-over-limit` alert), raise `policy.vault.kdbx_max_argon2_*` / `kdbx_remote_cost_multiplier` (max `8`) within safe caps and restart the broker — or if remote KDF rose by more than `8x`, run `angelia-secrets-admin rebootstrap` (which validates against absolute `kdbx_max_argon2_*` caps). Weaker remote KDF downgrades are refused cleanly on both merge and adopt paths; `scope: "drive.file"` (default) limits OAuth tokens to app-opened/created files, whereas `scope: "drive"` grants full Drive access (`check-config` warns on broad `"drive"` scope); `vault.backend`, `vault.path`, `vault.unlock`, `vault.keyfile`, `vault.auto_relock_minutes`, `vault.kdbx_keyfile`, `vault.kdbx_group`, `vault.kdbx_cipher`, `vault.kdbx_kdf`, `vault.kdbx_max_argon2_*`, `vault.kdbx_remote_cost_multiplier`, and `vault.sync.*` require a broker restart on change (`reload-policy` rejects live vault target/KDF bound switches).
- `runner`: Optional unprivileged runner target (`uid_user`, or numeric `uid` + explicit `gid`, plus optional `cgroup_dir` inside `/sys/fs/cgroup`).
- `actions.<name>`: Pinned `{ script, sha256, secrets, inject, allow_args, approval, timeout_seconds, max_output_bytes, approval_ttl_seconds?, money_in_approval_chat? }`. `approval_ttl_seconds` (`60..43200`, default 300): how long the owner has to answer a request for this action (see "A long approval time"). An action on any vault entry (`entry_arg`, `builtin`), so each website login, cannot have it. Deletes, overwrites and `/secret once` stay at 5 minutes. Entries in `secrets` may be plain secret names (`API_KEY`, defaulting to the `Password` field in KDBX) or field-scoped references `NAME#field` (field name `[A-Za-z][A-Za-z0-9_-]{0,63}`, no spaces, such as `MY_LOGIN#UserName`, `MY_LOGIN#URL`, `MY_LOGIN#otp`, or custom fields; `#field` selectors require `inject: "stdin"` or `"fd"` and are rejected under `inject: "env"`, and on `local-aes` only `Password` and `Notes` exist).
- `env_targets.<name>`: `{ path, keys, mode, group }` (optional `.env` export target outside workspaces/git).
- `profiles.<name>`: `{ allow_secrets, allow_actions, allow_request, accept_edits_sandboxed, chats, approval_chat? }`. `approval_chat`: one of the profile's own `chats`, also a group, where its requests are asked (see "A profile's own approval chat"). Not together with `transport.notice_script`.
- `transport`:
  - `drop_default`: Default web-drop transport (`"localhost"` | `"tailscale"` | `"cloudflared"`, default `"tailscale"`).
  - `drop_ttl_seconds`: Default drop lifetime in seconds (`60..900`, default `600`; configurable below FR-2's 300–600s guideline down to `60s` for tight short-lived drops).
  - `tailscale_drop_port`: HTTPS port used for `tailscale serve` drop links (default `8443`, or `8444` if `tailnet_2fa_port` is `8443`).
  - `tailscale_reset_all`: When `true`, reset all `tailscale serve` handlers on drop start/stop (default `false`: clears `reset` when no other ports exist, otherwise clears only `--https=<tailscale_drop_port> off` so `ask-2fa` and other services are preserved).
  - `agent_group`: Shared Unix group permitted to connect to `agent.sock` (default `angelia`).
  - `turn_origin_socket`: turns on chat and owner-turn verification. The broker does not connect to this path: it asks the daemon over the daemon's own verified `agent.sock` connection (see "Turn-origin relay"). Keep it equal to routing.yaml `turn_origin.socket.path`, which the plugin needs.
  - `daemon_systemd_unit` (Linux): Daemon service identifier for process identity verification across all `/daemon/*` and `/owner/*` routes (`/daemon/notices`, `/daemon/drop-claim`, `/daemon/origin/poll`, `/daemon/origin/answer`, `/owner/list`, `/owner/lock`, `/owner/approve`, `/owner/delete`, `/owner/sync`, `/owner/drop/create`, `/owner/drop/cancel`). The old `daemon_launchd_label` key is refused: macOS runs Mode A.
  - `tailnet_origin`, `rp_id`, `tailnet_2fa_port`: WebAuthn origin, relying-party ID, and loopback port (`127.0.0.1`) for `ask-2fa` and passkey enrollment (`https:` or `http://localhost`). See [2FA](#2fa-linux).
  - `notice_script`: Pinned `{ path, sha256 }` executable invoked on owner notices. The broker writes one JSON object per line to stdin: `{ id, ts, type, text, approvalId? }`.

If `transport.notice_script` is omitted while `daemon_systemd_unit` is configured, notices are buffered on the broker and polled/acked non-lossily by the plugin via `POST /daemon/notices` (restricted to the daemon process) and delivered to the owner DM `approval_chat` (or `defaults.handoff`).

## Entry-parametric actions and a read-only vault

For a real password vault (for example a KeePass file such as `vault.kdbx`) where the agent may fill any entry's login without getting the value in its turn:

- **`vault.read_only: true`** (kdbx only, needs `sync.kind: "none"`). The broker never writes the vault or its folder: no `.lock` file, no edit-state sidecar (not read either), no bootstrap promotion, no `create` and no unattended keyfile when the file is missing. `set`, `delete`, `save`, sync snapshot, merge and adopt all fail. `/secret set` (plain and login), `/owner/delete`, `/admin/set`, `/admin/delete` and `/admin/drop/create` for a set drop answer 403 `readOnly: true` before any drop link exists. `/status` shows `readOnly: true`. A change of `read_only` needs a broker restart. Edits made in the vault app show up after the next unlock (`/secret lock`, then unlock), or set `auto_relock_minutes`.
- **`actions.<name>.entry_arg: N`** makes the action take the vault entry title as argument `N` (0-based; the audit log counts from 1). Its `secrets` then use `$ENTRY` (the Password) or `$ENTRY#Field`, with a trailing `?` for an optional field (a missing or empty optional field reaches the script as `""`; an empty required field counts as missing). Rules: kdbx backend, `inject: stdin` or `fd`, `allow_args` must be set, and the approval must include `ask` or `ask-2fa`, so the owner approves each run and the message names the entry and the site. The approval is bound to the arguments, so it cannot be reused for another entry or host. Titles are compared in NFC; a title may hold spaces (U+0020 only) and any printable character except `#`; it may not start with `$` or have a leading or trailing space, control, bidi, zero-width or lone surrogate characters. A missing entry, a title shared by two active entries or a missing required field is refused before the owner is asked, with one common 404 text (the audit row says which). Five refused lookups in 10 minutes from one profile send the owner one notice, and further entry lookups get 429 until the window passes. These actions cannot consume a one-time drop. `/secret status` does not list `$ENTRY` refs as missing.
- A refused lookup is audited directly (not in the shared throttled pool). An action whose `$ENTRY` refs other than `URL` and `AngeliaHosts` are all optional and all empty on that entry (a TOTP action on an entry without TOTP) is refused before the owner is asked. A read-only unlock re-reads once when the vault app saves during the read, then refuses without counting a wrong passphrase.
- **`allow_args` is any-of, not positional**: each argument must match one of the patterns. The pinned script must check each argument itself; `chrome_login.py` does.
- **`allow_args` ReDoS guard.** A policy is refused when a group under an unbounded quantifier (`*`, `+`, `{n,}`, or `{n,m}` with m above 16) holds `|` or another unbounded quantifier (`(a|a)*`, `(a+)+`), or when a pattern has a back reference. `?` and small `{n,m}` are fine (`(?:prod|staging)?`). Patterns without such groups (`a*a*a*b`) can still backtrack; all argument matches of one call run within one budget (50 ms, up to 200 ms for many arguments), and a call that runs out is refused. Keep patterns anchored and simple.
- **`examples/actions/chrome_login.py`** is the pinned script for Chrome logins. It is self-contained: standard library only, `/usr/bin/python3 -I`, `/usr/bin/osascript` by absolute path with the AppleScript on stdin. It calls no workspace helper, so nothing outside the pin sees a value. Copy it to the actions folder (outside every workspace), pin its sha256, and add:

```yaml
actions:
  chrome-login:
    script: /path/to/actions/chrome_login.py
    sha256: <sha256 of that file>
    entry_arg: 0
    tab_arg: 1
    host_arg: 2
    secrets: ["$ENTRY#UserName?", "$ENTRY#Password", "$ENTRY#URL", "$ENTRY#AngeliaPage?", "$ENTRY#AngeliaAliases?"]
    inject: stdin
    allow_args: ["[^\\x00-\\x1f#]{1,128}"]
    approval: [ask]
  chrome-totp:
    script: /path/to/actions/chrome_login.py
    sha256: <same sha256>
    entry_arg: 0
    tab_arg: 1
    host_arg: 2
    secrets: ["$ENTRY#URL", "$ENTRY#AngeliaPage?", "$ENTRY#AngeliaAliases?", "$ENTRY#otp?", "$ENTRY#TimeOtp-Secret-Base32?", "$ENTRY#TimeOtp-Length?", "$ENTRY#TimeOtp-Period?", "$ENTRY#TimeOtp-Algorithm?"]
    inject: stdin
    allow_args: ["[^\\x00-\\x1f#]{1,128}"]
    approval: [ask]
```

  Args: `<entry title> <tab id> <host> [<user-ref|-> <password-ref|->]` for a login (`-` skips that field; without refs, a page with only a password box gets the password, a page with no password box gets the user name, so two-step logins work; the result says `step: identifier|password|both`), `<entry title> <tab id> <host> [<code-ref>]` for TOTP. `<host>` is what the owner approves: it must be the entry URL's host (`www.` ignored; IDN hosts must be stored in punycode, a non-ASCII host is refused; public suffixes such as `co.il` never match), a subdomain of it, a [host alias](#easy-logins-on-macos) of the entry, or one exact host listed in the entry's optional custom field `AngeliaHosts` (comma separated, for a login page on another site; add `"$ENTRY#AngeliaHosts?"` to the action's secrets). The tab's page must be on exactly that host and port 443, and on the [exact page](#the-exact-login-page) that the broker read. The tab URL is checked in AppleScript first; then the page script checks frame, scheme, port, host and the exact URL with primitive comparisons only (no method a hostile page could override). The tab id must be digits, refs must be ids that a browser tool put on the fields as `data-eo-ref` (`e<number>`). The URL, https, host and top-frame checks run inside the page in the same JavaScript call that sets the values, so a redirect between check and fill cannot move a value. The password goes only into an `<input type=password>`; an entry without a user name leaves the user field alone. Output is one JSON line: `{"ok": true}` or a fixed error code. Before its checks pass, the page script runs in strict mode and returns string literals, so a hostile page that hooks `JSON.stringify` or stack traces cannot reach its source. Chrome must allow JavaScript from Apple Events (View > Developer). It works only when the action runs as the user who owns the Chrome session (Mode A).
- **TOTP.** Only an `otpauth://totp/` URI with the parameters `secret`, `issuer`, `algorithm`, `digits` and `period` is used; `hotp`, `encoder=steam` or any other parameter is refused, never guessed. KeePass 2 `TimeOtp-Secret-Base32` is used only with its `TimeOtp-Length`, `-Period` and `-Algorithm` fields requested (as above) and honored.
- **Limit.** An agent that can run its own JavaScript in that Chrome tab can read a filled field back. Each approved login therefore releases that one password to such an agent. Two more cases need no agent JavaScript: a page's "show password" control turns the field into text that a snapshot can read, and a re-authentication form (change email, turn off 2FA) is filled when the owner approves its page. A TOTP seed never reaches the page, only the current code. Prefer entries with TOTP, and approve only logins you expect. Each approved TOTP fill releases that one current code the same way: it goes into a plain text box that a snapshot can read, and with a code ref it can be any text box on the approved page.
- **Output is scrubbed as a last net, not as a promise.** The broker replaces the values of a run in the script's output with `[REDACTED]`. It misses values under 6 bytes (a PIN) and values that the script changed (cut, joined, encoded in a way of its own). A pinned script must not print a secret.
- **No path is executed (all actions).** The runner reads and hashes the pinned file, then starts `python3 -I -c <bootstrap>` with the verified bytes on an inherited fd (fd 3, or fd 4 under `inject: fd`). The bootstrap checks the sha256 again and runs the `#!` interpreter on a fresh pipe (`/dev/fd/N`); a node script gets the source as `node --input-type=module|commonjs -e` (node does not run ESM from a pipe), with `process.argv[1]` set to `[pinned]`. No file in the run dir is read after the check, so a same-user agent that swaps files there changes nothing. A pinned script must start with `#!` and an absolute interpreter (at most two arguments). `#!/usr/bin/python3` runs on the broker's pinned interpreter (`ANGELIA_SECRETS_PYTHON3` when set) instead of the macOS Xcode shim. The staged `script` copy stays in the run dir for inspection only.
- **What holds against an agent that can write the private paths.** On a typical Mac every profile runs without the sandbox, so an agent shell running as the same user can write the Mode A paths. Against such an agent: the per-run approval, the argument binding, the host checks in the page and the pinned script hash (now with no swappable staged name) still hold for each run. They do not hold if the agent changes, while the broker runs or before a restart: the plugin source folder (the broker code itself), the policy file (read again on restart or `reload-policy`: new actions, scripts or hashes), the pinned interpreter or `osascript` replacements in folders it can write, the vault keyfile or the vault file itself, the list of approved login pages (read at the next start), or the unlocked broker process memory. An owner `/secret policy` edit does not switch on such staged changes: it refuses when the file differs from the loaded policy. Those are known limits of Mode A; a separate broker user (Mode C on Linux, or the planned signed helper on macOS) closes them.
- **Vault file checks.** The kdbx backend reads KDBX 4 only (convert a KDBX 3.1 file in the vault app first). The file must be owned by the broker user, mode `0600`, one hard link, in a folder that is not group- or world-writable. Check after the vault app saves once that it keeps mode `0600`.

## One-command logins, approval levels, policy from the chat

- **`angelia-secrets` (agent CLI).** `angelia-secrets login <entry|auto> <address>` opens the login page in a new Chrome tab and goes on as a login on that tab (it prints the tab id, for `totp`); `angelia-secrets login <entry|auto> <tab> [<user-ref|-> <password-ref|->]` uses a tab that is open already; `angelia-secrets totp <entry|auto> <tab> [<code-ref>]`, `angelia-secrets match <tab>`. It is a thin client over `angelia call` (the agent's own chat token). It reads the tab's URL from Chrome itself (AppleScript, by tab id; `--host` overrides), sends `[entry, tab, host, refs...]` to `chrome-login` / `chrome-totp` (`--action` overrides), prints `waiting for approval in your DM` on stderr once, and returns in the same call: `ok`, `ok (step: password)`, or `error: <code>` (exit 1). It long-polls in 20 s steps for up to 6 minutes. `match` prints `title/username` lines, never a value. It holds no secret and every check is done again by the broker.
- **The approved run starts by itself.** When the owner approves (swipe, code, 2FA or owner turn), the broker runs the request it was asked about, once; a caller that waits with `approvalId` (and `waitMs`) gets that run's result. No re-run, so the 5-minute race is gone. An approval's time to use counts from the approval. A waiting id is bound to profile, chat, action and arguments; another entry, host or chat gets the common 404 text (or 403 for a plain action). `/run` answers `approval_pending` or `running` with the same `approvalId` until the result is there; a denial answers 403, an expiry 410.
- **`host_arg: N`** (0-based, needs `entry_arg`) names the site host argument. The broker checks it against the entry's URL host and its subdomains (`www.` ignored, public suffixes never match, ASCII only), its `AngeliaHosts` field and its host aliases BEFORE the owner is asked; a wrong host gets the same 404 as a missing entry, and no approval request. `chrome_login.py` still checks again. URL and AngeliaHosts must be plain (not protected) fields for this check. `chrome-login` and `chrome-totp` use `host_arg: 2`.
- **Picking the entry.** The entry argument is a title, `title/username` (used when no entry has the whole text as its title), or `auto` (needs `host_arg`: every entry that fits the tab host; when some entries hold exactly that host, only those). When several entries fit, the message lists them by title and user name (the site or the group too when these differ), and the owner answers `yes <number>` with a swipe or `/secret approve <code> <number>`; an answer without a valid number is refused without counting a bad code. Only the chosen entry is passed to the action; before the ask, the broker reads each candidate's fields once to check they are usable and zeroes them at once. More than 20 fitting entries are refused. When several entries fit and the level is `2fa`, the request gets the common 404 (the audit row says why): name one as `title/username`. `auto` is a keyword: a vault entry titled exactly `auto` is never used (rename it). An approval asked under one policy runs only if the policy and the entry still give the same gates and level, args and host when the owner approves (else 409, ask again). When the approval comes while the run queue is full, the approval is kept and a polling caller keeps waiting (`queued: true`); a caller that does not poll gets 429. Five approval requests per profile per 10 minutes; over that, entry actions get a 429 before any vault lookup. Every notice for an entry action names the entry it will use, so an `auto` request shows which login it fills.
- **`approval_levels` (owner-set).** Optional top-level block; without it every action keeps its own `approval` gates.

```yaml
approval_levels:
  default: window:8h          # entry actions without another level
  money: every                # bank, card and broker sites; entries tagged, or in a group named, like a money tag
  money_tags: [bank, money]   # case-insensitive; entry tags and group path parts
  actions: {chrome-totp: every}
  entries: {"Example Bank": 2fa, "github.com/alice-b": none}
  groups: {Banking: every}
```

  A block created by `/secret policy` starts with `default: every` (the reply says so), so creating it never weakens anything. An action whose own `approval` has `ask-2fa` keeps 2FA as a floor unless `approval_levels.actions.<name>` names a level. Levels: `none` (runs without asking, on a page the owner approved before), `window:<N>m|h|d` (ask once, then the same profile may use that entry without asking until the window ends; at most 30d; a subdomain or alias host has its own window, so approving one does not open its siblings; for a plain action the window is per exact arguments), `every`, `2fa` (`ask-2fa`). Order for an entry action: entry (`title/username`, then title) > group > money (a tag or a known site; stricter of `money` and the action level) > action > default. A plain action uses only `actions.<name>`. An `owner-turn` gate in the action's own `approval` is always kept. Windows are kept in memory only; a restart, a reload or any `/secret policy` edit starts them all again. A window opens only after the entry was read and the run started, and a window or `none` run does not reset the vault's auto-relock timer. Audit rows name the entry title, user name, host and the owner's number (`action-start`, `owner-approve`), and each new window (`approval-window`). `match` lists only entries that do not need a fresh approval each time: entries at `every` or `2fa` (without `approval_levels`: money entries) are only counted (`notListed`); the audit row names the host.
- **`/secret policy ...` (owner DM only).** `show`, `set action|entry|group <name> <level>`, `set default|money <level>` (`unset` removes an override), `money-tags <a,b>`, `grant <profile> <action>`, `revoke <profile> <action>`, `grant|revoke <profile> secret <NAME>` (a secret is always named with `secret`, so a mistyped action is never granted as a secret; `revoke` also takes a secret the profile holds), `rm-action <name>`. `unset` on a missing block changes nothing; an empty block is removed; `show` prints each action's effective level. The broker route `POST /owner/policy` needs the daemon peer and a configured owner, like `/owner/approve`; no agent route edits the policy. The edit reads the file, changes only levels, grants or removes an action, writes it in plain block YAML (the parser must read it back to the same document), validates it with the normal policy parser, refuses any change to pins (script, sha256, secrets, args, inject), owners, vault, runner, transport, env targets, profiles' chats or the set of profiles, refuses when the file on disk does not hold exactly the loaded policy ("the policy file differs from the loaded policy; review it and run reload-policy"), refuses when the file changed during the edit, keeps the earlier file as `policy.yaml.prev` with the same mode, writes atomically and puts the validated policy in force (no second read of the file). Comments of the file are not kept. In Mode C the broker cannot write its root-owned policy, so the command says to edit it as root.

## The approval message

```
🔐 assistant wants to log in to login.mybank.example
Entry: Bank-Demo
⚠️ New page: login.mybank.example/en/sign-in/
Your yes: for one login only
Swipe and answer yes or no (5 minutes)
/secret approve ABCD-EFGH-IJKL-MNOP (instead of a swipe)
```

- **What it says:** which profile asks, the site, the entry, the page, what the yes opens and for how long, and the time that is left when the message goes out. The site name comes from the host of the page, never from the vault entry. The user name shows only when several entries have that title.
- **One warning line**, only when there is a reason: a new page (full host and path); another host in the path, a parameter or the part after `#` (also percent-encoded, or without `https://`), by name (a target in another code, such as base64, cannot be seen); the number of parameters not shown; the part after `#`; an old login script that does not check the page; a bank site at a weaker level that you set. On macOS a random-looking part of an address shows as `[random text, N characters]`. Text from the vault or an address is on one line, between isolates, and an address is in a code span.
- **Arguments.** Those that the message shows in another form (entry, tab, host, address) are left out. Any other argument stays, below the lines of the broker and marked as text from the agent: for a plain action they are the only description of what you approve. After the site host, an action with `tab_arg` takes only box ids (`e12`) or `-`; the broker refuses the rest.
- **In the audit log instead** (field `request` of the row with the verdict `approval_required`): all arguments, the page id, the approval id and the parameters. A random-looking value, a value under a name such as `token`, `code` or `password`, and a login inside an address are masked.
- **Swipe to answer.** Reply to that message with `yes` or `no` (`כן` or `לא`); with a number (`yes 2`) when several entries fit. It counts only as a reply to the message itself, found by its id, from a configured owner, in the private approval chat, once, before the request ends. A plain "yes" without a swipe, a quote, a file, or any other text approves nothing. Every such reply of an owner gets one line and does not reach the agent; anyone else's reply is an ordinary message. A request at level `2fa` never takes a swipe. After a restart of Angelia, use the code. When the broker is slow, a line says that the answer is on its way, and one more line gives the result. When the result is not known, you can answer again: a request counts only once.
- **What swipes need:** an Angelia newer than 0.4.48 (its plugin feature `reply-handler`), and the plugin on for the approval chat: `plugins.secrets` at the top of the routing table, with no `secrets: false` on that profile or route. If one is missing, the message asks for the code. `/secret status` and `angelia check-config` then say why in one line.
- **The code** (`/secret approve <code>`, `/secret deny <code>`) always works. The message offers only the code when a swipe cannot work, and in the text for a `notice_script`. When a quoted approval message reaches an agent, the plugin cuts the code out, except in a message typed into a running turn.
- **Where it goes:** only to the direct chat of an owner (`approval_chat`, else `defaults.handoff`), unless the policy gives the profile its own approval chat (below). To a group in the plugin's `approval_chat`, or to a chat that is not in `owners`, the plugin sends nothing, and each request that needs a yes fails with the reason. `check-config` and `/secret status` say it too.
- **Language:** `language` of the profile of the approval chat, else `defaults.language`, else English. English and Hebrew.

### A profile's own approval chat

Off by default. With this in the policy, the requests of the profile `ops` are asked in its own chat, which may be a group:

```yaml
profiles:
  ops:
    chats: ["whatsapp:120363000000000001@g.us"]
    approval_chat: "whatsapp:120363000000000001@g.us"   # one of its chats
```

The route of that chat in Angelia's table must be of the same profile, have an owner of the vault in its `owners`, and have the plugin on. A private chat must be the chat of an owner of the vault. A WhatsApp chat needs Angelia 0.4.52 or newer, which says if a sender is a phone number or a lid. Then `angelia-secrets-admin reload-policy` on a server, or a restart in Mode A.

- **The setting is in the policy**, not in the routing table: only who may write the policy (root, on a server) can move approvals. `/secret policy` keeps it and cannot change it. A request never names a chat.
- **What counts there:** a swipe reply with `yes`, `approved` or `no` (`כן` or `לא`), as the whole message, to the message itself, from somebody in the plugin's owners list. Another owner of the route gets a line that it did nothing. An owner who writes under a lid counts only when `owners` of the plugin and of the policy have the id with `@lid`; `check-config` says so when the routing table shows that a number is a lid. A reply of any other member is an ordinary message. An owner who is not in the `owners` of the route is such a member too, so name each one there.
- **No code and no 2FA link goes there.** The message has only the swipe line. A text that looks like it has one goes to the private chat. All members can read the site, the name of the entry, the address of the login page and the arguments of the agent.
- **What stays in the private chat:** a bank, card or broker (by the site, a money tag, the stored secrets of the action, or a name or an argument with such a site or the word "bank"), each request with 2FA, an entry or a page whose site is not certain, a page whose path or part after # may hold a token (a piece of 20 or more characters, one of 6 or more with a digit, or one that switches between small and capital letters), and a request whose message must show a user name or a group of the vault. So do deletes and overwrites in the vault, all other profiles, and all other messages of the plugin.
- **To ask about money in this chat too, for one pinned script:** `money_in_approval_chat: true` on that action. It turns off the bank, card and broker check for that script only, so all members can read what it pays, and an owner can approve it there. Give it also to a script whose texts can have the word "bank", or such a request goes to the private chat. An action with `entry_arg`, so each website login, cannot have it, and 2FA stays private. A script that deletes a post needs no such key. The check only looks for known sites and words: a script that spends in another way is asked in this chat without the key. To keep such a script private, give it the level `2fa`.
- **When that chat cannot be used** (no swipe support, no route, a route of another profile, the plugin off there, no owner there, a send that failed), the private chat gets the request with the code and the reason. If that is not possible too, the agent gets an error with both reasons. `check-config`, `/secret status` and the log at the start name a wrong setting in one line.
- **One request, one answer.** The code of the same request (`angelia-secrets-admin notices` shows it) works as always, and the first answer ends the request everywhere.
- **After a restart of Angelia** nobody can swipe the old message: a reply to it is an ordinary message. On a server each open request is asked again in the private chat, with the code and the time that is left. In Mode A (and after a restart of the broker) open requests end, and the agent must ask again.
- **At most 5 open requests in this chat, and 40 in 24 hours,** for one profile. With 5 open, nobody is asked, and the agent gets an error that says so. After 40 in 24 hours, requests go to the private chat with the reason, under the limits of the private chat. What the profile asks in private, and other profiles, do not count. The count stays over a restart of the broker.
- **After a restart of the broker, also after a crash,** the chat gets one line with the names of the lost requests that were asked in it. Lost requests that were asked in private are named in the private chat only. The broker keeps for this only the id, the profile, the chat, the action, the time, and if it was asked there or had started (`open-requests.json` in its state folder), never an argument. The same file has the times of the last 24 hours at which each profile was asked in its own chat. Nothing runs from that file. While it cannot be written (a full disk), no approved request starts.

### A long approval time

For a pinned script whose owner may answer hours later, for example one that publishes a post:

```yaml
actions:
  publish-post:
    script: /etc/angelia-secrets/publish.mjs
    sha256: "<sha256 of the script>"
    secrets: [SITE_TOKEN]
    inject: stdin
    allow_args: ["[^\\x00-\\x1f]{1,900}"]
    approval: ask
    approval_ttl_seconds: 43200   # 12 hours, the most
```

- **One yes, one run** of exactly these arguments and this script hash. Another argument, another script or a changed policy needs a new request. A `window` level for such an action is a policy error.
- **The message shows all arguments in full.** Together they may have 1024 characters, with the number and the quotes of each one. So one argument alone fits up to about 1005 characters. A longer request is refused with the reason, and nobody is asked. Each one is a JSON string in a code span, so `*`, `_` and `~` show as they are. What a chat would hide is written as a code such as `\u00a0`, 6 characters each: a backtick, each space other than the plain one, three or more spaces in a row, and invisible characters. The script gets the text itself. **A line break is refused, and so is an emoji with a joiner** (such as a family, or many emoji of a person at work), and so are direction marks. Write such a text as one line, without these.
- **A file counts by its content.** The broker does not read files that an argument names, so a path alone approves whatever is there later. Give the sha256 of the file as an argument, all 64 characters; the message shows it in full. The script must read the file once into memory, compute the sha256 of those bytes, stop if it is not the argument, and publish those same bytes. If it opens the file a second time, somebody can change it in between.
- **After the yes, the run starts at once.** If it cannot (too many runs at the same time), the broker tries again for 5 minutes, or for the approval time if that is shorter. Then the yes ends. 5 minutes is the time that each other approval has, and it only has to cover a full queue. If the vault is locked at that moment, nothing runs. A request that ended without a run is over: the same `approvalId` starts nothing later.
- **The agent hears the end in its chat, when the request was asked there.** It need not wait: when the request ends, its chat gets one line that says if it ran, failed, was refused or ended with no answer. The line has the action, the start of the request id (also in the approval message) and the exit code, never an argument or an output of the script. The agent reads it at its next turn; the line does not start a turn. When the request was asked in the private chat, the line goes there, with the name of the profile, and the agent must ask for the result itself. For an hour after the run it can get the output once: the same `/plugins/secrets/run` call with `approvalId`. The answer to such a request has `expiresAt`, and `resultInChat: true` when the line will come to the chat of the agent.
- **Limits:** one profile can have 5 open requests with an approval time above 15 minutes, 8 open requests in all, and 5 new ones in 10 minutes. The same request asked again gives no second message.

### Banks, credit cards and brokers

A login at such a site asks every time (level `money`), also when the entry has no tag. The site counts by the entry's URL, its `AngeliaHosts`, its host aliases or the page, when one of these is:

- in the built-in list `src/broker/money-sites.mjs` (Israeli and large international ones), or below a host of the list;
- a host with a label that contains `bank`;
- in `money_hosts`, a top-level list in the policy for sites that the list does not have: `money_hosts: [broker.example]`. `/secret policy show` lists them; a chat command cannot change them.

A level that you give the entry or its group by name still wins. The message then says that this is a bank site with a weaker level. Without an `approval_levels` block these logins ask on each run too. `match` uses the same rule, so it only counts such entries.

### 2FA (Linux)

A request at level `2fa`, or of an action with `ask-2fa`, is answered on a page of the broker, with a passkey or a 6-digit code. The page says what the message says. It needs three things, in this order:

1. **The page on your tailnet.** The broker serves it on `127.0.0.1:9443` (`tailnet_2fa_port`). As root: `tailscale serve --bg --https=9443 http://127.0.0.1:9443`. Never use `tailscale funnel` for this port: the broker looks, and while Funnel is on, or `tailscale serve status` does not answer, it asks and accepts nothing there.
2. **Its address in the policy**, then `systemctl restart angelia-secrets`:

```yaml
transport:
  tailnet_origin: https://box.example.ts.net:9443   # without it, the link opens only on the server itself
  rp_id: box.example.ts.net
```

3. **One factor.** `angelia-secrets-admin 2fa enroll-passkey` prints a link for the device that gets the passkey, and waits. The page and the terminal then show the id of the new passkey, and it counts only after your `yes` in the terminal. Never paste that link into a chat. `2fa enroll-totp` is for an app with codes. You get a message in the chat for each new factor.

- **Without a page or a factor, `2fa` is refused** when you set it from the chat and when `reload-policy` finds it new. A policy that has it already still loads: a message says so at each start, and these requests are refused with the reason. A Mac has no 2FA page: use `every`.
- **Wrong answers.** Five in 15 minutes lock 2FA for 15 minutes, also over a restart. An unknown passkey counts only for its own request. After 20 wrong codes in 24 hours, codes are refused until the oldest one is a day old; a passkey still works. `angelia-secrets-admin 2fa status` shows both limits and when they end; `2fa reset-lockout` ends both.
- **Only an app with codes?** Enroll a passkey too. Else somebody who gets your 2FA links can stop your codes for up to a day.

## The exact login page

A host check alone is not enough: an agent can open another page on the right host (a comment form, a page that shows what you type), and the password goes there. So each login or TOTP fill is bound to one page.

- **The first fill on a page asks the owner**, for each vault entry and action, at every level (`none` too) and inside an open window. The message shows the full host and path of the new page in one warning line; see [The approval message](#the-approval-message).
- **After the yes, the broker remembers the page.** The next login there follows the normal level. Money entries and level `every` still ask each time. A no or an expired request remembers nothing. Only a yes for a new page is remembered, so a page that you forget while a request is open stays forgotten. A two-step login asks at most once for each of its pages.
- **What counts as the same page:** scheme, host (with `www.`), port, path and parameters are the same text, in the same order. A new or changed parameter asks again. Only these parameters may change their value: `state`, `nonce`, `code_challenge`, `login_challenge`, `client-request-id`, `dsh`, `ifkv`, and only when both values look random: 16 or more characters in the form of a UUID, hex, JWT, base64 or base64url, and not mostly made of words. Words, paths, hosts, URLs and plain numbers are compared exactly. This is a guess from the form: a random value that looks too regular only asks again.
- **Redirect targets (`redirect_uri`, `next`, `continue`, `RelayState`) are compared exactly.** They decide where the signed-in session goes. A site that puts a new value there on each visit asks each time.
- **The part after `#` is compared exactly.** In many web apps it chooses the page (`#/login`, `#/settings`).
- A URL with a user name in it is refused, and so are other schemes and ports.
- **Who reads the URL.** The broker asks Chrome itself (`/usr/bin/osascript`, by tab id). The agent names only the tab. After the yes the broker reads the tab again: another page means that nothing runs. If Chrome does not answer then, the yes is kept, the page is not remembered, and each waiting call tries once more until the yes expires. The broker reads at most two tabs at a time, one per profile, and profiles take turns. A request waits at most 10 seconds for its turn. Each read counts before it starts, with the same limit per minute as runs. A new request for the same arguments and page uses a yes that has not run yet. `/secret deny <code>` also takes back such a yes; when the action already runs, the answer says so. Then the script gets the exact URL and compares it with `location.href` in the same JavaScript call that sets the values. A mismatch gives `wrong_page` and fills nothing.
- **`/secret pages`** (owner DM only) lists the approved pages. `/secret pages forget <page id>` or `forget all` makes them ask again. The route `POST /owner/pages` needs the daemon peer and a configured owner. No agent route reads or changes the list.
- The list is `login-pages.json` in the broker's state folder (0600, 500 pages; the oldest goes first). It holds a hash of each address, the entry title, and the host, path and parameter names for your list. It holds no values of parameters, of path parameters (`;name=value`) or of the part after `#`. A part without `=` is kept as `[text without =]`. It is read once at start; records of an action that the policy does not have are dropped then. A damaged file means that every page asks again, and one owner message says so.
- **Policy keys:** `tab_arg: 1` (the argument with the tab id; needs `host_arg`) and `"$ENTRY#AngeliaPage?"` in `secrets`. They go together. The broker fills that value from the tab, never from the vault.
- **Upgrade.** An old policy still loads and works. But an entry action that drives Chrome without `tab_arg` cannot check the page, so it now asks on every run, and the message says why. The broker decides this by the content of the pinned script, so a copy of `chrome_login.py` under another name counts too. This is best effort: it looks for the word "chrome", so it misses a script that starts another program without that word, and a script that only mentions Chrome also asks. If the script cannot be read or does not match its pin, it also asks. Run the setup command below once, then `/restart`. If the policy already has the Keychain names, the bare command is enough: `node scripts/setup-easy-login.mjs`. It updates every copy of `chrome_login.py`, whatever its name, and lists the actions. It names each replaced file and its backup. It leaves another script that drives Chrome as it is, and says so. A run that fails restores the files and deletes only its own backups.
- **On Linux** the same rule, message and list serve the action `web-login`. There is no tab before the login, so the agent names the page address, and the login browser opens exactly that address. See [Login browser on Linux](#login-browser-on-linux). `tab_arg` actions are refused outside macOS.
- **What it does not stop.** A site can keep the redirect target on its server and put only a random handle in the address (`login_challenge`, `state`), or write the target in base64. Then neither the message nor the page compare can show where the login goes. An agent that runs its own JavaScript in the tab can read a filled field, or change what an approved page contains (`history.pushState` can show an approved address over other content of that site). The site's own scripts can do the same. In Mode A, an agent shell without the sandbox can write `login-pages.json` before a restart, like the policy file. The message cannot tell you if a page is honest: say yes only to the page where you log in.

## Easy logins on macOS

One command sets up everything below in the live policy. Run it from the clone the plugin runs from, then restart Angelia:

```bash
node scripts/setup-easy-login.mjs --keychain-service "<item service>" --keychain-account "<item account>" \
  --keychain-readable-by-same-user \
  --alias "Bank-Main=mybank.example,mybank-login.example" --alias "Card-Main=mycard.example"
```

It changes `~/.angelia/secrets/policy.yaml`, where the [setup](docs/setup.md) puts the policy; name another one with `--policy <path>` (the `policy_path` of the plugin in the routing table). It backs up the policy (`policy.yaml.before-easy-login-<time>`), checks the result with the real policy parser, replaces the file atomically and prints one line. It also puts the current `chrome_login.py`, with the public suffix data inside, in place of the pinned one (with a backup), updates the pin and turns on the [exact page check](#the-exact-login-page). It checks that the Keychain item exists, without reading its password, and never opens the vault. A second run changes nothing. It refuses a policy it does not know: the vault must be `kdbx`, `sealed`, without sync, and every action on `chrome_login.py` must have `entry_arg` and `host_arg`. Comments of the policy file are not kept. Logins do not work between this command and the restart, because the running broker still has the old pin; they answer `the script changed, send /restart`.

**Automatic unlock.** The policy keys:

```yaml
vault:
  backend: kdbx
  unlock: sealed
  keychain_service: "<item service>"
  keychain_account: "<item account>"
  keychain_readable_by_same_user: true   # the owner accepts the price below
```

- At each start, the plugin runs `/usr/bin/security find-generic-password` once (5 s limit, clean environment) and unlocks the vault with the result. The password goes only from that tool's output into memory.
- If the item is missing, the Keychain is locked, macOS denies access or shows a dialog, or the password is wrong, the vault stays locked. `/secret status`, the audit log (`vault-auto-unlock`) and one owner message say why. `/secret unlock` works as before. There is no second try until the next start.
- `/secret lock` locks until `/secret unlock` or a restart.
- **`/secret auto-unlock on|off`** (owner DM only, Mac only) changes it from the chat, without a restart. `on` sends a one-time form for the vault password (never over cloudflared), checks the password against the vault, stores it in the Keychain, reads it back, and then writes the three keys. A failed step puts everything back. `off` deletes the item with exactly the service and account of the policy, checks that it is gone, and then removes the keys. If macOS does not delete it, the answer says so and names the item. A program that read the password before still has it: change the vault password if you fear that. Without a word, and in `/secret status`, it says on or off. No agent route and no `/secret policy` edit reaches it.
- `auto_relock_minutes` is refused together with it: the key stays in the Keychain, so an idle relock gives no protection and only makes the owner type the password again. The setup command removes it.
- Changes made in the vault app show up after the next unlock or restart, as before.
- **What it does not stop.** Every program that runs as this macOS user can read the Keychain item, and with it the whole vault: an agent shell without the sandbox, and also a sandboxed Claude turn (measured). Approvals, host checks and pins do not help against that. Use it only when you accept this. Without the opt-in, `keychain_service` stays refused. The rule that refuses plaintext modes (`unattended`, keyfile, `gdrive`) next to unsandboxed profiles is unchanged.

**Which page hosts fit an entry.**

- The entry URL's host (`www.` ignored) and its subdomains, https only: an entry for `example.com` also fits `login.example.com`, never `evilexample.com`. An entry for `login.example.com` does not fit `example.com`. Logins work only on port 443: an address with another port (`https://nas.example.com:8443`) fits no page, and the owner gets a message that says so.
- No subdomains below a public suffix (`co.il`, `co.kr`) or a shared host where anybody can get a name (`github.io`, `wordpress.com`, `zendesk.com`, `*.amazonaws.com`, and so on). There an entry fits only its exact host; add a login page such as `app.netlify.com` as a host alias. The rules are the full Public Suffix List (ICANN and private; `vendor/public-suffixes.txt`, MPL-2.0, version in the file) plus a short hand list in `src/broker/entry-select.mjs` and `chrome_login.py`. Update the list with `node scripts/build-public-suffixes.mjs`, then run the setup again.
- When the list is missing or damaged, no entry fits a subdomain, only its exact hosts; `check-config` and the log say so. A `chrome_login.py` copied by hand has no list inside, so it does the same: let the setup command install it.
- **Level `none` runs without asking only on the entry's own exact host** (URL host or `AngeliaHosts`). On a subdomain or an alias host it asks once per page host and then keeps that approval for 8 hours (`window:8h`), whatever the default level is.
- `AngeliaHosts` (a field on the vault entry) lists more exact hosts, as before.
- `host_aliases` in the policy gives one exact entry title more domains, with their subdomains. It applies to every entry with that title (two entries named `Bank-Main` both get it); the approval message then lists both, with user name and site:

```yaml
host_aliases:
  "Bank-Main": [mybank.example, mybank-login.example]
```

  The action must name `"$ENTRY#AngeliaAliases?"` in its `secrets`, so its script can check the same domains. That needs `host_arg`; without this ref, `chrome_login.py` fills only on the entry's exact hosts. A public suffix (`co.kr`) is refused as an alias. The broker fills that value from the policy, never from the vault. `/secret policy` shows aliases but cannot change them.
- Entries that hold exactly the page host win over subdomain fits. If several still fit, the owner picks by number. The approval message shows the real host of the page. The script fills only a tab that is on exactly that host.

## Systemd Socket Activation

When `systemd` passes `LISTEN_PID` and `LISTEN_FDS >= 2`, `LISTEN_FDNAMES` must explicitly map both sockets (the broker fails closed with no positional fallback):

- Agent socket name: `agent` or `angelia-secrets-agent.socket`
- Admin socket name: `admin` or `angelia-secrets-admin.socket`

The broker clears `LISTEN_PID`/`LISTEN_FDS`/`LISTEN_FDNAMES` from its environment once it has taken the fds. systemd passes fds 3/4 without `FD_CLOEXEC`, so on Linux every action launch goes through a `python3 -I` shim that closes all fds above stdio (above fd 3 for `inject: fd`) before `exec`.

## Which mode to use

- **macOS (one user runs everything): Mode A is the only mode; set `mode: "local"`.** It runs as that one non-root user: `check-config` reports a root daemon as an error and a `policy.runner` user as a warning on macOS (runner users, root notice scripts and env exports for another user are Linux only). No separate user and no sudo. Secrets never enter a model turn: agents see secret names and action results only, and pinned scripts get the values on stdin/fd. It does not stop a hostile agent running as the same user from reading the vault key; `check-config` refuses unattended Mode A when any profile runs without the sandbox (use `unlock: "sealed"` then).
- **No vault file yet, with an install by hand in Mode A?** `/secret unlock` never makes one. Either make a new file in the format KDBX 4 at `vault.path` with a KeePass app (then `chmod 600`), or let the [setup](docs/setup.md) make everything: first take the `secrets` block out of the routing table, accept that, and move your policy file away.
- **Mode A Keychain** (`vault.keychain_service`) is refused unless the owner sets `vault.keychain_readable_by_same_user: true` in the policy file, or sends `/secret auto-unlock on`; see [Easy logins on macOS](#easy-logins-on-macos). No plugin config turns it on: the old `keychain_sandbox_blocks_securityd` override stays rejected.
- **Linux servers: Mode C, the separate-user broker** (`deploy/install-broker.sh`), which also closes the hostile-agent case. Verified live.
- **macOS has no separate-user broker** (removed). **Upgrade note:** a macOS policy that still has `transport.daemon_launchd_label` no longer loads, so local mode will not start until you delete that line. An unset `mode` still means `"broker"`; on macOS set `mode: "local"`. `check-config` reports `mode: "broker"` on macOS as an error, the broker binary and `deploy/install-broker.sh` refuse to start there, and `transport.daemon_launchd_label` is refused. A signed helper app with a Keychain item only it can open (Touch ID per use) is the planned same-user boundary for macOS.

## Installing

`sudo deploy/install-broker.sh` installs the broker on Linux. On macOS it exits with an error (Mode A needs no installer).

Clone the release **as root** (for example `sudo git clone https://github.com/korengast/angelia-plugin-secrets /opt/src/angelia-plugin-secrets`) and run the installer from there. As root, the installer refuses a source tree or installer that is not root-owned on a root-owned path: an agent turn running as the angelia user could otherwise edit the checkout before you run `sudo`.

The installer, run as root:

- Parse the whole script before running any of it, and use a fixed `PATH`. Python runs with `-I` (`/usr/bin/python3`).
- Copy the source tree once (no symlinks, `O_NOFOLLOW`) into a root-only temp dir, and read only that copy afterwards.
- Create missing parents with explicit modes (not the `umask 077`), and refuse any existing parent that is a symlink, not owned by root, or group/world writable.
- Replace files with temp file + `rename`, and refuse symlinks at every destination.
- Fail before any change when the `--angelia-user` account does not exist.
- Write the admin CLI wrapper as `#!/bin/sh` + `exec /usr/bin/env -i ...` with a fixed admin socket path, so nothing from the caller's environment (`NODE_OPTIONS`, socket override) reaches the root CLI.
- Check every existing parent directory before the first change (preflight), and restore the old code tree if the swap fails.
- `--prefix` is for unprivileged test installs only; as root it is refused.

**Linux** (systemd, `/opt/angelia-secrets`, `/etc/angelia-secrets`, `/var/lib/angelia-secrets`): the broker runs as `angelia-secrets` with socket activation; actions run as `angelia-secrets-run`. `--node-bin` must be a root-owned file on a root-owned path (for example `/usr/bin/node`; nvm or home installs are refused). Run the Angelia daemon as a root-owned system unit (`angelia-daemon.service.example`, logs to the journal). `--daemon` installs that unit, and does not start it: it refuses, before any change, when another user than root can change the Node.js program, `/usr/bin/angelia` or `/etc/angelia/routing.yaml` (each folder and link on the way counts), when a drop-in of the unit sets a program, an environment or a protection, or when the unit file is not its own. It also installs `/usr/local/sbin/angelia-daemon`: `on` moves a running setup from Angelia's user service to this unit and goes back by itself when the unit does not run, `off` goes back, `run <command>` runs a command as the daemon's user with the unit's paths.

**What an agent's sandbox must not reach.** All agents and the daemon run as one user, so a socket of that user that can start a program is a way out of the sandbox. Claude Code's sandbox on Linux blocks every unix socket, until a profile sets `allowAllUnixSockets`. A profile with logins needs that setting for the broker's socket, and then all sockets are open to it (a list of paths in `allowUnixSockets` has no effect on Linux). So the sockets themselves must be out of reach:

| Socket | Closed by |
|---|---|
| Angelia's tmux server | the unit's `TMUX_TMPDIR` puts it in `~/.angelia/tui`, which Angelia's deny rules hide in each sandbox |
| other tmux servers, a desktop, an ssh-agent in `/tmp` | `PrivateTmp=yes` |
| systemd's user manager, its D-Bus, `gpg-agent`, `ssh-agent` in `/run/user` | `InaccessiblePaths=` |
| `screen` (`/run/screen`), docker, containerd, podman, incus, lxd, snapd, tailscaled, the VNC desktop of Angelia's server guide | `InaccessiblePaths=` |
| systemd's own socket, the broker's admin socket, the login socket | root or the broker's user only |
| the system D-Bus | open: polkit gives this user no rights there; never add a polkit rule for it |
| Angelia's API, the broker's agent socket, the turn-origin socket | open: each needs the chat's own token, and the daemon's routes check the process |
| the session socket | open to all agents of this user: the session id is the key |

A background service of another agent program (for example grok's `~/.grok/leader*.sock`) is not in this list of closed ones: do not run one on such a server. A script of a job timer has the normal `/tmp`, and the daemon does not see files there. `docs/linux-guide.md` has the check that each profile must pass. The new code tree is built aside and moved in with two renames (the old tree is restored if the second fails), and a running broker is restarted (`systemctl try-restart`). On a real install the agent group must exist and contain the angelia user; the angelia home comes from `getent passwd`.


**Known limit: daemon replacement.** The broker trusts the daemon process (by service manager PID and process identity), not the code it runs. If the angelia user can change the daemon's code or config and restart it, an agent turn becomes the trusted daemon: it can approve non-2FA approvals, answer turn-origin checks and claim drops (it still cannot read the vault, and 2FA still holds). Code cannot close this; the install must:
  - Install `angelia` root-owned, in a tree the angelia user cannot write: Linux `npm install -g --ignore-scripts --prefix /usr angelia-gateway` as root (`/usr/bin/angelia`, used by `angelia-daemon.service.example`, which also sets `NotifyAccess=none`, `ProtectSystem=strict` and `NoNewPrivileges`). Never the angelia home, nvm, or a user-writable `/usr/local`.
  - Keep `routing.yaml` and the daemon config root-owned and not writable by the angelia user (`chown root:angelia`, mode `0640`); keep only state (sessions, logs) writable.
  - Give the angelia user no rights over the unit: no polkit rule or sudo entry for `systemctl restart angelia`.
  - Require 2FA for every secret release where this cannot be met.
- **TOTP seed at rest (not encrypted with the vault key, by design).** The 2FA store (`2fa.json`, mode 0600, owned by the broker user, outside git and workspaces) holds the TOTP seed in base32. It is not encrypted with a key from the vault unlock, for three reasons. (1) In `sealed` mode the vault is locked after every start until the owner unlocks it, and 2FA must work while it is locked: an `ask-2fa` approval is checked before the vault is needed, and the lockout reset and enrollment run from the admin socket. (2) The vault re-locks itself (`auto_relock_minutes`) between the approval request and the owner's code, so a vault-derived key would be gone when the code is checked. (3) In `unattended` mode the vault key comes from a keyfile in the same state directory, so it would add no protection. The seed is guarded by the file mode and the broker user boundary (Mode C), or the owner's own account (Mode A). Passkeys store only public keys. Prefer a passkey where the device supports it.
- **Linux non-root broker:** a notice script runs as the broker user (`angelia-secrets`), not the runner user, with no runner lock and no sandbox (the broker has no CAP_SETUID). Keep the notice script small, root-owned and pinned; it never gets vault data, only the notice line.

Daemon identity: every daemon-only request is checked against the process that is the daemon now, not its PID and not a time. A process identity is the PID plus a generation that no later process with that PID shares: the start time in clock ticks since boot on Linux, read while the peer's pidfd (`SO_PEERPIDFD`) shows the connecting process alive. The peer identity is read for each request. A request is also refused when its connection was accepted before the broker first saw the current daemon process (monotonic clock; the broker checks the daemon every 2 s and at start), or was accepted from the listen backlog at start-up (an accept sequence number, not a time). The plugin client retries such a `403 … reconnect` once on a new connection. The plugin opens one connection per request, so a new daemon process is accepted within about 2 s of its start. The daemon's identity is read between two MainPID lookups that must agree, and cached with them (2 s). A clock step changes nothing. If any part is unavailable (older kernel, helper error), the request is refused.

Turn-origin relay: the broker asks the daemon about a chat or an owner-turn grant by queueing the question. The secrets plugin in the daemon collects it with `POST /daemon/origin/poll` and answers with `POST /daemon/origin/answer`; both are daemon-only requests, checked as above. The plugin answers from routing.yaml `turn_origin.socket.path` only when that listener is its own process by identity, proved before any token is sent (`SO_PEERPIDFD` of the listener). Known limit: the check proves "this daemon process listens", not which of its sockets it is; the daemon's other sockets answer the same turn-origin routes or nothing. Without an answer within 8 s, the chat call is refused. At most 4 checks may wait per chat and token. Under a flood of failed daemon-route attempts, the daemon can get `429` for a while (denial of service only; it fails closed). Each chat check costs a few Python starts.

Inherited listen fds: Node marks fds 3 and 4 close-on-exec (FD_CLOEXEC) at start-up, so no child the broker spawns (systemctl, id, getent, helpers) inherits them; this is the control. On Linux, action runners and notice scripts also go through an fd-closing shim as a second layer.

Turn-origin contract (known limits, to confirm against the Angelia daemon): a session check passes on HTTP 200 from the daemon process, so the daemon must not answer 200 for an unknown token on any of its sockets. A client of `agent.sock` can make the daemon's own requests wait or get `429` by flooding daemon routes, and can fill one chat's origin queue with false tokens (denial of service only; every path fails closed). A per-UID limit before the identity helper needs the peer UID in-process, which Node does not give.

`export-angelia-env`: when the broker is privileged and the file belongs to the angelia user, the broker reads and writes the file in a child running as that user (on Linux through `setpriv`, which drops every capability), so a swapped directory cannot make root read or create files elsewhere.

## Login browser on Linux

`angelia-secrets login <entry|auto> <page address>` signs in on a Linux server and prints the address of a signed-in browser for Playwright. **To set it up, follow [docs/linux-guide.md](docs/linux-guide.md).** This section says how it works.

### The action and the command

```yaml
actions:
  web-login:
    builtin: login-browser      # instead of a script; needs the kdbx vault
    approval: [ask]             # or ask-2fa; nothing else can be set here
```

- **What is fixed.** The broker has no script to pin here: its own code (`src/broker/web-login.mjs`) sends one request to the login browser. The fields that it reads, the arguments and the limits are constants in `src/broker/login-action.mjs`.
- **Before the owner is asked:** the address must be `https`, port 443, in the form that a browser shows; the host must fit the entry (the same check as on macOS); the address may have at most 2048 characters and 30 parameters; the login browser must be there. A wrong host and a missing entry give the same answer.
- **The page.** The agent types this address, so the message shows its host and path in full, also random-looking parts. It counts the parameters and names every other host in them. A new page asks at every approval level, and `/secret pages` lists it. Only random values of `state`, `nonce` and a few others may differ on the next visit. A `SAMLRequest` is new each time, so such an address is a new page each time, and the owner is asked again. The login browser compares the page again just before the first fill. After that, the site leads to its own next step (same scheme, host and port).
- **Levels, windows, money tags, twins** and the message work as for every entry action.
- **Values** go from the vault into that one request over the socket. They are not in arguments, environment, files, logs or the audit. In the broker they become JavaScript texts for that request, and Node cannot clear a text, so old copies can stay in its memory. Only root and the broker's user can read that memory.
- **One-time codes.** The broker makes the codes for the next two minutes just before it sends the request, and the login browser uses the one that is valid when the site asks. So the seed stays in the broker, and there is no way back into the broker from the user that runs Chrome. The agent sees no code. There is no `totp` command here: a code alone would have no page to go to.
- **Selectors** come only from custom fields of the entry: `AngeliaUserSelector`, `AngeliaPasswordSelector`, `AngeliaCodeSelector`, `AngeliaSubmitSelector`, `AngeliaSuccessSelector`. Most entries need none. An error says which one to add, with the command: `sudo angelia-secrets-admin field <entry> <field> '<selector>'`. It takes only these five and `AngeliaHosts`. The chat form does not have them: `/secret set` makes or replaces a whole login, and a selector is found out later, on the server.
- **An extra step** (CAPTCHA, "verify it's you", a code by SMS or e-mail, a yes on a phone): `extra_step`, the browser closes, no session. The login browser knows it by a visible CAPTCHA frame, a lone code box, or a sentence in the title or a heading that asks for the act, such as "Enter the verification code" (English and Hebrew; `EXTRA_STEP` in `src/login-browser/page-scripts.mjs`). A heading such as "Security check" or "Two-factor authentication" alone does not count, because a signed-in page can have it. This is a guess. A step that it does not know counts as signed in with `confirmed: false`, and the command tells the agent to look. `AngeliaSuccessSelector` decides both cases.
- **One after another.** Logins wait for each other in the broker: per profile, one runs and one waits, and a third gets an error at once. The values are read when the turn comes. A vault that was locked, or a policy that changed, during the wait ends the login.
- **A one-time code goes out once.** A second login with the same entry gets only codes of later periods, so it waits for the next one (after a restart of the broker this is forgotten). If that starts in more than a minute, the answer is `code_later` at once, before the owner is asked.
- **Sessions.** The broker remembers who asked for which session, in memory. `sessions` gives a profile only its own ids, because the id is what opens a session. After a restart of the broker the list is empty; the session itself still ends on time. `close` takes the id on stdin, or `all`: an id in the arguments would show in the process list to all profiles.
- **Result codes:** `src/cli/login-errors.mjs` has one sentence of advice for each.
- **Policy edits** from the chat are not possible in this mode: the policy belongs to root.

### The service

How it works: `angelia-login-browser` runs under its own user. For each login it starts Google Chrome with a new, empty profile, opens the exact login page, fills and submits. Only after that may anybody else use the browser, so nobody can prepare a trap in it.

**Install** (Ubuntu, no display needed). Install Google Chrome from the `.deb`, then:

```
sudo deploy/install-broker.sh --login-browser --enable
sudo deploy/install-broker.sh --uninstall-login-browser      # removes the service and its user, keeps the broker
```

- The first command installs the broker and the login browser in one run. You can run it again; a later run without `--login-browser` also renews the login browser. With `--enable` it ends with a real check in the unit: the network and memory rules are in force, one public name resolves, Chrome starts, and `chrome://sandbox` says that the sandbox is on. If the check fails, the installer says why in one line. A missing protection (network rules, limits, sandbox, an unsafe Chrome, or a Chrome that does not start) stops the login browser. For any other problem, such as DNS, it asks twice, warns and leaves it on. With `--login-browser` in the command, both end with an error.
- A run without `--login-browser` never fails because of Chrome: it updates the broker, stops the login browser and warns. The removal needs no Node.js, and also cleans up after an install that stopped half way. It deletes only an account that the installer made.
- Check it later: `sudo -u angelia-secrets node /opt/angelia-secrets/bin/angelia-login-browser.mjs --check-service`.
- The installer refuses a Chrome that anybody but root can change: the program, its folder, each folder above it, `/etc/opt/chrome` and `/usr/share/google-chrome`. It says what to do. The service repeats this check before each login (`chrome_unsafe`).
- Snap, flatpak and Chromium are not supported: Ubuntu's AppArmor rule that lets Chrome make its sandbox is for `/opt/google/chrome/chrome`.

**Socket.** `/run/angelia-secrets/login-browser.sock`, mode 0600, owned by the broker's user; the service also checks the peer's uid, so root is refused too. `POST /login`:

```
{ "entry": "<label>", "login_url": "https://...", "selectors": { "user", "password", "code", "submit", "success" },   (all selectors are optional)
  "values": { "user", "password", "codes": [{ "code", "not_before", "not_after" }] } }
```

The answer is `{ok: true, confirmed, steps, browser, session, expires_in_ms}` or `{ok: false, error: <fixed code>}` (the list is in `src/login-browser/request.mjs`). It never holds page text. The log has the result code and the time only. The caller sends one-time codes for the next minutes, not the TOTP seed: the seed never enters the user account that runs Chrome.

**What it checks.**

- **The page.** The URL must be `https` and in the browser's normal form. For the first fill the whole address counts, with the rule of the broker's page approval (`src/broker/login-pages.mjs`): path, query and fragment are the same text, and only random values of `state`, `nonce` and a few others may differ. The page call that fills checks the address again, in a JavaScript world that the page cannot reach. A redirect to another page gives `wrong_path` or `wrong_page`: put the final login URL in the entry. After the first fill the site itself leads to its next step, so step two and the code page must be on the same scheme, host and port, on any path.
- **The fields.** The password goes only into a password box, and each value goes out once. A text box counts as the user box when its `autocomplete`, `type=email`, `name` or `id` says so. For any other box, the entry needs a `user` selector.
- **The result.** `login_rejected`, `code_rejected` and so on when the site still shows a login box, and `extra_step` for a page that looks like a CAPTCHA or one more proof. Without a `success` selector, any other page with no login box counts as signed in, and `confirmed` is `false`. With the selector, only a visible match is a success.
- **A new page after the login.** The scripts of the login page can still hold the password in a variable. So the service leaves that page, ends pop-ups, workers and all page processes, clears the history, and loads the site's last address again with a plain GET. It stops with `check_incomplete` if that is not a new document, or if anything else was loaded in between. Nobody gets the browser before that. A site that then asks for a login again gives `session_lost` (it kept the session only in the page, or its last address works one time only). This happens two times: before the check below, and after it.
- **The password afterwards.** On this new state, the service looks for the password in cookies, localStorage, sessionStorage, IndexedDB, Cache Storage, private files (OPFS), page text, attributes and input boxes, in each frame and on each site that the login passed through. Found: `password_exposed`. Not able to finish: `check_incomplete`. In both cases the browser closes. The search itself brings the password into the page processes, so these end too, and the address loads once more (one more GET, about 3 seconds). On that last page, the service looks again at cookies, storage events and addresses only.
- **What stays in memory.** No page process that the agent can use has ever had the password; CI searches their memory after the login and after more page loads. Chrome's browser process can still hold old copies until the session ends, and Chrome gives no way to clear them. The service clears its own buffers and drops its texts, but Node cannot overwrite a text, so old copies can stay there too. Only root and the login user can read this memory, and no allowed command of the agent does.
- **Limits.** One login at a time and two open sessions; 2 minutes for a login, 2 GB for all browsers together, no swap. A new login closes the session that is idle for the longest time. If a client uses each of them, the answer is `busy`. While an old profile cannot be removed, the answer is `profile_left`.

**The unit.** Chrome does not start under the broker's hardening, so this unit allows user, pid and network namespaces and nothing more. Chrome's own sandbox stays on: each login reads `chrome://sandbox` first and stops with `sandbox_off`. Chrome is driven over a pipe, never a debug port. Profiles live in `/run/angelia-login-browser` (memory, mode 0700); they are removed after each login, and by systemd after a crash. No core dumps, no crash reports. 

**Network.** A page in this browser cannot reach loopback, link-local or private addresses (10/8, 172.16/12, 192.168/16, 100.64/10, fc00::/7), and not the addresses that the server had at the last run of the installer. No loopback address is open, not even systemd-resolved at 127.0.0.53: the unit asks the real DNS servers from `/run/systemd/resolve/resolv.conf` (without systemd-resolved, from `/etc/resolv.conf`). If a DNS server has a private address, the installer allows that address and says so. **All ports of that DNS server are then open to web pages**, for example the admin page of a router. A DNS server on this server itself or on a link-local address stays blocked, with a warning; without another one, the check says `dns_failed`. After a change of the DNS server, run the installer again. Two more gaps: a public address that the provider maps to the server from outside (NAT) is not visible to the installer, and an address that the server gets later is not in the list until the next run. Block those in the provider's firewall. To allow a login page on a private address, name that one address (all its ports open):

```
sudo mkdir -p /etc/systemd/system/angelia-login-browser.service.d
printf '[Service]\nIPAddressAllow=10.1.2.3\n' | sudo tee /etc/systemd/system/angelia-login-browser.service.d/network.conf
sudo systemctl daemon-reload && sudo systemctl restart angelia-login-browser.service
```

**`ProtectKernelTunables=no`** is set in `angelia-daemon.service.example`: with `yes`, `bwrap` cannot mount its own `/proc` in the unit, and no agent sandbox starts. The daemon has no root rights, so the kernel settings stay closed to it.

**`MemoryPressureWatch=off`** is set in this unit and in `angelia-daemon.service.example`. With `ProtectControlGroups=yes`, systemd binds the unit's `memory.pressure` file into its mounts. A process that keeps those mounts after its cgroup is gone (a tmux server that outlives the restart of its unit) can then start no `bwrap` sandbox (`Can't bind mount ... memory.pressure: Invalid argument`). If you already run Angelia as a system unit, add the line, restart it, and open new panes once. In the unit of this repo a restart also ends the panes, so there it is only a precaution.

**Limits, and what is not tested.** No real site was used: bot checks, CAPTCHA, passkeys and sites that refuse headless Chrome are open. A login form inside a frame is not supported. The password check misses a password that the site encrypts, splits or encodes in another way, that a frame which is gone kept in its own (partitioned) storage, or that the page writes after the check. A site can also send the password back from its server to the new page in a form that the check does not know. A very short password can match other text and stop the login.

### The agent's side

After a login, the agent works in that browser with its normal tool, Playwright. There is nothing to start and no port:

```python
SOCKET = "/run/angelia-secrets/login-session.sock"
browser = p.chromium.connect_over_cdp(f"ws+unix:{SOCKET}:/session/{session}")   # the session id comes from the login
page = browser.contexts[0].pages[0]                                              # the signed-in tab
```

Tested with Python Playwright 1.65.3. The `ws+unix:` address works because Playwright gives it to the `ws` library as it is; Playwright's own documentation does not name it. A CI job tries the newest Playwright, as a warning only. If a version stops taking the address, `connect_over_cdp` fails at once with an error about the URL or its protocol, and the service log has no `session connected` line. Then stay on 1.65.3. Do not put a TCP relay in front of the socket: each local user could use it.

**Who gets in.** The socket belongs to the agent's user (`--angelia-user`), mode 0600, and the service checks the uid of each connection. Other local users, the broker and root are refused. A session exists only after its login is done: there is nothing to connect to before or during a login. All agents that run under this one user can use a session if they know its id.

**What the agent can do.** `goto`, click, fill, type, select, drag, text, content, wait, screenshot, `evaluate`, frames, workers, dialogs, pop-ups, new tabs, response bodies, init scripts, `expose_function`, upload of its own files (Playwright sends the bytes; up to about 20 MB). Downloads work, and a PDF is a download too. The file is on the login user's side, so fetch it, one time:

```python
with page.expect_download() as d: page.click("#invoice")
guid = os.path.basename(d.value.path())        # d.value.save_as() does not work
subprocess.run(["curl", "-sS", "--fail", "--unix-socket", SOCKET, "-o", "invoice.pdf", f"http://x/session/{session}/download/{guid}"], check=True)
```

**What it cannot do.** The filter is an allowlist of commands, parameters and events (`src/login-browser/cdp-filter.mjs`). Everything else gives `Refused by the login browser: <method>`, and one log line with the method name.

| Refused | Why |
|---|---|
| `cookies()`, `storage_state()`, `context.request`; network events have only the fields that Playwright reads, without cookie headers | The agent uses the session. It does not need a copy that works elsewhere and outlives the browser. Page scripts still see cookies that are not `HttpOnly`, and localStorage. For a request with the session, use `page.evaluate("fetch(...)")` |
| `new_context()` | A context can have its own proxy and ignore certificates, and it is not signed in |
| `route()`, extra headers, offline mode, `pdf()`, video, tracing, `new_cdp_session()` | Not needed for ordinary page work. Each opens a part of the protocol that needs its own review |
| `file:`, `chrome:`, `devtools:`, `view-source:`, `javascript:`, `data:` and extension addresses | Files of the login user, and Chrome's own pages |
| Memory, heap, debugger, profiler, tracing, system information | Freed memory of Chrome's browser process can still hold the password |
| Upload by path on the server, `Browser.close` | Files of the login user; use the close request below |

**Life of a session.** One client at a time (`in_use`). After a drop, connect again; scripts and settings of the client before are gone, the tabs stay. The session ends 30 minutes after the login, or when the agent closes it:

```
curl -X POST --unix-socket /run/angelia-secrets/login-session.sock http://x/session/<id>/close
curl         --unix-socket /run/angelia-secrets/login-session.sock http://x/session/<id>           # { ok, connected, expires_in_ms }
```

The reason text of the closed WebSocket, and later the answer `session_<reason>`, say why it ended (`session_<reason>` is also the HTTP error when it ends before the connection is made): `closed`, `expired`, `replaced` (a new login needed the place and this one was idle), `browser_closed`, `too_much_data`, `left_the_web`, `internal`, `service_stopped`. These end only the connection: `too_slow` (the client read nothing for 30 seconds), `bad_message`, `message_too_large`.

**Limits.**

- One message: 32 MB, 1 million JSON parts, and 20,000 JSON shapes. A part is each `{`, `[` and `,` outside a text. A shape is each different start of an object, up to and with a name: `{"a":1,"b":2}` has two. The service counts both before it parses. An answer over a limit is an error for that call only. A message of the client over a limit ends its connection.
  - Cost: in about 130 kinds of JSON made to be slow, the slowest under all limits took 0.8 s and the process grew by at most 220 MB (Node 26 on a Mac). A plain list at the limit takes less than 0.1 s. All sessions and a running login wait that long, for each such message, and many of them in a row add up.
  - Room: an `aria_snapshot()` has about 27 parts for each table cell with a link, so about 36,000 of these fit; 10,000 rows with 10 named fields are 330,000 parts. Playwright sends the names of a page's objects and attributes as values, so its answers had at most 12 shapes, also with 100,000 different names.
- After a client's message over 1 MB, the service reads the next one after 50 ms for each MB, so that other sessions get their turn. Answers of a page have no such rest, because the tab checks use the same connection to the browser.
- 20 tabs, pop-ups included. A pop-up over the limit is closed after 250 ms. If the client has not let it run by then (Playwright does this by itself), the call that opened it may never get an answer; only that call is affected.
- 64 MB for one download, 128 MB for all.
- The whole folder of the browser: 400 MB, or half of the free space at the login if that is less. Each file and folder counts as 4 KB more. The service looks every 2 seconds, so this limit acts after the write: a fast page can pass it for a moment.

All of it is memory. When a client is slow, the service stops reading from its browser, so nothing piles up. A page can still use much processor time or start many threads; that can slow down other sessions until its session ends.

**What the agent still can do with a session:** everything that the signed-in user can do on that site, also change settings there. That is the purpose. It cannot reach the login page of a later login: each login has its own new browser.

**Who decides what:** the broker decides which exact URL is approved; the service only checks that the URL is well formed and that the browser is on it.

**Tests.** In a pull request, CI runs the login browser jobs only when a file that they test changed. Any other code change runs only the part `broker`. Without a code change they show as skipped. On `main` and in a run by hand they always run; a run by hand can also start only `broker` on Ubuntu 26.04 (`gh workflow run ci.yml --ref <branch> -f only='broker on ubuntu-26.04'`). `test/login-browser.test.mjs` and `test/login-session.test.mjs` (the allowlist as one table) run everywhere. CI runs `test/login-browser-chrome.test.mjs` (page flow), `test/login-session-chrome.test.mjs` (attacks and Python Playwright) and `ci/login-browser-system.mjs` (installer, unit, users, the agent's account, sandbox, crashes, and the whole way from the agent's command to Playwright with a test daemon) with Google Chrome on Ubuntu 24.04 and 26.04. On a Mac: `ANGELIA_LOGIN_TEST_CHROME=<Playwright's Chrome for Testing> node --test test/login-browser-chrome.test.mjs test/login-session-chrome.test.mjs`; add `ANGELIA_TEST_PLAYWRIGHT_PYTHON=<python with playwright>` for the Playwright test.

## Broker CLI Flags

- `--policy <path>` (env `ANGELIA_SECRETS_POLICY`, default `/etc/angelia-secrets/policy.yaml`)
- `--state-dir <path>` (env `ANGELIA_SECRETS_STATE_DIR`, default `/var/lib/angelia-secrets`)
- `--agent-socket <path>` (env `ANGELIA_SECRETS_AGENT_SOCKET`, default `/run/angelia-secrets/agent.sock`)
- `--admin-socket <path>` (env `ANGELIA_SECRETS_ADMIN_SOCKET`, default `/run/angelia-secrets/admin.sock`)
- `--staging-dir <path>` (env `ANGELIA_SECRETS_STAGING_DIR`)
- `--agent-group <name>` (env `ANGELIA_SECRETS_AGENT_GROUP`)
- `--workspace-dir <path>` (repeatable; env `ANGELIA_SECRETS_WORKSPACE_DIRS`)
- `--2fa-port <port>` (whole number 0-65535; `0` picks a free port)

Flags are parsed with `node:util` `parseArgs` in strict mode: an unknown flag, a stray argument, a value flag with no value (`--policy` at the end, or followed by another flag), an empty value, a value on a boolean flag, or a port such as `123abc`, `1e3` or `65536` stops the broker with an error.

Development / test overrides (do not use in production):

- `--no-policy-root-check`
- `--no-socket-parent-check`
- `--no-main-pid-check` (accepted for compatibility with a warning; it has no effect since the daemon-process binding, and `/daemon/*` and `/owner/*` stay bound to the daemon process)
- `--insecure-no-chat-auth`
- `--no-distinct-runner-check`
- `--allow-no-cgroup`
- `--allow-empty-workspace-dirs`

## Development

```bash
npm test
npm run lint
```

## Licence

MIT (`LICENSE`), with one exception: the public suffix list in `vendor/public-suffixes.txt` is under MPL-2.0. The licences of the code in `vendor/kdbxweb.mjs` are in `vendor/kdbxweb.LICENSE`.
