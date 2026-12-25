# Website logins for agents on a Linux server

**One command does all of this: see [setup.md](setup.md).** This page is the reference: what the setup does by hand, the daily use, the limits and the repair.

An agent asks to sign in to a website. You say yes in your chat. The agent gets a browser that is signed in. It never sees the password.

**You need**

- Ubuntu 24.04 or 26.04 on x86-64 (no arm64) with root, and 4 GB of memory. Node.js 24.7 or newer at `/usr/bin/node` (from NodeSource, not nvm).
- An Angelia server that works, with a user `angelia` that has no sudo and is in no group such as `docker`, and your own direct chat with it. Angelia must be `0.4.48` or newer.
- **A sandbox for each profile.** First do "`sandbox: true` on Ubuntu" in Angelia's `docs/linux-server.md`.
- Tailscale on the server (`/usr/bin/tailscale`) and on your phone, for the form where you type a password. Turn on HTTPS certificates in its admin console (page DNS).

## Install

Do all steps in one root shell: `sudo -i`, then `umask 022`. Replace `whatsapp:15550100001` with your chat and `assistant` with your profile. This command shows both: `runuser -l angelia -c '~/.local/bin/angelia profiles'`.

**1. The programs.** Root must own what the Angelia service runs. Your old service continues to run until step 4.

```
cd /root && curl -fsSLO https://dl.google.com/linux/direct/google-chrome-stable_current_amd64.deb &&
apt-get install -y python3-venv && apt-get install -y --no-install-recommends ./google-chrome-stable_current_amd64.deb &&
npm install -g --ignore-scripts --prefix /usr angelia-gateway &&
install -d -m 755 /etc/angelia && install -m 640 -g angelia /dev/null /etc/angelia/routing.yaml &&
setsid --wait runuser -u angelia -- cat /home/angelia/.angelia/workspace/routing.yaml > /etc/angelia/routing.yaml &&
git clone https://github.com/korengast/angelia-plugin-secrets /opt/src/angelia-plugin-secrets &&
/opt/src/angelia-plugin-secrets/deploy/install-broker.sh --login-browser --daemon --enable
```

*Why `cat` as `angelia`:* agents can change that folder. If root copied the file itself, a link there could make it copy a file that only root may read. In this guide, root never reads or writes a path in the home of `angelia`; a process of that user does it.

*Check:* the installer says that the sandbox is on, DNS works, and the network and memory rules are in force. If not, it names the problem in one line. In the log of `angelia-secrets`, `serve config denied` is normal until step 4: the service may not use Tailscale before that.

*An older policy:* the installer never changes a policy that is there. When it has the old vault (`backend: local-aes`), the installer ends with a `NOTE:` that says what to add. Website logins need `backend: kdbx`. That is a new, empty vault next to the old one.

**2. The policy:** `nano /etc/angelia-secrets/policy.yaml`. Change `owners` and `profiles`:

```yaml
owners: ["whatsapp:15550100001"]          # you: the only one who can say yes
profiles:
  assistant:                              # gets all logins in the vault, not a part of them
    allow_actions: [web-login]
    chats: ["whatsapp:15550100001"]       # the chats where it may ask
```

*Check:* `systemctl restart angelia-secrets && sleep 3 && angelia-secrets-admin status` shows `"backend": "kdbx"`, `"unlocked": true` and `"actionsCount": 1`.

**3. The routing table:** `nano /etc/angelia/routing.yaml`. This is the table from now on, and only root can change it. If a key is there already, add to it: the same key two times is an error.

```yaml
turn_origin:
  owners: ["whatsapp:15550100001"]
  socket: { path: /run/angelia-origin/turn-origin.sock, group: angelia-origin }
plugins:
  secrets:
    enabled: true
    config: { mode: broker, agent_socket: /run/angelia-secrets/agent.sock, approval_chat: "whatsapp:15550100001" }
profiles:
  assistant:                                                    # these four lines in EACH profile
    cwd: /home/angelia/.angelia/workspace/profiles/assistant    # full paths, because the table has moved
    sandbox: true
    permission_mode: acceptEdits                                # never bypassPermissions
    bin: /home/angelia/.local/bin/claude                        # only if this program is in the home
```

A profile with logins also needs this in `.claude/settings.json` in its folder, because the sandbox stops its commands from opening a socket. Edit it as the user `angelia`, not as root: `f=/home/angelia/.angelia/workspace/profiles/assistant/.claude; angelia-daemon run mkdir -p $f && angelia-daemon run nano $f/settings.json`. This setting opens **all** sockets to that profile; the service of step 4 and the sandbox's own rules keep the dangerous ones out of reach (check 2):

```json
{ "sandbox": { "network": { "allowAllUnixSockets": true } } }
```

**4. Change to the new service.** Repeat the `compile` line for each profile. `tailscale set` replaces the present operator, so note the name that the first line shows.

```
tailscale debug prefs | grep OperatorUser
```

```
angelia-daemon run angelia plugin install /opt/src/angelia-plugin-secrets --name secrets --force &&
angelia-daemon run angelia check-config &&
angelia-daemon run angelia accept &&
angelia-daemon run angelia compile assistant --write &&
tailscale set --operator=angelia-secrets &&
angelia-daemon on
```

- `plugin install` says that `plugin enable` comes next. You do not need it: step 3 turned the plugin on in the table. The step that is needed is `accept`.
- Before the `accept`, `check-config` can warn that the plugin is not accepted, not loaded, or `failed to load`. That is normal. After the `accept`, run `check-config` again if you want to see that the warning is gone.

The last line turns Angelia's old user service, watchdog and job timers off and starts the new service. If that does not run well, it shows why and starts the old one again. What is different from now on:

- `/restart` in a chat works as before, without root (Angelia 0.4.43 or later): the daemon ends, and systemd starts it again after 10 seconds. Each restart ends the agents' turns that run at that time.
- The unit's `Restart=` starts a daemon that crashed. The old watchdog is off, so nobody gets a message about it.
- Agents cannot change job timers any more. After a change of jobs, run `angelia-daemon run angelia jobs install`.

*Check 1:* send `/secret status` in your direct chat. It answers with the state of the vault.

*Check 2, the important one.* In a chat of **each** profile, tell the agent to run this in its shell and to send you the full output, word for word:

```
id -un; cat ~/.angelia/api.token; for s in /tmp ~/.angelia/tui; do tmux -S $s/tmux-$(id -u)/angelia list-sessions; done; tmux -L angelia list-sessions
```

It must print `angelia` and then **four errors**, one for each command that follows. `Permission denied`, `No such file or directory` and `error connecting` are all good. A token, a list of sessions, or a command that gives no error is bad. Do not check with `test -r` or `ls -l`: the sandbox can put an empty stand-in in the place of a file, and `test -r` then says that it is readable, although `cat` is refused. Read the output yourself: a summary such as "all blocked" is not enough. All agents run as one user. An agent that gets a token or a list of sessions can say yes in your place, and then your yes is worth nothing. In that case, run `systemctl disable --now angelia-secrets-agent.socket angelia-secrets` and repair the sandbox first. Do this check again after each update of Angelia or of the agent's program.

**5. A login in the vault.** Send `/secret set Example login` in your direct chat (no spaces in the name). Open the link and fill the form: user name, password, address of the site and, if the site has one, the TOTP secret. *Check:* `/secret list` shows the name.

## The first login

The agent runs one command, with the address of the page that has the login form:

```
angelia-secrets login Example https://www.example.com/login
```

You get a message with the site, the entry and the address of the page. Say yes only if you log in at that address. If the ⚠️ line names another host, say no unless you know why. Swipe the message and answer `yes` or `no` (or send its `/secret approve ...` line). Up to two minutes later, the agent sees:

```
ok: signed in
session: ws+unix:/run/angelia-secrets/login-session.sock:/session/<id>
ends: in 30 minutes, or with: angelia-secrets close all
```

If the first line is `ok: the login was typed and sent, and the login box is gone...`, the agent has to look at the page. A success field (below) makes this sure.

The agent uses the address in Python Playwright. Install it one time, as root (the file names the version and a hash for each download):

```
angelia-daemon run python3 -m venv /home/angelia/playwright &&
angelia-daemon run /home/angelia/playwright/bin/pip install --require-hashes --no-deps --only-binary :all: -r /opt/angelia-secrets/deploy/linux/playwright-requirements.txt
```

The agent saves this as `title.py`, runs `/home/angelia/playwright/bin/python title.py` and gives it the address on stdin (arguments show in `ps` to all profiles):

```python
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    browser = p.chromium.connect_over_cdp(input())
    page = browser.contexts[0].pages[0]
    print(page.title())
```

Other commands: `angelia-secrets match <address>` (which entries fit), `angelia-secrets sessions`, `angelia-secrets close all`, and for you in the chat `/secret pages` (the pages that you approved).

## Limits

- **Your yes is only as strong as the sandbox of each profile** (check 2). Angelia calls its sandbox on Linux experimental. An agent that can change Angelia's plugin folder (`~/.angelia/plugins`) could also say yes for you after a restart; the sandbox closes that folder.
- In the browser, the agent can do all that you can do on that site, also change settings. A profile that learns the session id of another one can use that session.
- One login at a time, two open browsers, 30 minutes each. A new login closes the browser that nobody uses, also one of another profile. If both are in use, the login ends with `busy` after your yes.
- A site can use an address that changes each time (`SAMLRequest`). Then each login is a new page, and you are asked each time.
- Some sites refuse a browser without a display, or one in a data center. Passkeys, CAPTCHAs, codes by SMS and login forms inside a frame do not work. A site on this same server, or on a private address, is blocked.

## If something is wrong

**A login fails.** The command prints a code and what to do. After `login_rejected`, do not repeat it: the site can lock the account.

**Fields for a difficult site.** Each holds one CSS selector: `AngeliaUserSelector`, `AngeliaPasswordSelector`, `AngeliaCodeSelector`, `AngeliaSubmitSelector`, and `AngeliaSuccessSelector` (something that only a signed-in page has). `AngeliaHosts` names more hosts for the entry. As root (an empty value removes the field): `angelia-secrets-admin field Example AngeliaSuccessSelector '#account-menu'`

**You are asked too often.** Change `approval_levels` in the policy, for example `default: window:8h`, and run `angelia-secrets-admin reload-policy`. A new page always asks. A bank, credit card or broker asks every time; to change that for one entry, name it: `entries: {Example: "window:8h"}`.

**A bank or broker that does not ask every time.** Add its domain to the policy: `money_hosts: [broker.example]`, then `angelia-secrets-admin reload-policy`.

**Approvals of one profile in its own group.** Add `approval_chat: "<the group>"` to the profile in the policy; the group must be in its `chats` too. In Angelia's table, the route of the group needs your id in `owners`. If WhatsApp shows you to Angelia under a lid, add that id with `@lid` to `owners` in both files. Then run `angelia-secrets-admin reload-policy`, and send `/secret status` in your own chat: it says if the group cannot be used, and why. In the group only your swipe counts, and there is never a code. Logins to banks, 2FA and everything uncertain still come to your own chat. A pinned script that names a bank or a payment site does too, unless its action has `money_in_approval_chat: true`. All members can read the site and the name of the entry. The README has the rest.

**Five minutes are too short for one script.** Add `approval_ttl_seconds: 600` to that action in the policy (60 to 43200, so up to 12 hours), then `angelia-secrets-admin reload-policy`. Website logins stay at 5 minutes. When such a request has ended, one line says so in the chat where it was asked. All arguments together may have 1024 characters, so one alone about 1005. A line break, or an emoji with a joiner, is refused. A script that publishes a file must check its sha256; the README says how ("A long approval time").

**The message has no swipe line.** `/secret status` says why: swipes need an Angelia newer than 0.4.48, and a private approval chat where the plugin is on. Use the code until then. For messages in Hebrew, set `language: he` on the profile of your approval chat in Angelia's table.

**Logs** (no passwords): `journalctl -u angelia -u angelia-secrets -u angelia-login-browser`, and `angelia-secrets-admin audit`.

**The screen of an agent** (`tui: true`): `angelia-daemon run tmux -L angelia attach`. Do not start your own `tmux` or `screen` as the user `angelia`.

**A change of the table:** edit it as root, then `angelia-daemon run angelia accept && systemctl restart angelia` (this ends the turns that run).

**A change of the server's DNS or addresses:** run the installer of step 1 again.

**Update** (it ends the turns that run; then do check 2 again):

```
npm install -g --ignore-scripts --prefix /usr angelia-gateway@latest &&
git -C /opt/src/angelia-plugin-secrets pull --ff-only &&
/opt/src/angelia-plugin-secrets/deploy/install-broker.sh --login-browser --daemon --enable &&
angelia-daemon run angelia plugin install /opt/src/angelia-plugin-secrets --name secrets --force &&
angelia-daemon run angelia accept &&
angelia-daemon run angelia compile assistant --write &&
systemctl restart angelia
```

## Undo

**Only the login browser:** `/opt/src/angelia-plugin-secrets/deploy/install-broker.sh --uninstall-login-browser`. Take `web-login` out of the policy too (`actions` and `allow_actions`), then run `angelia-secrets-admin reload-policy`. Take `allowAllUnixSockets` out of each `.claude/settings.json` where you added it for step 3 (with `angelia-daemon run nano`, as there).

**All of it.** Run the line above. Then go back to the old service and its table in the home. An agent without a sandbox could have changed that table, so read the list that `--check` shows before you accept it.

```
angelia-daemon off &&
angelia-daemon run env ANGELIA_CONFIG=/home/angelia/.angelia/workspace/routing.yaml angelia accept --check
```

```
angelia-daemon run env ANGELIA_CONFIG=/home/angelia/.angelia/workspace/routing.yaml angelia accept &&
angelia-daemon run env ANGELIA_CONFIG=/home/angelia/.angelia/workspace/routing.yaml angelia plugin rm secrets &&
angelia-daemon run systemctl --user restart angelia &&
systemctl disable --now angelia-secrets angelia-secrets-agent.socket angelia-secrets-admin.socket &&
tailscale set --operator=<the name from step 4, or ""> &&
rm -f /etc/systemd/system/angelia.service /etc/systemd/system/angelia-secrets* /etc/tmpfiles.d/angelia-secrets.conf &&
rm -rf /opt/angelia-secrets /etc/angelia /usr/local/bin/angelia-secrets /usr/local/bin/angelia-secrets-admin /usr/local/sbin/angelia-daemon &&
systemctl daemon-reload
```

The vault and its key stay in `/var/lib/angelia-secrets`, with the users `angelia-secrets` and `angelia-secrets-run`. Delete them only when you have the passwords elsewhere.
