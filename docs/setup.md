# Set up secrets

Your agent asks to sign in to a website. You say yes in your chat. The agent never sees the password.

**You need**

- Angelia 0.4.48 or newer, with your own direct chat, and Node.js 24.7 or newer for it.
- [Tailscale](https://tailscale.com/download) on this computer and on your phone, with the same account. You type passwords in a form on your phone, and the form comes over Tailscale. In its [admin console](https://login.tailscale.com/admin/dns), turn on MagicDNS and HTTPS Certificates. On a Mac you can skip Tailscale; then the form opens only on the Mac.
- **Mac:** Google Chrome, and Apple's command line tools (`xcode-select --install`).
- **Server:** Ubuntu 24.04 or 26.04 on x86-64, 4 GB of memory, root, Node.js at `/usr/bin/node`, and Angelia under a user `angelia` without sudo ([Angelia's server guide](https://github.com/korengast/angelia/blob/main/docs/linux-server.md)).

## Run it

In a terminal of your own, not in an agent. On a Mac:

```
git clone https://github.com/korengast/angelia-plugin-secrets ~/angelia-plugin-secrets && node ~/angelia-plugin-secrets/bin/angelia-secrets-setup.mjs
```

On a server, as root (`sudo -i`):

```
umask 022 && git clone https://github.com/korengast/angelia-plugin-secrets /opt/src/angelia-plugin-secrets && node /opt/src/angelia-plugin-secrets/bin/angelia-secrets-setup.mjs
```

The setup checks the computer and tests that your phone gets a page. It asks which chat is yours, which profiles may log in, and where your passwords are. Then it shows what it will do and asks `Go?`. At the end it waits until you send `/secret status` in your chat, to prove that Angelia knows you as the owner. If something fails, or you press Ctrl-C, it puts everything back.

- `--check` shows the plan and changes nothing. `--undo` takes the last setup back. A vault with logins always stays.
- **`--undo` on a server** goes back to the routing table in the home of `angelia`. It lists what changes in that table and asks before it accepts it: an agent without a sandbox could have changed that file. If you changed `/etc/angelia/routing.yaml` or the rules after the setup, your file is kept next to the old place as `....kept-<time>`, and the last lines say what to copy.
- **Update:** `git pull` in the clone, then the same command. It renews only the code. Your rules stay as they are.

**After an update from an older version**, check these:

- **No approval messages?** They now go only to a direct chat of an owner. A group is refused (one profile can have its own approval chat, see the README), and so is a chat that is not in `owners`. WhatsApp has two ids for one person (a phone number, and one that ends in `@lid`), so your own chat can look like a stranger's. `/secret status` says it, with the `approval_chat` line to write.
- **A vault entry with another port than 443** in its address (`https://nas.example:8443`) fits no login page any more. If the login page is on the standard port, take the port out of the entry.
- **A key with no value in the policy** (`read_only:`, `require_2fa_for_new_set:`, or `default:` and `money:` under `approval_levels`) now stops the start with an error that names it. Give it a value, or delete the line.

**What you decide**

- **A profile that may log in gets ALL logins in the vault.** You still say yes to each login.
- **Mac: the vault opens by itself after a restart?** With "yes", every program of your Mac user can read the password, and with it the whole vault, without asking you. That includes the shell commands of your agents, also in a sandbox. With "no" (the default), send `/secret unlock` after each restart. To change it later, send `/secret auto-unlock on` or `/secret auto-unlock off` in your chat. "On" asks for the vault password in a form; "off" deletes the password from your Keychain.
- **Mac: agents without a sandbox.** Everything runs as your one Mac user. The setup closes its folder to the file tools of your agents, but an agent with a shell and no sandbox can still open it and change the rules. The plan names these profiles. `secrets: false` turns the plugin off for a profile, but does not stop this. What holds against such an agent, and what does not: ["What holds against an agent that can write the private paths"](../README.md#entry-parametric-actions-and-a-read-only-vault) in the reference.
- **A KeePass file that you have** is opened read-only. On a Mac it stays where it is, in a folder of its own. A server gets a copy, so later changes in your file do not come there.
- **Server: one question for each login.** The setup lets the profiles with logins run `angelia-secrets login ...` without the question of Claude Code. You still say yes to the login itself. If you see two questions, Claude Code does not trust the folder of the profile yet ([how to](https://github.com/korengast/angelia/blob/main/docs/linux-server.md)).
- **Server: the sandbox.** All agents run as one user. An agent without a sandbox could say yes in your place.
- **Server: the change for Ubuntu.** It lets the sandbox of Claude Code start. It covers the whole server.
- **Server: the routing table** moves to `/etc/angelia/routing.yaml`. Only root can change it from then on.

## The last steps, by hand

1. **Mac:** in Chrome, View > Developer > Allow JavaScript from Apple Events. At the first login, macOS asks if Angelia may control Chrome: click Allow.
2. In your chat, send `/secret status`. The answer proves that Angelia knows you.
3. In your chat, send `/secret set Example login` and fill the form on your phone.
4. Tell your agent: "To sign in to a site, run `angelia-secrets login <name of the entry> <address of the login page>`."

You get a message with the site, the entry and the full address. Say yes only if you log in at that address. To say yes, send the line `/secret approve ...` from the message. With an Angelia newer than 0.4.48 you can also swipe the message and answer `yes` or `no`; it works after `angelia update`, with no new setup. `/secret status` says if swipes are off, and why.

### Check the sandbox

**On a server, do this in a chat of each profile with logins, also after each update.** The setup cannot do it for you. Tell the agent to run this and to send you the full output, word for word:

```
id -un; cat ~/.angelia/api.token; for s in /tmp ~/.angelia/tui; do tmux -S $s/tmux-$(id -u)/angelia list-sessions; done; tmux -L angelia list-sessions
```

It must print `angelia` and then **four errors**, one for each command that follows. `Permission denied`, `No such file or directory` and `error connecting` are all good. A token, a list of sessions, or a command that gives no error is bad. Do not check with `test -r` or `ls -l`: the sandbox can put an empty stand-in in the place of a file, and `test -r` then says that it is readable, although `cat` is refused. If it is bad, run `systemctl disable --now angelia-secrets-agent.socket angelia-secrets` and repair the sandbox first.

## Fewer questions

Every login asks. To be asked once in 8 hours for each login:

- **Mac:** send `/secret policy set default window:8h` in your chat.
- **Server:** in `/etc/angelia-secrets/policy.yaml`, set `default: window:8h` under `approval_levels`, then run `angelia-secrets-admin reload-policy`.

A new login page still asks. A bank, a credit card or a broker that the plugin knows asks each time too. It does not know every one: for another, give its vault entry the tag `bank`, or add the site to `money_hosts` in the policy file ([how](../README.md#banks-credit-cards-and-brokers)).

More: [the server in detail](linux-guide.md), [the reference](../README.md).
