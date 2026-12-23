#!/usr/bin/env node
// The login browser service (deploy/linux/angelia-login-browser.service), and two installer helpers.
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { resolveUserIds } from '../src/broker/security/fs-safe.mjs';
import { ChromeFilesError, DEFAULT_CHROME_BIN, checkChromeFiles, chromeFilesAdvice } from '../src/login-browser/chrome-files.mjs';
import { LOGIN_SOCKET } from '../src/login-browser/request.mjs';
import { LoginService, createLoginServer } from '../src/login-browser/service.mjs';
import { SessionProxy, createSessionServer } from '../src/login-browser/session-proxy.mjs';
import { BROKEN_RULES, CHECK_ADVICE, checkSystem } from '../src/login-browser/system-check.mjs';
import { unixSocketJsonRequest } from '../src/shared/http-transport.mjs';

/** Exit code of --check-service when the login browser must not stay on (install-broker.sh). Others: 1. */
const EXIT_BROKEN_RULE = 20;

const USAGE = `Usage:
  angelia-login-browser.mjs                         the service (systemd starts it with its two sockets)
  angelia-login-browser.mjs --check-chrome <path> [--root <dir>]
                                                    can only root change this Chrome?
  angelia-login-browser.mjs --check-service [--socket <path>]
                                                    run as the broker user: do the unit's rules hold, and does Chrome start with its sandbox?
                                                    exit code 20: a protection is missing; 1: any other problem
`;

/** The two listening sockets that systemd hands over: { login, session }. The service never makes a socket itself. */
export function takeSystemdSockets(env = process.env, pid = process.pid) {
  const names = (env.LISTEN_FDNAMES ?? '').split(':');
  const ok = env.LISTEN_PID === String(pid) && env.LISTEN_FDS === '2' && [...names].sort().join() === 'login,session';
  for (const k of ['LISTEN_PID', 'LISTEN_FDS', 'LISTEN_FDNAMES', 'LISTEN_PIDFDID']) delete env[k];
  if (!ok) throw new Error('needs two sockets named "login" and "session" from systemd (angelia-login-browser.socket, angelia-login-session.socket)');
  return { login: 3 + names.indexOf('login'), session: 3 + names.indexOf('session') };
}

function checkChrome(bin, root) {
  try {
    const trustedUids = root ? [0, process.getuid()] : [0];
    process.stdout.write(`${checkChromeFiles(bin, root ? { root, trustedUids, requireElf: false } : {})}\n`);
    return 0;
  } catch (err) {
    if (!(err instanceof ChromeFilesError)) throw err;
    process.stderr.write(`Chrome is not safe to use: ${err.message}\n${chromeFilesAdvice(err, bin)}\n`);
    return 1;
  }
}

async function checkService(socketPath) {
  const { json } = await unixSocketJsonRequest({
    socketPath, method: 'POST', path: '/check', body: {}, timeoutMs: 90_000, label: 'login browser',
  });
  if (json.ok === true) {
    process.stdout.write('Chrome starts, its sandbox is on, DNS works, and the network and memory rules are in force.\n');
    return 0;
  }
  const code = Object.hasOwn(CHECK_ADVICE, json.error) ? json.error : 'internal';
  process.stderr.write(`The login browser does not work (${code}). ${CHECK_ADVICE[code]}\n`);
  return BROKEN_RULES.includes(code) ? EXIT_BROKEN_RULE : 1;
}

function serve(env = process.env) {
  if (process.platform !== 'linux') throw new Error('the login browser is Linux only');
  if (process.getuid() === 0) throw new Error('must not run as root');
  const fds = takeSystemdSockets(env);
  const brokerUid = resolveUserIds(env.ANGELIA_LOGIN_BROKER_USER || 'angelia-secrets').uid;
  if (brokerUid === process.getuid()) throw new Error('needs its own user, not the broker user');
  const agentUid = resolveUserIds(env.ANGELIA_LOGIN_AGENT_USER || 'angelia').uid;
  if ([0, process.getuid(), brokerUid].includes(agentUid)) throw new Error('the agent needs its own user');
  const log = (line) => process.stdout.write(`angelia-login-browser: ${line}\n`);
  const proxy = new SessionProxy({ log });
  const service = new LoginService({
    attach: (session) => proxy.attach(session),
    chromeBin: env.ANGELIA_LOGIN_CHROME || DEFAULT_CHROME_BIN,
    workDir: env.ANGELIA_LOGIN_WORK_DIR || '/run/angelia-login-browser',
    systemCheck: () => checkSystem(),
  });
  const server = createLoginServer({ service, brokerUid, log });
  const sessions = createSessionServer({ proxy, agentUid, log });
  const stop = async () => {
    server.close();
    sessions.close();
    await service.stop();
    await new Promise((r) => setTimeout(r, 200)); // the clients still get the reason
    process.exit(0);
  };
  process.on('SIGTERM', () => void stop());
  process.on('SIGINT', () => void stop());
  sessions.listen({ fd: fds.session });
  server.listen({ fd: fds.login }, () => log('ready'));
}

async function main() {
  const { values: v } = parseArgs({
    strict: true,
    options: {
      'check-chrome': { type: 'string' }, root: { type: 'string' }, 'check-service': { type: 'boolean' },
      socket: { type: 'string' }, help: { type: 'boolean', short: 'h' },
    },
  });
  if (v.help) process.stdout.write(USAGE);
  else if (v['check-chrome'] !== undefined) process.exitCode = checkChrome(v['check-chrome'], v.root);
  else if (v['check-service']) process.exitCode = await checkService(v.socket ?? LOGIN_SOCKET);
  else serve();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    process.stderr.write(`angelia-login-browser fatal: ${err?.message || String(err)}\n`);
    process.exit(1);
  });
}
