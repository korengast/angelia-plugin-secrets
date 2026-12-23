// A stand-in for the tailscale program: status, and serve with its entries. Never the real one.
import { ok, bad } from './setup-home.mjs';

export const SELF = '100.64.0.1';
export const PHONE = '100.64.0.2';
export const LAPTOP = '100.64.0.3';

export function fakeTailscale({ state = 'Running', certs = ['box.tail0000.ts.net'], serve = {} } = {}) {
  const t = {
    state, certs, serve: structuredClone(serve), target: null, log: [],
    answer(args) {
      t.log.push(args.join(' '));
      if (args[0] === 'status') {
        return ok(JSON.stringify({
          BackendState: t.state, CertDomains: t.certs,
          Self: { DNSName: 'box.tail0000.ts.net.', TailscaleIPs: [SELF] },
          Peer: {
            a: { HostName: 'my-phone', OS: 'android', TailscaleIPs: [PHONE] },
            b: { HostName: 'my-laptop', OS: 'macOS', TailscaleIPs: [LAPTOP] },
          },
        }));
      }
      if (args[0] !== 'serve') return bad(`fake tailscale: ${args.join(' ')}`);
      if (args[1] === 'status') return ok(JSON.stringify(t.serve));
      if (args[1] === 'reset') t.serve = {};
      else if (args.includes('--bg')) {
        t.target = args.at(-1);
        t.serve.Web = { ...t.serve.Web, 'box.tail0000.ts.net:8443': { Handlers: { '/': { Proxy: t.target } } } };
        t.serve.TCP = { ...t.serve.TCP, 8443: { HTTPS: true } };
      } else if (args.at(-1) === 'off') {
        delete t.serve.Web?.['box.tail0000.ts.net:8443'];
        delete t.serve.TCP?.['8443'];
      }
      return ok();
    },
    /** Opens the page that was shown, as Tailscale's proxy passes a request on. */
    async open(said, from) {
      const url = new URL(/https:\/\/\S+\/setup-test\/\S+/.exec(said.join('\n'))[0]);
      const res = await fetch(`${t.target}${url.pathname}`, { headers: from ? { 'x-forwarded-for': from } : {} });
      return res.text();
    },
  };
  return t;
}

/** The answer to the empty prompt while the test page waits: opens it from `from`. */
export const opens = (t, from) => async (opts, said) => {
  const wait = new Promise((r) => { opts.until.addEventListener('abort', () => r(null)); });
  await t.open(said, from);
  return wait;
};
