// A software passkey for tests: what a browser posts when it makes one, and when it answers with it.
import { createHash, generateKeyPairSync, sign } from 'node:crypto';

const sha = (x) => createHash('sha256').update(x).digest();
const u32 = (n) => { const b = Buffer.alloc(4); b.writeUInt32BE(n); return b; };

export function softPasskey(rawId = 'test-credential-01') {
  const { publicKey, privateKey } = generateKeyPairSync('ec', { namedCurve: 'P-256' });
  const { x, y } = publicKey.export({ format: 'jwk' });
  const id = Buffer.from(rawId);
  const credentialId = id.toString('base64url');
  const cose = Buffer.concat([
    Buffer.from([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), Buffer.from(x, 'base64url'), Buffer.from([0x22, 0x58, 0x20]), Buffer.from(y, 'base64url'),
  ]);
  return {
    credentialId,
    /** The body for `/2fa/enroll/<token>/finish`. */
    create({ challenge, origin, rpId }) {
      const authData = Buffer.concat([sha(rpId), Buffer.from([0x45]), u32(1), Buffer.alloc(16), Buffer.from([0, id.length]), id, cose]);
      return { credentialId, clientDataJSON: Buffer.from(JSON.stringify({ type: 'webauthn.create', challenge, origin })).toString('base64url'), authenticatorData: authData.toString('base64url') };
    },
    /** The body for `/2fa/<token>/verify`. */
    get({ challenge, origin, rpId, signCount = 2 }) {
      const client = Buffer.from(JSON.stringify({ type: 'webauthn.get', challenge, origin }));
      const authData = Buffer.concat([sha(rpId), Buffer.from([0x05]), u32(signCount)]);
      return {
        kind: 'passkey', credentialId, clientDataJSON: client.toString('base64url'), authenticatorData: authData.toString('base64url'),
        signature: sign('sha256', Buffer.concat([authData, sha(client)]), privateKey).toString('base64url'),
      };
    },
  };
}
