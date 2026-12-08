// A software passkey: a P-256 key pair plus the byte-level authenticatorData /
// clientDataJSON / attestationObject a browser would POST, encoded base64url
// as the browser sends them. Copied from the owner's lakewoodpolicenj.org tests (test use only).
import { bytesToBase64url, base64urlToBytes } from '../src/vendor/webauthn.js';

const utf8 = (s) => new TextEncoder().encode(s);
const cat = (...parts) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let o = 0;
  for (const p of parts) { out.set(p, o); o += p.length; }
  return out;
};
const sha256 = async (b) => new Uint8Array(await crypto.subtle.digest('SHA-256', b));
const head = (major, n) => (n < 24 ? Uint8Array.of((major << 5) | n) : n < 256 ? Uint8Array.of((major << 5) | 24, n) : Uint8Array.of((major << 5) | 25, (n >> 8) & 255, n & 255));
const cInt = (n) => (n < 0 ? head(1, -1 - n) : head(0, n));
const cBytes = (b) => cat(head(2, b.length), b);
const cText = (s) => { const b = utf8(s); return cat(head(3, b.length), b); };
const cMap = (pairs) => cat(head(5, pairs.length), ...pairs.map((p) => cat(p[0], p[1])));
const rawToDer = (raw) => {
  const int = (v) => {
    let s = 0;
    while (s < v.length - 1 && v[s] === 0) s++;
    let b = v.subarray(s);
    if (b[0] & 0x80) b = cat(Uint8Array.of(0), b);
    return cat(Uint8Array.of(0x02, b.length), b);
  };
  const body = cat(int(raw.subarray(0, 32)), int(raw.subarray(32)));
  return cat(Uint8Array.of(0x30, body.length), body);
};

export async function makeAuthenticator(rpId = 'lakewoodpolicenj.org', origin = 'https://lakewoodpolicenj.org') {
  const kp = await crypto.subtle.generateKey({ name: 'ECDSA', namedCurve: 'P-256' }, true, ['sign', 'verify']);
  const credentialId = crypto.getRandomValues(new Uint8Array(32));
  const id = bytesToBase64url(credentialId);
  let counter = 0;
  const authData = async (flags, extra) => {
    const count = Uint8Array.of((counter >>> 24) & 255, (counter >>> 16) & 255, (counter >>> 8) & 255, counter & 255);
    return cat(await sha256(utf8(rpId)), Uint8Array.of(flags), count, extra || new Uint8Array(0));
  };
  return {
    id,
    async register(challenge) {
      const jwk = await crypto.subtle.exportKey('jwk', kp.publicKey);
      const cose = cMap([[cInt(1), cInt(2)], [cInt(3), cInt(-7)], [cInt(-1), cInt(1)], [cInt(-2), cBytes(base64urlToBytes(jwk.x))], [cInt(-3), cBytes(base64urlToBytes(jwk.y))]]);
      const ad = await authData(0x01 | 0x04 | 0x40, cat(new Uint8Array(16), Uint8Array.of(0, credentialId.length), credentialId, cose));
      const clientDataJSON = utf8(JSON.stringify({ type: 'webauthn.create', challenge, origin, crossOrigin: false }));
      const attestationObject = cMap([[cText('fmt'), cText('none')], [cText('attStmt'), cMap([])], [cText('authData'), cBytes(ad)]]);
      return { id, rawId: id, type: 'public-key', response: { clientDataJSON: bytesToBase64url(clientDataJSON), attestationObject: bytesToBase64url(attestationObject) } };
    },
    async assert(challenge, { tamper = false, otherOrigin } = {}) {
      counter += 1;
      const ad = await authData(0x01 | 0x04);
      const clientDataJSON = utf8(JSON.stringify({ type: 'webauthn.get', challenge, origin: otherOrigin || origin, crossOrigin: false }));
      const sig = rawToDer(new Uint8Array(await crypto.subtle.sign({ name: 'ECDSA', hash: 'SHA-256' }, kp.privateKey, cat(ad, await sha256(clientDataJSON)))));
      if (tamper) sig[sig.length - 1] ^= 0xff;
      return { id, rawId: id, type: 'public-key', response: { clientDataJSON: bytesToBase64url(clientDataJSON), authenticatorData: bytesToBase64url(ad), signature: bytesToBase64url(sig) } };
    },
  };
}
