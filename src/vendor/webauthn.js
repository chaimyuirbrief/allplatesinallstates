// Vendored unchanged from the owner's lakewoodpolicenj.org (src/lib/webauthn.js).
/**
 * Passkey second factor for the portal: WebAuthn registration and assertion
 * verification against a credential we stored ourselves.
 *
 * Same motivation as totp.js — the portal's SMS code costs money per sign-in,
 * needs a carrier, and is useless to an admin with no signal. A passkey goes
 * further than an authenticator app: the second factor becomes the Face ID or
 * Windows Hello prompt the device already shows, nothing is typed, and there is
 * no shared secret on our side to leak. Enrol once, then every sign-in is the
 * platform's own biometric.
 *
 * Only the relying-party half lives here. The browser does the interesting
 * cryptography; our job is to refuse everything that is not exactly what we
 * asked for. Every check below exists because skipping it is a published
 * bypass, so none of them is optional and each one is reachable on its own:
 *
 *   type          a "webauthn.get" replayed into registration, or the reverse
 *   challenge     the replay defence — the whole point of the ceremony
 *   origin        full-string equality, so evil-wamv.chaimyuirmafia.com fails
 *   rpIdHash      the credential was made for us, not for another site
 *   UP / UV       a human was there, and the device actually identified them
 *   signature     over authenticatorData || SHA-256(clientDataJSON), no less
 *   sign counter  a counter that does not move forward is a cloned key
 *
 * Failures come back as { ok: false, reason } with a distinct reason per check,
 * because an operator reading a log needs to tell a misconfigured origin from a
 * bad signature. No reason ever carries key material, a signature, or a
 * challenge — only the name of the check that said no.
 *
 * The two shapes totp.js established hold here too:
 *
 *  - Nothing reads the clock. There is no clock-dependent step in WebAuthn
 *    verification; the caller owns challenge expiry, which is why
 *    expectedChallenge is a parameter and not a lookup.
 *  - Nothing throws. attestationObject, clientDataJSON and signature all come
 *    straight off the wire from whoever is at the login form, and an uncaught
 *    exception in a Worker is a way to fail a request on demand. Bad input
 *    returns null, or { ok: false, reason }.
 *
 * Cloudflare Workers runtime only: WebCrypto on globalThis, TextEncoder/Decoder,
 * typed arrays. No npm, no node: imports.
 */

// COSE algorithm identifiers (IANA COSE Algorithms registry). Between them
// these two cover essentially every shipping authenticator: platform passkeys
// and modern security keys are ES256, older TPM-backed Windows Hello is RS256.
// Anything else is refused by name below rather than falling through to a
// default, because "assume ES256" on an unknown alg is how you end up verifying
// a signature under the wrong scheme.
const ALG_ES256 = -7;
const ALG_RS256 = -257;

// authenticatorData flag bits (WebAuthn §6.1). BE/BS (backup eligible/state)
// are deliberately not surfaced: the portal does not vary policy on whether a
// passkey is synced, and a field nobody reads is a field that rots.
const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_AT = 0x40;
const FLAG_ED = 0x80;

// authenticatorData is rpIdHash(32) + flags(1) + signCount(4) before anything
// optional, and attested credential data adds aaguid(16) + credIdLen(2).
const AUTH_DATA_MIN = 37;
const ATTESTED_MIN = AUTH_DATA_MIN + 18;

// WebAuthn caps a credential id at 1023 bytes. Enforced here so a length field
// claiming more is refused at the parse rather than believed and sliced.
const MAX_CREDENTIAL_ID = 1023;

// Hostile CBOR is a stack-overflow primitive: 100k bytes of 0x81 is a hundred
// thousand nested one-element arrays, and a recursive decoder dies on it before
// any of our checks run. Real WebAuthn structures are three deep (attestation
// object -> authData -> COSE key), so a cap this low costs nothing and turns
// the attack into a null return.
const CBOR_MAX_DEPTH = 16;

// RSA moduli below 1024 bits are not real authenticator keys, and a tiny
// modulus is cheap to factor. Refused before import so the failure names the
// key rather than surfacing as a runtime WebCrypto error. The ceiling is there
// because importing a multi-megabyte modulus is work an unauthenticated caller
// should not be able to ask for.
const RSA_MIN_MODULUS_BYTES = 128;
const RSA_MAX_MODULUS_BYTES = 1024;

// The public exponent has to be checked, not just read.
//
// RSASSA-PKCS1-v1_5 verification is s^e mod n. With e = 1 that is the identity:
// the "signature" is just the PKCS#1 encoding of the digest, which anyone who
// knows the modulus can write down, so a credential enrolled with e = 1 is
// forgeable by anyone with no private key anywhere. Registration verifies no
// signature (attestation 'none'), so the exponent arrives from whoever is at
// the enrolment form — it is attacker-chosen input, and e = 1 turns the passkey
// into decoration that still reads as the strongest factor on the account.
//
// e = 0 is the mirror image (s^0 = 1, so nothing ever verifies) and an even e
// shares a factor with phi(n), so no such key is a working RSA key either.
// Real authenticators use 65537. Require odd and at least 3, and cap the width
// so a megabyte-long exponent is not something we agree to exponentiate by.
const RSA_MIN_EXPONENT = 3;
const RSA_MAX_EXPONENT_BYTES = 8;

/**
 * Both RSA parameter checks in one place, so the assertion path (a key that has
 * been through a database column) and the registration path (a key straight off
 * the wire) cannot drift apart. A row edited to e = 1 has to fail closed even
 * though it was not what we originally stored.
 */
function rsaParamsOk(n, e) {
  if (!n || !e) return false;
  if (n.length < RSA_MIN_MODULUS_BYTES || n.length > RSA_MAX_MODULUS_BYTES) return false;
  // A modulus is the product of two odd primes, so it is odd. Deliberately no
  // requirement that the top bit be set: every real generator sets it, but a
  // key that happens not to is still a usable key and refusing it would be a
  // lockout for no security gain.
  if ((n[n.length - 1] & 1) === 0) return false;
  if (e.length > RSA_MAX_EXPONENT_BYTES) return false;
  if ((e[e.length - 1] & 1) === 0) return false;
  let value = 0;
  for (const byte of e) value = value * 256 + byte;
  return value >= RSA_MIN_EXPONENT;
}

const enc = new TextEncoder();

// Duplicated from totp.js on purpose, for the same reason it gives: each module
// has to stay importable on its own, which is how the test suites run them
// under plain node.
function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (Array.isArray(value) && value.every((n) => Number.isInteger(n) && n >= 0 && n <= 255)) return new Uint8Array(value);
  return null;
}

/**
 * Every field the browser sends arrives as an ArrayBuffer in JavaScript and as
 * base64url once it has been through JSON, and callers legitimately have it in
 * either form depending on whether they decoded the POST body themselves. Take
 * both rather than making every call site remember which.
 */
function coerceBytes(value) {
  const direct = asBytes(value);
  if (direct) return direct;
  if (typeof value === 'string') return base64urlToBytes(value);
  return null;
}

function concatBytes(a, b) {
  const out = new Uint8Array(a.length + b.length);
  out.set(a, 0);
  out.set(b, a.length);
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
}

/**
 * Compare digests rather than the byte strings themselves, so neither the
 * position of the first difference nor the length of the submitted value shows
 * up in the timing. The challenge comparison runs through here, and that one is
 * the replay defence for the whole ceremony.
 */
async function equalBytes(a, b) {
  const [da, db] = await Promise.all([sha256(a), sha256(b)]);
  let diff = 0;
  for (let i = 0; i < da.length; i++) diff |= da[i] ^ db[i];
  return diff === 0;
}

// ------------------------------------------------------------------ base64url ---

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_';

// Reverse table with '+' and '/' aliased onto the url-safe pair: the WebAuthn
// JSON encoding is base64url, but plenty of client code reaches for a generic
// base64 helper and sends the standard alphabet. Accepting both costs two map
// entries and saves a support conversation.
const B64_INDEX = (() => {
  const m = new Map();
  for (let i = 0; i < B64.length; i++) m.set(B64[i], i);
  m.set('+', 62);
  m.set('/', 63);
  return m;
})();

/** base64url, no '=' padding — the form WebAuthn's JSON encoding uses. */
export function bytesToBase64url(bytes) {
  const b = asBytes(bytes);
  if (!b) return '';
  let out = '';
  for (let i = 0; i < b.length; i += 3) {
    const has2 = i + 1 < b.length;
    const has3 = i + 2 < b.length;
    const n = (b[i] << 16) | ((has2 ? b[i + 1] : 0) << 8) | (has3 ? b[i + 2] : 0);
    out += B64[(n >>> 18) & 63] + B64[(n >>> 12) & 63];
    if (has2) out += B64[(n >>> 6) & 63];
    if (has3) out += B64[n & 63];
  }
  return out;
}

/**
 * Generous about the alphabet and the padding, strict about everything else.
 *
 * Returns null rather than a partial decode: the result of this function is
 * compared against a challenge we issued and imported as a public key, and a
 * value that silently dropped an unrecognised character would be plausible,
 * shorter than what was sent, and wrong in a way that only shows up as "the
 * passkey just doesn't work".
 */
export function base64urlToBytes(str) {
  if (typeof str !== 'string') return null;
  const s = str.trim();
  if (s === '') return new Uint8Array(0);
  // Strip a trailing padding run, then refuse any '=' left over: embedded
  // padding means the value is two concatenated encodings, not one.
  const body = s.replace(/={1,2}$/, '');
  if (body.indexOf('=') !== -1) return null;
  // 4n+1 characters cannot be the tail of any byte string.
  if (body.length % 4 === 1) return null;
  const out = new Uint8Array(Math.floor((body.length * 3) / 4));
  let acc = 0;
  let bits = 0;
  let o = 0;
  for (let i = 0; i < body.length; i++) {
    const v = B64_INDEX.get(body[i]);
    if (v === undefined) return null;
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[o++] = (acc >>> bits) & 0xff;
      acc &= (1 << bits) - 1;
    }
  }
  return out;
}

/**
 * A fresh challenge for a registration or sign-in attempt. 32 bytes is what the
 * spec recommends as a floor; the caller stores it against the pending attempt
 * with an expiry and hands it back as expectedChallenge.
 */
export function newChallenge() {
  return bytesToBase64url(crypto.getRandomValues(new Uint8Array(32)));
}

// ----------------------------------------------------------------------- CBOR ---

// Enough of RFC 8949 for WebAuthn and no more. Deliberately absent:
//
//  - Indefinite-length items (additional info 31). Nothing in an attestation
//    object or a COSE key uses them, and accepting them means accepting a
//    stream whose length you learn only by reading it.
//  - Tags (major type 6) and floats. Same reasoning: not present in real input,
//    so supporting them only widens the parser.
//
// Both return null, which every caller already handles.

function readCborHead(b, off) {
  if (off >= b.length) return null;
  const major = b[off] >> 5;
  const ai = b[off] & 31;
  if (ai < 24) return { major, ai, value: ai, next: off + 1 };
  if (ai === 24) {
    if (off + 2 > b.length) return null;
    return { major, ai, value: b[off + 1], next: off + 2 };
  }
  if (ai === 25) {
    if (off + 3 > b.length) return null;
    return { major, ai, value: (b[off + 1] << 8) | b[off + 2], next: off + 3 };
  }
  if (ai === 26) {
    if (off + 5 > b.length) return null;
    const v = b[off + 1] * 16777216 + (b[off + 2] << 16) + (b[off + 3] << 8) + b[off + 4];
    return { major, ai, value: v, next: off + 5 };
  }
  if (ai === 27) {
    if (off + 9 > b.length) return null;
    const hi = b[off + 1] * 16777216 + b[off + 2] * 65536 + b[off + 3] * 256 + b[off + 4];
    const lo = b[off + 5] * 16777216 + b[off + 6] * 65536 + b[off + 7] * 256 + b[off + 8];
    const v = hi * 4294967296 + lo;
    // Past 2^53 a JS number stops being the integer that was encoded, and every
    // length and comparison downstream would be quietly approximate.
    if (!Number.isSafeInteger(v)) return null;
    return { major, ai, value: v, next: off + 9 };
  }
  return null;
}

function decodeUtf8(bytes) {
  try {
    // fatal, so malformed UTF-8 is a refusal rather than a string full of
    // replacement characters that no longer matches what was signed.
    return new TextDecoder('utf-8', { fatal: true }).decode(bytes);
  } catch {
    return null;
  }
}

function readCborItem(b, off, depth) {
  if (depth > CBOR_MAX_DEPTH) return null;
  const h = readCborHead(b, off);
  if (!h) return null;
  const n = h.value;
  let p = h.next;
  const remaining = b.length - p;

  if (h.major === 0) return { value: n, next: p };
  if (h.major === 1) return { value: -1 - n, next: p };

  if (h.major === 2 || h.major === 3) {
    // Check the claimed length against what is actually there before
    // allocating, so a 4GB length field costs nothing.
    if (n > remaining) return null;
    const slice = b.subarray(p, p + n);
    if (h.major === 2) return { value: new Uint8Array(slice), next: p + n };
    const text = decodeUtf8(slice);
    if (text === null) return null;
    return { value: text, next: p + n };
  }

  if (h.major === 4) {
    // Every element occupies at least one byte, so a count above the bytes left
    // is a lie and there is no point looping to discover it.
    if (n > remaining) return null;
    const arr = [];
    for (let i = 0; i < n; i++) {
      const item = readCborItem(b, p, depth + 1);
      if (!item) return null;
      arr.push(item.value);
      p = item.next;
    }
    return { value: arr, next: p };
  }

  if (h.major === 5) {
    if (n > remaining / 2) return null;
    // A Map, not a plain object: COSE keys are labelled with integers (1 kty,
    // 3 alg, -1..-3 the key material) and object keys would stringify them into
    // a different namespace from the text keys an attestation object uses.
    const m = new Map();
    for (let i = 0; i < n; i++) {
      const k = readCborItem(b, p, depth + 1);
      if (!k) return null;
      const v = readCborItem(b, k.next, depth + 1);
      if (!v) return null;
      // A repeated key is refused, not overwritten. RFC 8949 §5.6 calls a map
      // with duplicate keys invalid, and "last one wins" is how you get a
      // parser differential: {"fmt":"none","authData":A,"authData":B} reads as B
      // here and as A to anything that stops at the first match, so the bytes we
      // check and the bytes something else logs or inspects are not the same
      // bytes. Only keys that can appear in real input are comparable by value
      // — integers and text — and those are exactly what COSE and the
      // attestation object use.
      if (m.has(k.value)) return null;
      m.set(k.value, v.value);
      p = v.next;
    }
    return { value: m, next: p };
  }

  if (h.major === 7) {
    // Only the four simple values that appear in real input, and only in the
    // one-byte form — additional info 25/26/27 here are floats, which
    // readCborHead has already parsed as if they were integers.
    if (h.ai === 20) return { value: false, next: p };
    if (h.ai === 21) return { value: true, next: p };
    if (h.ai === 22) return { value: null, next: p };
    if (h.ai === 23) return { value: undefined, next: p };
    return null;
  }

  return null;
}

/**
 * Decodes one CBOR item from the front of `bytes`.
 *
 * Returns { value, length } — length being the bytes consumed, which is how
 * parseAuthenticatorData finds where the COSE public key ends and the
 * extensions begin. Trailing bytes are not an error here; callers that need an
 * exact fit compare length themselves.
 *
 * Note the one ambiguity: a CBOR null decodes to { value: null, length: 1 },
 * while a failure is a bare null. Check the return, not the value.
 */
export function decodeCbor(bytes) {
  const b = asBytes(bytes);
  if (!b || b.length === 0) return null;
  const item = readCborItem(b, 0, 0);
  if (!item) return null;
  return { value: item.value, length: item.next };
}

// ------------------------------------------------------- authenticator data ---

/**
 * WebAuthn §6.1. A fixed 37-byte head, then attested credential data when the
 * AT flag is set, then extensions when ED is set.
 *
 * aaguid, credentialId and credentialPublicKey are absent from the result
 * unless AT was set, rather than present and null — an assertion has no
 * attested credential data at all, and a caller that reads those fields off an
 * assertion has made a mistake worth surfacing as undefined.
 *
 * The structure has to account for every byte. §6.1 defines authenticator data
 * as the head, then attested credential data iff AT, then extensions iff ED,
 * and nothing after that — so a buffer with bytes left over is not authenticator
 * data with a suffix, it is a structure we have misread, and the safe reading of
 * a structure we have misread is none at all. Same for ED set with no extension
 * map behind it: the flag and the bytes disagree, and guessing which one is
 * right is how a parser ends up describing input nobody sent.
 */
export function parseAuthenticatorData(bytes) {
  const b = asBytes(bytes);
  if (!b || b.length < AUTH_DATA_MIN) return null;

  // Extensions, when ED says there are some: one CBOR map, ending exactly at the
  // end of the buffer. Returns false when that does not hold.
  const extensionsFit = (from, ed) => {
    if (!ed) return from === b.length;
    const ext = decodeCbor(b.subarray(from));
    if (!ext || !(ext.value instanceof Map)) return false;
    return from + ext.length === b.length;
  };

  const flagByte = b[32];
  const flags = {
    up: (flagByte & FLAG_UP) !== 0,
    uv: (flagByte & FLAG_UV) !== 0,
    at: (flagByte & FLAG_AT) !== 0,
    ed: (flagByte & FLAG_ED) !== 0,
  };
  // Big-endian uint32, built with + rather than | so a counter past 2^31 does
  // not come back negative.
  const signCount = b[33] * 16777216 + (b[34] << 16) + (b[35] << 8) + b[36];
  const out = { rpIdHash: b.slice(0, 32), flags, signCount };
  if (!flags.at) return extensionsFit(AUTH_DATA_MIN, flags.ed) ? out : null;

  if (b.length < ATTESTED_MIN) return null;
  const idLen = (b[53] << 8) | b[54];
  if (idLen === 0 || idLen > MAX_CREDENTIAL_ID) return null;
  if (b.length < ATTESTED_MIN + idLen) return null;

  // The COSE key is self-delimiting and may be followed by extensions, so its
  // end is wherever the CBOR item ends — not the end of the buffer.
  const keyStart = ATTESTED_MIN + idLen;
  const key = decodeCbor(b.subarray(keyStart));
  if (!key || !(key.value instanceof Map)) return null;
  if (!extensionsFit(keyStart + key.length, flags.ed)) return null;

  out.aaguid = b.slice(37, 53);
  out.credentialId = b.slice(ATTESTED_MIN, keyStart);
  out.credentialPublicKey = b.slice(keyStart, keyStart + key.length);
  return out;
}

// ------------------------------------------------------------------ COSE key ---

// Big-endian unsigned integers in a JWK are minimal — no sign byte, no padding
// — while COSE encoders vary. Normalise rather than reject, then let the length
// rules below decide.
function stripLeadingZeros(value) {
  const b = asBytes(value);
  if (!b || b.length === 0) return null;
  let i = 0;
  while (i < b.length - 1 && b[i] === 0) i++;
  return b.slice(i);
}

// P-256 coordinates are exactly 32 bytes in a JWK. A short one is a value whose
// leading zeros an encoder dropped, so pad it; a long one is not a P-256
// coordinate and there is nothing sensible to do with it.
function fixedWidth(value, width) {
  const b = stripLeadingZeros(value);
  if (!b || b.length > width) return null;
  if (b.length === width) return b;
  const out = new Uint8Array(width);
  out.set(b, width - b.length);
  return out;
}

/**
 * COSE_Key (RFC 8152) -> JWK, or { reason } naming why not.
 *
 * Returns the reason rather than a bare null so the verifiers can tell
 * "authenticator we do not support" from "key material that makes no sense",
 * which are different operator problems.
 */
function coseToJwk(coseBytes) {
  const decoded = decodeCbor(coseBytes);
  if (!decoded || !(decoded.value instanceof Map)) return { reason: 'bad_credential_public_key' };
  const m = decoded.value;
  const kty = m.get(1);
  const alg = m.get(3);
  if (typeof alg !== 'number') return { reason: 'bad_credential_public_key' };

  if (alg === ALG_ES256) {
    // kty 2 is EC2, crv 1 is P-256. A key claiming ES256 over another curve is
    // refused rather than imported as whatever the curve label says.
    if (kty !== 2 || m.get(-1) !== 1) return { reason: 'bad_credential_public_key' };
    const x = fixedWidth(m.get(-2), 32);
    const y = fixedWidth(m.get(-3), 32);
    if (!x || !y) return { reason: 'bad_credential_public_key' };
    return {
      algorithm: ALG_ES256,
      jwk: { kty: 'EC', crv: 'P-256', x: bytesToBase64url(x), y: bytesToBase64url(y) },
    };
  }

  if (alg === ALG_RS256) {
    if (kty !== 3) return { reason: 'bad_credential_public_key' };
    const n = stripLeadingZeros(m.get(-1));
    const e = stripLeadingZeros(m.get(-2));
    if (!rsaParamsOk(n, e)) return { reason: 'bad_credential_public_key' };
    return {
      algorithm: ALG_RS256,
      jwk: { kty: 'RSA', alg: 'RS256', n: bytesToBase64url(n), e: bytesToBase64url(e) },
    };
  }

  return { reason: 'unsupported_algorithm' };
}

/**
 * The stored algorithm has been through a database column, so it arrives as a
 * number or as text. Both are accepted; anything else is refused by name.
 */
function normalizeAlgorithm(value) {
  if (value === ALG_ES256 || value === ALG_RS256) return value;
  if (typeof value === 'string') {
    const s = value.trim();
    if (s === '-7' || s === 'ES256') return ALG_ES256;
    if (s === '-257' || s === 'RS256') return ALG_RS256;
  }
  return null;
}

/**
 * Rebuild the JWK from the members we need instead of importing what was
 * stored. A blob that round-tripped through JSON can carry a `key_ops` or `use`
 * that contradicts the 'verify' usage we ask for — WebCrypto then refuses the
 * import, and the failure looks like a broken passkey rather than a stale
 * column. Rebuilding also means a stored kty/crv that does not match the stored
 * algorithm is caught here rather than trusted.
 */
function normalizeJwk(value, algorithm) {
  let jwk = value;
  if (typeof jwk === 'string') {
    try {
      jwk = JSON.parse(jwk);
    } catch {
      return null;
    }
  }
  if (!jwk || typeof jwk !== 'object' || Array.isArray(jwk)) return null;

  // The same key-shape rules coseToJwk applies at enrolment are applied again
  // here, against the stored copy. A column is not a trust boundary: a row that
  // has been edited, restored from an old backup, or written by an earlier
  // version of this file must fail closed rather than be handed to WebCrypto on
  // the strength of having once been ours. The RSA case is the one that matters
  // — a stored exponent of 1 makes every assertion for that credential
  // forgeable — but the P-256 widths are free to pin while we are here.
  if (algorithm === ALG_ES256) {
    if (jwk.kty !== 'EC' || jwk.crv !== 'P-256') return null;
    if (typeof jwk.x !== 'string' || typeof jwk.y !== 'string') return null;
    const x = base64urlToBytes(jwk.x);
    const y = base64urlToBytes(jwk.y);
    if (!x || !y || x.length !== 32 || y.length !== 32) return null;
    return { kty: 'EC', crv: 'P-256', x: jwk.x, y: jwk.y };
  }
  if (algorithm === ALG_RS256) {
    if (jwk.kty !== 'RSA') return null;
    if (typeof jwk.n !== 'string' || typeof jwk.e !== 'string') return null;
    const n = stripLeadingZeros(base64urlToBytes(jwk.n));
    const e = stripLeadingZeros(base64urlToBytes(jwk.e));
    if (!rsaParamsOk(n, e)) return null;
    return { kty: 'RSA', alg: 'RS256', n: jwk.n, e: jwk.e };
  }
  return null;
}

async function importVerifyKey(jwk, algorithm) {
  try {
    if (algorithm === ALG_ES256) {
      return await crypto.subtle.importKey('jwk', jwk, { name: 'ECDSA', namedCurve: 'P-256' }, false, ['verify']);
    }
    if (algorithm === ALG_RS256) {
      return await crypto.subtle.importKey('jwk', jwk, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
    }
  } catch {
    // An unimportable key is a refusal, not a 500.
    return null;
  }
  return null;
}

// ------------------------------------------------------------------ signature ---

/**
 * WebAuthn ECDSA signatures are ASN.1 DER SEQUENCE { INTEGER r, INTEGER s };
 * WebCrypto wants the raw r || s pair. Nothing converts between them for us.
 *
 * Strict about the encoding — exact outer length, minimally encoded lengths, no
 * trailing bytes, no integer wider than a coordinate, no non-minimal or
 * negative integer — because a lenient DER reader is its own class of bug: two
 * encodings that verify as the same signature is what signature malleability
 * means. Every rule below is DER's own (X.690 §8.3, §10.1); accepting BER here
 * would mean the same assertion has many valid wire forms, and anything
 * downstream that identifies a signature by its bytes — a replay cache, a
 * dedup key, an audit trail — can then be shown two of them.
 */
function derToRawEcdsa(der, size) {
  if (!der || der.length < 8) return null;
  let p = 0;
  if (der[p++] !== 0x30) return null;
  let len = der[p++];
  if (len & 0x80) {
    const count = len & 0x7f;
    if (count < 1 || count > 2 || p + count > der.length) return null;
    len = 0;
    for (let i = 0; i < count; i++) len = (len << 8) | der[p++];
    // DER requires the shortest possible length encoding: the long form is only
    // legal above 127, and a two-byte long form only above 255.
    if (len < 128) return null;
    if (count === 2 && len < 256) return null;
  }
  if (len !== der.length - p) return null;

  const readInt = () => {
    if (p + 2 > der.length) return null;
    if (der[p++] !== 0x02) return null;
    const l = der[p++];
    // A P-256 coordinate is at most 33 bytes with its sign byte, so the long
    // form never appears in a real signature.
    if (l & 0x80 || l === 0 || p + l > der.length) return null;
    const s = p;
    const e = p + l;
    p = e;
    // DER integers are signed, minimal two's complement. A leading 0x00 is
    // legal only to keep a high-bit-set value positive, so 0x00 followed by a
    // byte under 0x80 is a non-minimal encoding, and two leading 0x00 bytes
    // always are. A high bit set on the first byte with no 0x00 ahead of it is
    // a negative integer, which is not a coordinate at all.
    if (der[s] === 0 && (l === 1 || (der[s + 1] & 0x80) === 0)) return null;
    if (der[s] & 0x80) return null;
    const v = der[s] === 0 ? der.subarray(s + 1, e) : der.subarray(s, e);
    return v.length === 0 || v.length > size ? null : v;
  };

  const r = readInt();
  if (!r) return null;
  const s = readInt();
  if (!s) return null;
  if (p !== der.length) return null;

  const out = new Uint8Array(size * 2);
  out.set(r, size - r.length);
  out.set(s, size * 2 - s.length);
  return out;
}

// -------------------------------------------------------------- shared checks ---

/**
 * The three expectations are the caller's, not the client's. Getting one of
 * them wrong — an unset origin var, a challenge that was never stored — must
 * not read as a passing ceremony, so they are validated before anything the
 * browser sent is looked at.
 */
function checkExpectations(expectedChallenge, expectedOrigin, expectedRpId) {
  const challenge = coerceBytes(expectedChallenge);
  if (!challenge || challenge.length === 0) return { reason: 'bad_expected_challenge' };
  if (typeof expectedOrigin !== 'string' || expectedOrigin === '') return { reason: 'bad_expected_origin' };
  if (typeof expectedRpId !== 'string' || expectedRpId === '') return { reason: 'bad_expected_rpid' };
  return { challenge };
}

/**
 * clientDataJSON: type, challenge, origin. Returns a reason string, or null
 * when all three held.
 */
async function checkClientData(raw, expectedType, expectedChallenge, expectedOrigin) {
  const bytes = coerceBytes(raw);
  if (!bytes || bytes.length === 0) return 'bad_client_data';
  const text = decodeUtf8(bytes);
  if (text === null) return 'bad_client_data';
  let data;
  try {
    data = JSON.parse(text);
  } catch {
    return 'bad_client_data';
  }
  // An array also has typeof 'object', and its .type is undefined, which would
  // otherwise fall through to the type check with a confusing reason.
  if (!data || typeof data !== 'object' || Array.isArray(data)) return 'bad_client_data';

  // Exact string, not "contains" and not "either of the two": a webauthn.get
  // response replayed into the registration endpoint is a real attack, and the
  // ceremony type is the only thing that distinguishes them.
  if (data.type !== expectedType) return 'wrong_type';

  if (typeof data.challenge !== 'string') return 'bad_challenge_format';
  const got = base64urlToBytes(data.challenge);
  if (!got || got.length === 0) return 'bad_challenge_format';
  if (!(await equalBytes(got, expectedChallenge))) return 'challenge_mismatch';

  // Full-string equality on the whole origin. endsWith() would accept
  // https://evil-wamv.chaimyuirmafia.com, startsWith() would accept
  // https://wamv.chaimyuirmafia.com.evil.example, and a substring test accepts
  // both. There is no shortcut here that is safe.
  if (typeof data.origin !== 'string' || data.origin !== expectedOrigin) return 'origin_mismatch';

  // Set when the ceremony ran in a cross-origin iframe. The portal never frames
  // its own login, so this is someone else framing it.
  if (data.crossOrigin === true) return 'cross_origin';

  return null;
}

/** SHA-256 of the rpId we expect, against the hash the authenticator signed. */
async function checkRpIdHash(auth, expectedRpId) {
  const want = await sha256(enc.encode(expectedRpId));
  return (await equalBytes(auth.rpIdHash, want)) ? null : 'rpid_mismatch';
}

/**
 * UP means a human touched the device. UV means the device identified them —
 * the biometric or PIN. UV is what makes a passkey a real second factor rather
 * than a possession check, which is why requireUserVerification defaults on.
 */
function checkFlags(auth, requireUserVerification) {
  if (!auth.flags.up) return 'user_not_present';
  if (requireUserVerification && !auth.flags.uv) return 'user_not_verified';
  return null;
}

/**
 * A counter that fails to advance means two devices are answering for one
 * credential — the key was extracted and cloned.
 *
 * Both sides zero is not that: most platform passkeys (iCloud Keychain, Google
 * Password Manager) report 0 forever by design, because a synced credential
 * cannot keep a meaningful per-device count. Treating that as a clone would
 * lock out the majority of real users, so the check only fires when both
 * numbers are non-zero and so the counter is one we can actually reason about.
 */
function checkSignCount(stored, next) {
  const from = Number.isInteger(stored) && stored >= 0 ? stored : 0;
  if (from > 0 && next > 0 && next <= from) return 'sign_count_regressed';
  return null;
}

// ---------------------------------------------------------------- registration ---

/**
 * Verify a create() response and return what to store: the credential id, the
 * public key as a JWK, the starting counter, and which algorithm signs with it.
 *
 * On attestation: the fmt is read and then the attestation statement is
 * ignored, for 'none' and for every other format alike. That is a decision, not
 * an oversight. The credential's public key comes out of authData either way;
 * an attestation statement only tells us which make and model of authenticator
 * produced it, and acting on that means running an enterprise attestation
 * policy — a metadata service, a list of acceptable AAGUIDs, and a plan for the
 * day a trusted vendor's root rolls over. The portal has a handful of admins
 * and no such policy, so verifying a certificate chain we would accept the
 * result of regardless would be ceremony.
 */
export async function verifyRegistration({
  attestationObject,
  clientDataJSON,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  requireUserVerification = true,
} = {}) {
  const expect = checkExpectations(expectedChallenge, expectedOrigin, expectedRpId);
  if (expect.reason) return { ok: false, reason: expect.reason };

  const clientFail = await checkClientData(clientDataJSON, 'webauthn.create', expect.challenge, expectedOrigin);
  if (clientFail) return { ok: false, reason: clientFail };

  const attBytes = coerceBytes(attestationObject);
  if (!attBytes || attBytes.length === 0) return { ok: false, reason: 'bad_attestation_object' };
  const att = decodeCbor(attBytes);
  if (!att || !(att.value instanceof Map)) return { ok: false, reason: 'bad_attestation_object' };
  if (typeof att.value.get('fmt') !== 'string' || att.value.get('fmt') === '') {
    return { ok: false, reason: 'bad_attestation_object' };
  }
  const authDataBytes = asBytes(att.value.get('authData'));
  if (!authDataBytes) return { ok: false, reason: 'bad_attestation_object' };

  const auth = parseAuthenticatorData(authDataBytes);
  if (!auth) return { ok: false, reason: 'bad_authenticator_data' };

  const rpFail = await checkRpIdHash(auth, expectedRpId);
  if (rpFail) return { ok: false, reason: rpFail };
  const flagFail = checkFlags(auth, requireUserVerification);
  if (flagFail) return { ok: false, reason: flagFail };

  if (!auth.flags.at || !auth.credentialPublicKey) return { ok: false, reason: 'no_attested_credential' };
  const key = coseToJwk(auth.credentialPublicKey);
  if (key.reason) return { ok: false, reason: key.reason };

  // Import at enrolment rather than only at the first sign-in. A key we cannot
  // import is a passkey the user would register happily and then be unable to
  // use, at the point where they have already lost patience with SMS.
  const imported = await importVerifyKey(key.jwk, key.algorithm);
  if (!imported) return { ok: false, reason: 'key_import_failed' };

  return {
    ok: true,
    credentialId: bytesToBase64url(auth.credentialId),
    publicKeyJwk: key.jwk,
    signCount: auth.signCount,
    algorithm: key.algorithm,
  };
}

// ------------------------------------------------------------------- assertion ---

/**
 * Verify a get() response against a stored credential, and return the counter
 * to write back.
 *
 * credentialId is what the client asserted (assertion.rawId). Pass
 * expectedCredentialId as well — the id of the record you looked the public key
 * up under — and the two are compared. They disagreeing means the lookup and
 * the assertion are talking about different credentials, which is either a bug
 * in the caller or an attempt to have one user's key checked against another's
 * record; either way it is not something to verify a signature through.
 */
export async function verifyAssertion({
  credentialId,
  expectedCredentialId,
  authenticatorData,
  clientDataJSON,
  signature,
  publicKeyJwk,
  algorithm,
  expectedChallenge,
  expectedOrigin,
  expectedRpId,
  storedSignCount = 0,
  requireUserVerification = true,
} = {}) {
  const expect = checkExpectations(expectedChallenge, expectedOrigin, expectedRpId);
  if (expect.reason) return { ok: false, reason: expect.reason };

  const clientFail = await checkClientData(clientDataJSON, 'webauthn.get', expect.challenge, expectedOrigin);
  if (clientFail) return { ok: false, reason: clientFail };

  const authDataBytes = coerceBytes(authenticatorData);
  if (!authDataBytes) return { ok: false, reason: 'bad_authenticator_data' };
  const auth = parseAuthenticatorData(authDataBytes);
  if (!auth) return { ok: false, reason: 'bad_authenticator_data' };

  const rpFail = await checkRpIdHash(auth, expectedRpId);
  if (rpFail) return { ok: false, reason: rpFail };
  const flagFail = checkFlags(auth, requireUserVerification);
  if (flagFail) return { ok: false, reason: flagFail };

  const asserted = coerceBytes(credentialId);
  if (!asserted || asserted.length === 0) return { ok: false, reason: 'bad_credential_id' };
  if (expectedCredentialId !== undefined && expectedCredentialId !== null) {
    const want = coerceBytes(expectedCredentialId);
    if (!want || want.length === 0) return { ok: false, reason: 'bad_credential_id' };
    if (!(await equalBytes(asserted, want))) return { ok: false, reason: 'credential_mismatch' };
  }

  const alg = normalizeAlgorithm(algorithm);
  if (alg === null) return { ok: false, reason: 'unsupported_algorithm' };
  const jwk = normalizeJwk(publicKeyJwk, alg);
  if (!jwk) return { ok: false, reason: 'bad_public_key' };
  const key = await importVerifyKey(jwk, alg);
  if (!key) return { ok: false, reason: 'bad_public_key' };

  const sigBytes = coerceBytes(signature);
  if (!sigBytes || sigBytes.length === 0) return { ok: false, reason: 'bad_signature' };

  // The signed bytes are authenticatorData || SHA-256(clientDataJSON) — the raw
  // clientDataJSON, which is why it is never re-serialised from the parsed
  // object anywhere above. A single byte of difference in key order or spacing
  // and every signature would fail.
  const signed = concatBytes(authDataBytes, await sha256(coerceBytes(clientDataJSON)));

  let verified = false;
  try {
    if (alg === ALG_ES256) {
      const raw = derToRawEcdsa(sigBytes, 32);
      if (raw) verified = await crypto.subtle.verify({ name: 'ECDSA', hash: 'SHA-256' }, key, raw, signed);
    } else {
      verified = await crypto.subtle.verify({ name: 'RSASSA-PKCS1-v1_5' }, key, sigBytes, signed);
    }
  } catch {
    verified = false;
  }
  if (!verified) return { ok: false, reason: 'bad_signature' };

  // Last, because a counter regression on an otherwise unverified assertion
  // says nothing: anyone can claim any counter until the signature holds.
  const countFail = checkSignCount(storedSignCount, auth.signCount);
  if (countFail) return { ok: false, reason: countFail };

  return { ok: true, signCount: auth.signCount };
}
