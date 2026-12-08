// Vendored unchanged from the owner's lakewoodpolicenj.org (src/lib/totp.js).
/**
 * Authenticator-app second factor for the portal: RFC 4648 base32, RFC 4226
 * HOTP, RFC 6238 TOTP, plus the storage pieces that go with them.
 *
 * The portal's existing second factor is an SMS code through Twilio. That costs
 * money per sign-in, depends on a carrier being reachable, and cannot be used at
 * all by an admin with no signal. A TOTP secret is enrolled once and then every
 * sign-in is offline and free, so this is the default path and SMS becomes the
 * fallback.
 *
 * Two deliberate shapes run through everything below:
 *
 *  - Nothing here reads the clock. Every time-dependent function takes
 *    unixSeconds as a parameter, because a verifier you cannot pin to a fixed
 *    instant cannot be tested, and the drift/replay rules are exactly the part
 *    that has to be tested.
 *  - Nothing here throws on bad input. Codes, blobs and typed-in secrets all
 *    arrive from whoever is at the login form, and a crafted field that reaches
 *    an uncaught exception is a way to take the Worker's request down. Bad input
 *    returns null or false.
 *
 * Cloudflare Workers runtime only: WebCrypto on globalThis, TextEncoder, typed
 * arrays. No npm, no node: imports.
 */

// RFC 4648 §6. Authenticator apps accept this alphabet and nothing else.
const B32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';

// Reverse table, built once. Decoding a 32-char secret through indexOf() would
// also work; a lookup keeps the decoder's cost independent of which characters
// were used.
const B32_INDEX = (() => {
  const m = new Map();
  for (let i = 0; i < B32.length; i++) m.set(B32[i], i);
  return m;
})();

const enc = new TextEncoder();

function toHex(buf) {
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
}

// Returns null rather than a half-parsed array: every caller is parsing a value
// that came out of a database column or off the wire, where "looks like hex" is
// not the same as "is hex".
function fromHex(str) {
  if (typeof str !== 'string' || str.length === 0 || str.length % 2 !== 0) return null;
  if (!/^[0-9a-fA-F]+$/.test(str)) return null;
  const out = new Uint8Array(str.length / 2);
  for (let i = 0; i < out.length; i++) out[i] = parseInt(str.substr(i * 2, 2), 16);
  return out;
}

/**
 * Number() is not a total function: it throws on a Symbol, and on any object
 * whose valueOf/toString throws. Every numeric parameter below arrives from a
 * caller we do not control — a query parameter, a JSON body, a database column —
 * and the module's contract is that bad input returns null, never an exception
 * that becomes a 500. So no coercion in this file calls Number() directly.
 */
function toNumber(value) {
  try {
    const n = Number(value);
    return Number.isFinite(n) ? n : NaN;
  } catch {
    return NaN;
  }
}

// Accepts anything byte-shaped, because a secret arrives variously as the
// Uint8Array generateSecret() produced, the ArrayBuffer a decrypt returned, or
// an array of numbers that survived a JSON round trip.
function asBytes(value) {
  if (value instanceof Uint8Array) return value;
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  if (Array.isArray(value)) return new Uint8Array(value);
  return null;
}

/**
 * Compare digests rather than the values themselves, so the loop length — and
 * so the timing — never depends on where the first difference falls, nor on how
 * long the submitted value was.
 *
 * Duplicated from worker.js on purpose: worker.js is the Worker entry point and
 * exports only its fetch handler, and this module has to stay importable on its
 * own, which is how the test suite runs it under plain node.
 */
async function safeEqual(a, b) {
  const [da, db] = await Promise.all([
    crypto.subtle.digest('SHA-256', enc.encode(String(a))),
    crypto.subtle.digest('SHA-256', enc.encode(String(b))),
  ]);
  const va = new Uint8Array(da);
  const vb = new Uint8Array(db);
  let diff = 0;
  for (let i = 0; i < va.length; i++) diff |= va[i] ^ vb[i];
  return diff === 0;
}

// ------------------------------------------------------------------ base32 ---

/**
 * RFC 4648 base32, no '=' padding — that is the form an otpauth:// URI carries
 * and the form apps show for manual entry.
 */
export function base32Encode(bytes) {
  const b = asBytes(bytes);
  if (!b) return '';
  let out = '';
  let bits = 0;
  let acc = 0;
  for (let i = 0; i < b.length; i++) {
    acc = (acc << 8) | b[i];
    bits += 8;
    while (bits >= 5) {
      bits -= 5;
      out += B32[(acc >>> bits) & 31];
    }
  }
  // Trailing bits are left-aligned into one more character, which is what the
  // padded form encodes too — only the '=' run is dropped.
  if (bits > 0) out += B32[(acc << (5 - bits)) & 31];
  return out;
}

/**
 * Generous about how it was typed, strict about whether it is valid.
 *
 * People retype these off a screen or a printout, so whitespace anywhere and a
 * trailing '=' run are forgiven and case is ignored. Anything else is refused:
 * silently dropping an unrecognised character would hand back a secret that is
 * plausible, shorter than the real one, and wrong in a way that surfaces later
 * as "the codes just don't work".
 */
export function base32Decode(str) {
  if (typeof str !== 'string') return null;
  const clean = str.replace(/\s+/g, '').replace(/=+$/, '').toUpperCase();
  if (clean === '') return new Uint8Array(0);
  // 8 base32 characters carry 5 bytes. A remainder of 1, 3 or 6 characters
  // encodes no whole extra byte, so no valid encoder can produce it — it means
  // a character was lost in transcription.
  const rem = clean.length % 8;
  if (rem === 1 || rem === 3 || rem === 6) return null;

  const out = new Uint8Array(Math.floor((clean.length * 5) / 8));
  let bits = 0;
  let acc = 0;
  let n = 0;
  for (let i = 0; i < clean.length; i++) {
    const v = B32_INDEX.get(clean[i]);
    if (v === undefined) return null;
    acc = (acc << 5) | v;
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      out[n++] = (acc >>> bits) & 0xff;
    }
  }
  return out;
}

// -------------------------------------------------------------- enrollment ---

const SECRET_BYTES = 20;

/**
 * 20 bytes, matching the HMAC-SHA1 block used below — RFC 4226 §4 R6 asks for
 * at least 128 bits and recommends 160.
 */
export function generateSecret() {
  return crypto.getRandomValues(new Uint8Array(SECRET_BYTES));
}

/**
 * RFC 4226 §4 R6: the shared key MUST be at least 128 bits. That is a floor on
 * what may be *verified against*, not just on what we generate, because the two
 * can diverge — a truncated column, a half-written migration, a secret that was
 * typed in by hand. A 1-byte secret produces codes that look exactly like real
 * ones, and one observed code narrows it to a single candidate, so accepting a
 * short secret is not a degraded second factor, it is no second factor at all.
 */
const MIN_SECRET_BYTES = 16;

/**
 * The URI behind the enrollment QR code.
 *
 * Every component is percent-encoded because an account is an email address and
 * an issuer is a display name: a ':' in either would otherwise split the label
 * in the wrong place and a '&' would invent a parameter. algorithm/digits/period
 * are stated outright even though they are the defaults — some apps have shipped
 * with different assumptions, and a silently 8-digit or 60-second enrollment
 * fails in a way the user can only describe as "it says the code is wrong".
 */
export function otpauthUri({ secret, account, issuer } = {}) {
  // No secret, no URI. base32Encode() answers '' for anything that is not
  // byte-shaped, and a base32 *string* — the form the secret takes everywhere
  // else in this module, so the easy thing for a caller to pass by mistake — is
  // one of those things. Emitting `secret=` would hand back a QR code that scans
  // perfectly, enrols the app against nothing, and surfaces days later as "it
  // says my code is wrong". A missing secret is a bug in the caller; the useful
  // thing to do with it is refuse.
  const bytes = asBytes(secret);
  if (!bytes || bytes.length === 0) return null;
  const b32 = base32Encode(bytes);
  const acct = String(account == null ? '' : account);
  const iss = String(issuer == null ? '' : issuer);
  const label = iss ? `${encodeURIComponent(iss)}:${encodeURIComponent(acct)}` : encodeURIComponent(acct);
  const params = [`secret=${b32}`];
  if (iss) params.push(`issuer=${encodeURIComponent(iss)}`);
  params.push('algorithm=SHA1', 'digits=6', 'period=30');
  return `otpauth://totp/${label}?${params.join('&')}`;
}

// -------------------------------------------------------------- HOTP / TOTP ---

/**
 * RFC 4226 §5.3. HMAC-SHA1 over the counter as 8 big-endian bytes, then dynamic
 * truncation to 6 digits.
 *
 * SHA1 is not a choice: it is what every authenticator app implements by
 * default. Its collision weakness does not bear on HMAC used as a one-time-code
 * PRF over a 160-bit key.
 *
 * Returns null instead of throwing if the inputs are not usable, so a corrupt
 * row cannot take the request down.
 */
export async function hotp(secretBytes, counter) {
  const secret = asBytes(secretBytes);
  const c = toNumber(counter);
  if (!secret || secret.length === 0) return null;
  if (!Number.isFinite(c) || c < 0 || Math.floor(c) !== c) return null;

  const buf = new ArrayBuffer(8);
  const dv = new DataView(buf);
  // Two 32-bit halves, not a bitwise shift: JS bitwise operators truncate to 32
  // bits, so `counter >>> 24` and friends silently zero the high word. A counter
  // only passes 2^32 around the year 6000 for a 30-second step, but RFC 6238's
  // own 20000000000-second vector is the sort of value that catches it, and
  // getting it wrong is invisible until it is not.
  dv.setUint32(0, Math.floor(c / 0x100000000), false);
  dv.setUint32(4, c % 0x100000000, false);

  const key = await crypto.subtle.importKey(
    'raw', secret, { name: 'HMAC', hash: 'SHA-1' }, false, ['sign'],
  );
  const mac = new Uint8Array(await crypto.subtle.sign('HMAC', key, buf));

  // Dynamic truncation: the low nibble of the last byte picks the 4-byte window,
  // and the top bit is masked off so the result is read the same way by
  // implementations with and without signed 32-bit integers.
  const offset = mac[mac.length - 1] & 0x0f;
  const bin = ((mac[offset] & 0x7f) << 24)
    | (mac[offset + 1] << 16)
    | (mac[offset + 2] << 8)
    | mac[offset + 3];
  return String(bin % 1000000).padStart(6, '0');
}

/** RFC 6238: HOTP with the counter taken from the clock the caller supplies. */
export async function totp(secretBytes, unixSeconds, step = 30) {
  const s = toNumber(step);
  const t = toNumber(unixSeconds);
  if (!Number.isFinite(s) || s <= 0) return null;
  if (!Number.isFinite(t) || t < 0) return null;
  return hotp(secretBytes, Math.floor(t / s));
}

/**
 * Verify a submitted code and return the counter it matched, so the caller can
 * persist it — that stored value is the whole replay defence.
 *
 * @param opts.window       steps either side of now to accept (clock drift)
 * @param opts.lastCounter  highest counter already spent by this user, or null
 * @returns the matching counter, or null
 */
export async function verifyTotp(secretBytes, code, unixSeconds, opts = {}) {
  try {
    const { step = 30, window = 1, lastCounter = null } = opts || {};
    const s = toNumber(step);
    const t = toNumber(unixSeconds);
    if (!Number.isFinite(s) || s <= 0) return null;
    if (!Number.isFinite(t) || t < 0) return null;

    // A window is a config value, never attacker-supplied, but an accidental
    // huge one would turn one login attempt into unbounded HMAC work.
    let w = toNumber(window);
    if (!Number.isFinite(w) || w < 0) w = 0;
    w = Math.min(Math.floor(w), 10);

    // Typed by hand or pasted out of an app, which pastes "123 456".
    if (typeof code !== 'string' && typeof code !== 'number') return null;
    const clean = String(code).replace(/\s+/g, '');
    // Shape first: refusing the wrong length before any HMAC means a flood of
    // junk costs the Worker nothing.
    if (!/^[0-9]{6}$/.test(clean)) return null;

    // Below 128 bits this is not a secret worth checking a code against; see
    // MIN_SECRET_BYTES. Refusing here rather than at enrollment is deliberate:
    // this is the call that grants access, and it is the only one that is still
    // reached years after a bad row was written.
    const secret = asBytes(secretBytes);
    if (!secret || secret.length < MIN_SECRET_BYTES) return null;

    const now = Math.floor(t / s);

    // An unreadable floor is not the same as no floor. `lastCounter` being
    // present at all means this account has spent a counter; if the stored value
    // cannot be read as a number — a corrupt column, a JSON object where an
    // integer was expected, an Infinity out of a bad migration — then any
    // counter in the window might be the spent one, and the honest answer is no.
    // Quietly dropping the floor instead would leave replay wide open for
    // exactly the accounts whose rows are damaged, with nothing to show for it.
    let floor = null;
    if (lastCounter !== null && lastCounter !== undefined) {
      const f = toNumber(lastCounter);
      if (!Number.isFinite(f)) return null;
      floor = Math.floor(f);
    }

    for (let i = -w; i <= w; i++) {
      const counter = now + i;
      if (counter < 0) continue;
      // The drift window is the reason replay matters here. A code stays valid
      // for step * (2w + 1) seconds, so "reuse it before it expires" is a wide
      // door, and it is shut by refusing any counter at or below the last one
      // this account already spent.
      if (floor !== null && counter <= floor) continue;
      const expect = await hotp(secret, counter);
      if (expect === null) return null;
      if (await safeEqual(expect, clean)) return counter;
    }
    return null;
  } catch {
    // Verification refuses; it does not fail. Whatever shape the input was, the
    // answer to "is this a valid code" is no.
    return null;
  }
}

// ------------------------------------------------------------ backup codes ---

// No 0/O, no 1/I/L, no U (reads as V in handwriting). These get printed and
// copied onto paper by someone who is about to be locked out, which is the
// worst possible moment to discover a character was ambiguous.
const BACKUP_ALPHABET = '23456789ABCDEFGHJKMNPQRSTVWXYZ';
const BACKUP_GROUP = 5;
const BACKUP_GROUPS = 2;
const BACKUP_LEN = BACKUP_GROUP * BACKUP_GROUPS;
// Derived from the alphabet rather than written out again, so the two cannot
// drift apart. The alphabet holds no regex metacharacters, so it drops into a
// character class as-is.
const BACKUP_SHAPE = new RegExp(`^[${BACKUP_ALPHABET}]{${BACKUP_LEN}}$`);

/**
 * Single-use codes for the admin whose phone is lost or wiped — without them a
 * lost authenticator means an out-of-band account recovery, which is the
 * weakest link in any of this.
 *
 * 10 characters from a 30-character alphabet is ~49 bits, far past guessable
 * against the portal's login rate limits.
 */
export function generateBackupCodes(n = 10) {
  const count = Number.isFinite(toNumber(n)) ? Math.max(0, Math.floor(toNumber(n))) : 0;
  const len = BACKUP_LEN;
  const out = [];
  for (let i = 0; i < count; i++) {
    let chars = '';
    while (chars.length < len) {
      // Rejection sampling: 256 is not a multiple of 30, so a plain modulo would
      // make the first 16 letters of the alphabet measurably likelier.
      const buf = crypto.getRandomValues(new Uint8Array(len));
      for (let j = 0; j < buf.length && chars.length < len; j++) {
        if (buf[j] >= 240) continue;
        chars += BACKUP_ALPHABET[buf[j] % BACKUP_ALPHABET.length];
      }
    }
    const groups = [];
    for (let k = 0; k < len; k += BACKUP_GROUP) groups.push(chars.slice(k, k + BACKUP_GROUP));
    out.push(groups.join('-'));
  }
  return out;
}

// Case and grouping are presentation. Someone reading a code off paper will type
// it lowercase, or with spaces instead of the hyphen, or with no separator at
// all, and all three are the same code.
function normaliseBackupCode(code) {
  return String(code == null ? '' : code).replace(/[^0-9a-zA-Z]/g, '').toUpperCase();
}

/**
 * Backup codes live in a database row, so they are stored as a hash — a dump
 * otherwise hands over ten working second factors per admin. PBKDF2-SHA256 at
 * 100k iterations, matching hashPassword() in worker.js so there is one cost
 * setting to reason about.
 */
export async function hashBackupCode(code, saltHex) {
  const normal = normaliseBackupCode(code);
  const key = await crypto.subtle.importKey(
    'raw', enc.encode(normal), 'PBKDF2', false, ['deriveBits'],
  );
  const bits = await crypto.subtle.deriveBits(
    // The salt is used as the hex text it is stored as, the way worker.js does
    // it — the bytes only have to be stable, not decoded.
    { name: 'PBKDF2', salt: enc.encode(String(saltHex == null ? '' : saltHex)), iterations: 100000, hash: 'SHA-256' },
    key, 256,
  );
  return toHex(bits);
}

export async function verifyBackupCode(code, saltHex, hashHex) {
  try {
    if (typeof hashHex !== 'string' || hashHex === '') return false;

    // Shape before PBKDF2, for both of the reasons verifyTotp checks a code's
    // shape before HMAC, and one more that is specific to this function.
    //
    // The cost reason: this runs on an unauthenticated login endpoint, and
    // 100k iterations of PBKDF2 is real CPU on a Worker. Junk should be free to
    // refuse. verifyTotp already works this way; this did not.
    //
    // The correctness reason: normaliseBackupCode() strips everything that is
    // not alphanumeric, so '', null, undefined, '   ' and '-----' all normalise
    // to the empty string, and all of them therefore hashed to hash('') and
    // matched any row that happened to hold hash('') — an absent code opening an
    // account. Requiring the real shape means nothing a caller can send
    // normalises to empty, so such a row is no longer a credential.
    const normal = normaliseBackupCode(code);
    if (!BACKUP_SHAPE.test(normal)) return false;

    return await safeEqual(await hashBackupCode(normal, saltHex), hashHex);
  } catch {
    return false;
  }
}

// --------------------------------------------------- secret at rest (AES-GCM) ---

// Versioned so a later algorithm change is a new prefix rather than a guess
// about what an existing row means.
const BLOB_V1 = 'v1';
const IV_BYTES = 12;

/**
 * SESSION_SECRET is already high-entropy, so HKDF is the right derivation: it
 * separates this key from every other use of the same secret without the
 * password-stretching cost PBKDF2 would add to every single sign-in. The info
 * label is what makes the separation — the same SESSION_SECRET used elsewhere
 * cannot produce this key.
 */
async function deriveAesKey(keyMaterial) {
  const raw = typeof keyMaterial === 'string'
    ? enc.encode(keyMaterial)
    : asBytes(keyMaterial);
  if (!raw || raw.length === 0) return null;
  const base = await crypto.subtle.importKey('raw', raw, 'HKDF', false, ['deriveKey']);
  return crypto.subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: new Uint8Array(0),
      info: enc.encode('wamv.totp.secret.v1'),
    },
    base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt'],
  );
}

/**
 * A TOTP secret is symmetric, and that makes it unlike the password hash in the
 * next column over: anyone who can read the row can mint valid codes for that
 * admin indefinitely, and nothing about the row shows they did. So it is
 * encrypted under a key derived from SESSION_SECRET, which lives in the Worker's
 * secrets and not in the database — a database dump alone is then inert.
 *
 * Returns `v1.<iv hex>.<ciphertext+tag hex>`.
 */
export async function encryptSecret(secretBytes, keyMaterial) {
  const bytes = asBytes(secretBytes);
  // An empty plaintext encrypts to a bare 16-byte tag, which decryptSecret
  // rejects by its own length check — so the pair would happily write a row that
  // can never be read back. Refuse it here instead, where there is still
  // something to tell the caller.
  if (!bytes || bytes.length === 0) return null;
  const key = await deriveAesKey(keyMaterial);
  if (!key) return null;
  // Fresh IV per encryption. GCM reuses a nonce at the cost of the key, so this
  // is never derived from anything about the row.
  const iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
  const ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, bytes);
  return `${BLOB_V1}.${toHex(iv)}.${toHex(ct)}`;
}

/**
 * null on anything that is not this exact blob, encrypted under this exact key:
 * a wrong key, a flipped bit, a truncated column, a value from some other
 * version. GCM's tag is what detects tampering, and its failure arrives as a
 * thrown DOMException — catching it here is what turns "someone edited the row"
 * into a refusal rather than a 500.
 */
export async function decryptSecret(blob, keyMaterial) {
  try {
    if (typeof blob !== 'string') return null;
    const parts = blob.split('.');
    if (parts.length !== 3 || parts[0] !== BLOB_V1) return null;
    const iv = fromHex(parts[1]);
    const ct = fromHex(parts[2]);
    if (!iv || iv.length !== IV_BYTES || !ct || ct.length <= 16) return null;
    const key = await deriveAesKey(keyMaterial);
    if (!key) return null;
    const out = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, ct);
    return new Uint8Array(out);
  } catch {
    return null;
  }
}
