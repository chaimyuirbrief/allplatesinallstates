// Passkeys and authenticator-app codes: the vendored libraries as src/mfa.js uses them.
import { test } from "node:test";
import assert from "node:assert/strict";
import { makeAuthenticator } from "./_authenticator.mjs";
import { newChallenge, verifyRegistration, verifyAssertion } from "../src/vendor/webauthn.js";
import { generateSecret, totp, verifyTotp, encryptSecret, decryptSecret, otpauthUri, base32Encode } from "../src/vendor/totp.js";
import { qrSvg } from "../src/vendor/qr.js";

const RP = "allplatesinallstates.com", ORIGIN = `https://${RP}`;

test("passkey: register, then sign in; wrong origin, challenge or signature refused", async () => {
  const a = await makeAuthenticator(RP, ORIGIN);
  const regChallenge = newChallenge();
  const cred = await a.register(regChallenge);
  const reg = await verifyRegistration({ ...cred.response, expectedChallenge: regChallenge, expectedOrigin: ORIGIN, expectedRpId: RP });
  assert.equal(reg.ok, true, reg.reason);

  const check = async (challenge, opts = {}, expected = challenge, origin = ORIGIN) => {
    const as = await a.assert(challenge, opts);
    return verifyAssertion({
      credentialId: as.rawId, expectedCredentialId: reg.credentialId,
      authenticatorData: as.response.authenticatorData, clientDataJSON: as.response.clientDataJSON, signature: as.response.signature,
      publicKeyJwk: reg.publicKeyJwk, algorithm: reg.algorithm, expectedChallenge: expected, expectedOrigin: origin, expectedRpId: RP, storedSignCount: reg.signCount,
    });
  };
  const c = newChallenge();
  assert.equal((await check(c)).ok, true);
  assert.equal((await check(c, {}, newChallenge())).ok, false, "other challenge");
  assert.equal((await check(c, { tamper: true })).ok, false, "bad signature");
  assert.equal((await check(c, {}, c, "https://admin.allplatesinallstates.com")).ok, false, "origin must match exactly");
});

test("authenticator app: codes, replay and clock window", async () => {
  const secret = generateSecret();
  const now = 1_800_000_000;
  const code = await totp(secret, now);
  const n = await verifyTotp(secret, code, now);
  assert.notEqual(n, null);
  assert.equal(await verifyTotp(secret, code, now, { lastCounter: n }), null, "same code twice");
  assert.notEqual(await verifyTotp(secret, await totp(secret, now - 30), now), null, "one step of drift ok");
  assert.equal(await verifyTotp(secret, await totp(secret, now - 600), now), null, "old code refused");
  assert.equal(await verifyTotp(secret, "12345", now), null);
});

test("authenticator secret is stored encrypted and set up by QR", async () => {
  const secret = generateSecret();
  const blob = await encryptSecret(secret, "k".repeat(43));
  assert.ok(!String(blob).includes(base32Encode(secret)));
  assert.deepEqual([...(await decryptSecret(blob, "k".repeat(43)))], [...secret]);
  assert.equal(await decryptSecret(blob, "z".repeat(43)).catch(() => null), null, "wrong key");
  const uri = otpauthUri({ secret, account: "a@example.com", issuer: "All Plates in All States" });
  assert.match(uri, /^otpauth:\/\/totp\//);
  assert.match(qrSvg(uri), /^<svg/);
});

import { aaguidString, providerName } from "../src/passkey-providers.js";
test("passkeys are named after the password manager that made them", () => {
  const hex = (h) => Uint8Array.from(h.replace(/-/g, "").match(/../g), (x) => parseInt(x, 16));
  assert.equal(providerName(aaguidString(hex("bada5566-a7aa-401f-bd96-45619a55120d"))), "1Password");
  assert.equal(providerName(aaguidString(hex("08987058-cadc-4b81-b6e1-30de50dcbe96"))), "Windows Hello");
  assert.equal(providerName(aaguidString(hex("ea9b8d66-4d01-1d21-3ce4-b6b48cb575d4"))), "Google Password Manager");
  assert.equal(aaguidString(new Uint8Array(16)), null, "all-zero AAGUID: fall back to the device");
  assert.equal(providerName(aaguidString(hex("12345678-1234-1234-1234-123456789abc"))), null);
});
