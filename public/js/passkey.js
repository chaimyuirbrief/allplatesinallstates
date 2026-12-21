// WebAuthn in the browser: turn the server's JSON options into the binary shapes
// navigator.credentials wants, and the resulting credential back into JSON.
const toBuf = (s) => Uint8Array.from(atob(String(s).replace(/-/g, "+").replace(/_/g, "/").padEnd(Math.ceil(String(s).length / 4) * 4, "=")), (c) => c.charCodeAt(0)).buffer;
const fromBuf = (b) => {
  let s = "";
  for (const x of new Uint8Array(b)) s += String.fromCharCode(x);
  return btoa(s).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
};

export const passkeySupported = () => typeof window !== "undefined" && !!window.PublicKeyCredential && !!navigator.credentials;

export async function createPasskey(o) {
  const cred = await navigator.credentials.create({
    publicKey: {
      ...o,
      challenge: toBuf(o.challenge),
      user: { ...o.user, id: toBuf(o.user.id) },
      excludeCredentials: (o.excludeCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) })),
    },
  });
  return {
    id: cred.id, rawId: fromBuf(cred.rawId), type: cred.type,
    response: { clientDataJSON: fromBuf(cred.response.clientDataJSON), attestationObject: fromBuf(cred.response.attestationObject) },
  };
}

// mediation "conditional" shows the passkeys in the browser's autofill list instead of a dialog.
export async function getPasskey(o, { signal, mediation } = {}) {
  const cred = await navigator.credentials.get({
    signal,
    ...(mediation ? { mediation } : {}),
    publicKey: { ...o, challenge: toBuf(o.challenge), allowCredentials: (o.allowCredentials || []).map((c) => ({ ...c, id: toBuf(c.id) })) },
  });
  return {
    id: cred.id, rawId: fromBuf(cred.rawId), type: cred.type,
    response: {
      clientDataJSON: fromBuf(cred.response.clientDataJSON), authenticatorData: fromBuf(cred.response.authenticatorData),
      signature: fromBuf(cred.response.signature), userHandle: cred.response.userHandle ? fromBuf(cred.response.userHandle) : null,
    },
  };
}

// A cancelled or timed-out prompt is not an error worth showing.
export const cancelled = (e) => e && (e.name === "NotAllowedError" || e.name === "AbortError");
