// Staff sign-in for the admin console. Uses the site's own account API on this host,
// so the console's session cookie belongs to admin.allplatesinallstates.com only.
// Second step (passkey → authenticator app → email code) as on the site.
import { passkeySupported, getPasskey, cancelled } from "/passkey.js";

const $ = (s) => document.querySelector(s);
let pending = "", mfa = null, prompt = null;
// Cancel an open passkey prompt (when switching to another way of signing in).
const stopPrompt = () => { if (prompt) { prompt.abort(); prompt = null; } };
const msg = (t) => { $("#msg").textContent = t || ""; $("#msg").hidden = !t; };
const post = (path, body) => fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body || {}) })
  .then((r) => r.json().catch(() => ({})));
const enter = () => location.replace("/");

fetch("/api/console/bootstrap", { credentials: "same-origin", headers: { "X-Requested-With": "console" } })
  .then(async (r) => {
    if (r.ok) return enter();
    // 403: not staff, a browser waiting for approval, or staff without a second factor. The server says which.
    if (r.status === 403) msg((await r.json().catch(() => ({}))).error || "This account isn't on the staff. Sign in with a staff account.");
  })
  .catch(() => {});

$("#passkeyBtn").hidden = !passkeySupported();
$("#passkeyBtn").addEventListener("click", async () => {
  msg("");
  try {
    const o = await post("/api/passkey/options");
    if (!o.ok) return msg(o.error);
    const r = await post("/api/passkey/login", { id: o.id, credential: await getPasskey(o.options) });
    if (!r.ok) return msg(r.error);
    enter();
  } catch (e) { if (!cancelled(e)) msg("Couldn't use a passkey here. Sign in with your email and password."); }
});

$("#loginForm").addEventListener("submit", async (e) => {
  e.preventDefault(); msg("");
  try {
    const r = await post("/api/login", { email: $("#email").value, password: $("#password").value });
    if (!r.ok) return msg(r.error || "Sign-in failed.");
    if (r.needsCode) { pending = r.email; $("#loginForm").hidden = true; $("#codeForm").hidden = false; $("#code").focus(); return; }
    if (r.mfa) return startMfa(r.mfa);
    enter();
  } catch { msg("You're offline."); }
});
$("#codeForm").addEventListener("submit", async (e) => {
  e.preventDefault(); msg("");
  try {
    const r = await post("/api/verify", { email: pending, code: $("#code").value });
    if (!r.ok) return msg(r.error || "That code isn't right.");
    enter();
  } catch { msg("You're offline."); }
});

function startMfa(m) {
  mfa = { ticket: m.ticket, methods: m.methods.filter((k) => k !== "passkey" || passkeySupported()), i: 0 };
  $("#loginForm").hidden = true; $("#mfaCard").hidden = false;
  show();
}
async function show() {
  stopPrompt();
  const kind = mfa.methods[mfa.i];
  for (const k of ["passkey", "totp", "email"]) $(`#mfa-${k}`).hidden = k !== kind;
  $("#mfaOther").hidden = mfa.methods.length < 2;
  msg("");
  if (kind === "totp") $("#totpCode").focus();
  if (kind === "email") {
    const r = await post("/api/mfa/email/send", { ticket: mfa.ticket });
    msg(r.ok ? `We emailed a code to ${r.email}.` : r.error);
    $("#emailCode").focus();
  }
  if (kind === "passkey") usePasskey();
}
async function usePasskey() {
  try {
    const o = await post("/api/mfa/passkey/options", { ticket: mfa.ticket });
    if (!o.ok) return msg(o.error);
    prompt = new AbortController();
    const r = await post("/api/mfa/passkey", { ticket: mfa.ticket, credential: await getPasskey(o.options, { signal: prompt.signal }) });
    if (!r.ok) return msg(r.error);
    enter();
  } catch (e) { if (!cancelled(e)) msg("That passkey didn't work. Try again, or use another way."); }
}
const code = (path, input) => async (e) => {
  e.preventDefault(); msg("");
  const r = await post(path, { ticket: mfa.ticket, code: input.value.replace(/\s/g, "") });
  if (!r.ok) return msg(r.error);
  enter();
};
$("#mfaPasskeyBtn").addEventListener("click", usePasskey);
$("#mfa-totp").addEventListener("submit", code("/api/mfa/totp", $("#totpCode")));
$("#mfa-email").addEventListener("submit", code("/api/mfa/email", $("#emailCode")));
$("#mfaOther").addEventListener("click", () => { mfa.i = (mfa.i + 1) % mfa.methods.length; show(); });
