// Staff sign-in for the admin console. Uses the site's own account API on this host,
// so the console's session cookie belongs to admin.allplatesinallstates.com only.
(function () {
  var $ = function (s) { return document.querySelector(s); };
  var pending = "";
  function msg(t) { $("#msg").textContent = t || ""; $("#msg").hidden = !t; }
  function post(path, body) {
    return fetch(path, { method: "POST", credentials: "same-origin", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) })
      .then(function (r) { return r.json().catch(function () { return {}; }); });
  }
  function enter() { location.replace("/"); }
  fetch("/api/console/bootstrap", { credentials: "same-origin", headers: { "X-Requested-With": "console" } })
    .then(function (r) { if (r.ok) enter(); else if (r.status === 403) msg("This account isn't on the staff. Sign in with a staff account."); })
    .catch(function () {});
  $("#loginForm").addEventListener("submit", function (e) {
    e.preventDefault(); msg("");
    post("/api/login", { email: $("#email").value, password: $("#password").value }).then(function (r) {
      if (!r.ok) return msg(r.error || "Sign-in failed.");
      if (r.needsCode) { pending = r.email; $("#loginForm").hidden = true; $("#codeForm").hidden = false; $("#code").focus(); return; }
      enter();
    }).catch(function () { msg("You're offline."); });
  });
  $("#codeForm").addEventListener("submit", function (e) {
    e.preventDefault(); msg("");
    post("/api/verify", { email: pending, code: $("#code").value }).then(function (r) {
      if (!r.ok) return msg(r.error || "That code isn't right.");
      enter();
    }).catch(function () { msg("You're offline."); });
  });
})();
