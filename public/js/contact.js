// The contact form (contact.html): POST /api/contact, which stores the message and emails the staff.
const $ = (s) => document.querySelector(s);
const topic = new URLSearchParams(location.search).get("topic");
if (topic && [...$("#cTopic").options].some((o) => o.value === topic)) $("#cTopic").value = topic;

const msg = (t, good = false) => { const el = $("#cMsg"); el.textContent = t; el.className = `msg ${good ? "good" : "bad"}`; el.hidden = !t; };

$("#contactForm").addEventListener("submit", async (e) => {
  e.preventDefault();
  const btn = e.target.querySelector("button");
  btn.disabled = true;
  msg("");
  try {
    const res = await fetch("/api/contact", {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ email: $("#cEmail").value, topic: $("#cTopic").value, message: $("#cMessage").value, website: $("#cWebsite").value }),
    });
    const r = await res.json().catch(() => ({}));
    if (!res.ok || !r.ok) return msg(r.error || "Couldn't send. Please try again.");
    e.target.reset();
    msg("Thanks, your message was sent. We'll reply by email.", true);
  } catch {
    msg("You're offline. Try again when you're connected.");
  } finally {
    btn.disabled = false;
  }
});
