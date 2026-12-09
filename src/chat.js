// Chat: public forums and private chats, text only, for signed-in players 13+.
//
// Consent rules:
//   - Forums: a player sees and posts in a forum only after joining it themselves. There is no
//     way to add someone else to a forum.
//   - Private chats: a player can ask another for a private chat. The request carries no
//     message. Nothing can be sent until the other player accepts. Either player can end the
//     chat at any time, blocking ends it, and anyone can turn requests off.
//
// Safeguards (Google Play UGC policy, App Store 1.2): every message passes the filter in
// moderation.js (no links, contact details, sexual content, nudity requests or abuse);
// repeated sexual content mutes the sender automatically; any message can be reported, and
// reports of nudity or sexual content or of a child at risk take the message down at once.
// Blocked players never see each other's messages. Messages are deleted after 30 days.
import { json, body, session, limit, tooMany } from "./lib.js";
import { textProblem, mailStaff, consoleLink } from "./moderation.js";

export const ROOMS = [
  { key: "road", name: "Road chat", about: "Everyone, anywhere. Say hi and share your finds." },
  { key: "rare", name: "Rare plates", about: "Hawaii, Alaska, Delaware… brag about the hard ones." },
  { key: "northeast", name: "Northeast", about: "New England, New York, New Jersey, Pennsylvania." },
  { key: "south", name: "South", about: "From Virginia to Texas." },
  { key: "midwest", name: "Midwest", about: "Ohio to the Dakotas." },
  { key: "west", name: "West", about: "Rockies, Southwest and the Pacific." },
];
const ROOM = new Map(ROOMS.map((r) => [r.key, r]));
const MAX_LEN = 300;
const PAGE = 60;
const KEEP_DAYS = 30;
const STAFF = new Set(["owner", "superadmin", "admin", "assistant_admin"]);
const DECLINE_COOLDOWN = 30 * 864e5;

const pair = (x, y) => (x < y ? [x, y] : [y, x]);

/** What the signed-in player may do: { ok } or { ok: false, why }. */
async function chatter(env, s) {
  const p = await env.DB.prepare(
    `SELECT u.id, u.age_confirmed_at, u.suspended_at, p.handle, p.hidden, p.held_at, p.guidelines_at, p.chat_muted_at, p.dm_open, r.role
     FROM users u LEFT JOIN profiles p ON p.user_id = u.id LEFT JOIN roles r ON r.email = u.email AND u.verified_at IS NOT NULL WHERE u.id = ?`
  ).bind(s.user_id).first();
  const why = !p || p.suspended_at ? "suspended"
    : !p.handle ? "name"
    : !p.guidelines_at || !p.age_confirmed_at ? "agree"
    : p.hidden || p.held_at ? "held"
    : p.chat_muted_at ? "muted" : null;
  return { ...p, why, staff: STAFF.has(p?.role) };
}

const blockedEitherWay = (env, me, other) =>
  env.DB.prepare("SELECT 1 FROM blocks WHERE (user_id = ?1 AND blocked_id = ?2) OR (user_id = ?2 AND blocked_id = ?1)").bind(me, other).first();

async function dmFor(env, me, id) {
  const d = await env.DB.prepare("SELECT * FROM dms WHERE id = ?").bind(Number(id) || 0).first();
  return d && (d.a_id === me || d.b_id === me) ? d : null;
}

// Messages someone may see: not taken down (except their own), sender in good standing,
// nobody they blocked or who blocked them.
const VISIBLE = `(m.hidden_at IS NULL OR m.user_id = ?1)
  AND p.handle IS NOT NULL AND u.suspended_at IS NULL
  AND (m.user_id = ?1 OR (p.hidden = 0 AND p.held_at IS NULL))
  AND m.user_id NOT IN (SELECT blocked_id FROM blocks WHERE user_id = ?1)
  AND m.user_id NOT IN (SELECT user_id FROM blocks WHERE blocked_id = ?1)`;

async function messages(env, me, where, arg) {
  const { results } = await env.DB.prepare(
    `SELECT m.id, m.user_id, m.body, m.created_at, m.hidden_at, p.handle, CASE WHEN u.verified_at IS NOT NULL THEN r.role END AS role
     FROM chat_messages m JOIN users u ON u.id = m.user_id LEFT JOIN profiles p ON p.user_id = m.user_id LEFT JOIN roles r ON r.email = u.email
     WHERE ${where} = ?2 AND ${VISIBLE} ORDER BY m.id DESC LIMIT ${PAGE}`
  ).bind(me, arg).all();
  return results.reverse().map((m) => ({
    id: m.id, handle: m.handle, body: m.body, at: m.created_at, me: m.user_id === me,
    role: STAFF.has(m.role) ? m.role : null, hidden: !!m.hidden_at,
  }));
}

async function state(env, s, c) {
  const me = s.user_id;
  const joined = new Set((await env.DB.prepare("SELECT room FROM chat_members WHERE user_id = ?").bind(me).all()).results.map((r) => r.room));
  const { results } = await env.DB.prepare(
    `SELECT d.*, p.handle, (SELECT max(created_at) FROM chat_messages WHERE dm_id = d.id) AS last_at
     FROM dms d JOIN profiles p ON p.user_id = CASE WHEN d.a_id = ?1 THEN d.b_id ELSE d.a_id END
     WHERE (d.a_id = ?1 OR d.b_id = ?1) AND d.closed_at IS NULL AND d.declined_at IS NULL AND p.handle IS NOT NULL
       AND (CASE WHEN d.a_id = ?1 THEN d.b_id ELSE d.a_id END) NOT IN (SELECT blocked_id FROM blocks WHERE user_id = ?1)
     ORDER BY coalesce(last_at, d.accepted_at, d.created_at) DESC LIMIT 50`
  ).bind(me).all();
  return {
    ok: true,
    can: !c.why, why: c.why, staff: c.staff, dmOpen: c.dm_open !== 0,
    rooms: ROOMS.map((r) => ({ ...r, joined: joined.has(r.key) })),
    dms: results.map((d) => ({
      id: d.id, handle: d.handle,
      status: d.accepted_at ? "open" : d.requested_by === me ? "waiting" : "request",
      at: d.last_at || d.accepted_at || d.created_at,
    })),
  };
}

export async function handleChat(req, env, url) {
  if (!url.pathname.startsWith("/api/chat")) return null;
  const s = await session(req, env);
  if (!s) return json({ ok: false, error: "Sign in to chat." }, 401);
  const me = s.user_id;
  const route = `${req.method} ${url.pathname}`;
  const c = await chatter(env, s);
  const b = req.method === "POST" ? await body(req) : {};
  const refuse = (error, status = 403) => json({ ok: false, error, why: c.why }, status);
  const now = Date.now();

  switch (route) {
    case "GET /api/chat": return json(await state(env, s, c));

    // Confirm age (13+) and agree to the Community Guidelines before chatting.
    case "POST /api/chat/agree": {
      if (b.age !== true || b.agree !== true) return refuse("Tick both boxes to use chat.", 400);
      await env.DB.batch([
        env.DB.prepare("UPDATE users SET age_confirmed_at = coalesce(age_confirmed_at, ?) WHERE id = ?").bind(now, me),
        env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(me),
        env.DB.prepare("UPDATE profiles SET guidelines_at = coalesce(guidelines_at, ?) WHERE user_id = ?").bind(now, me),
      ]);
      return json(await state(env, s, await chatter(env, s)));
    }

    case "POST /api/chat/settings": {
      if (b.dmOpen !== undefined) {
        await env.DB.prepare("INSERT INTO profiles (user_id) VALUES (?) ON CONFLICT(user_id) DO NOTHING").bind(me).run();
        await env.DB.prepare("UPDATE profiles SET dm_open = ? WHERE user_id = ?").bind(b.dmOpen ? 1 : 0, me).run();
      }
      return json(await state(env, s, await chatter(env, s)));
    }

    // Join or leave a forum: only ever for yourself.
    case "POST /api/chat/room": {
      if (!ROOM.has(b.room)) return refuse("There's no such forum.", 404);
      if (b.join) {
        if (c.why) return refuse("You can't join forums right now.");
        await env.DB.prepare("INSERT OR IGNORE INTO chat_members (user_id, room, joined_at) VALUES (?,?,?)").bind(me, b.room, now).run();
      } else {
        await env.DB.prepare("DELETE FROM chat_members WHERE user_id = ? AND room = ?").bind(me, b.room).run();
      }
      return json(await state(env, s, c));
    }

    case "GET /api/chat/messages": {
      const room = url.searchParams.get("room"), dm = url.searchParams.get("dm");
      if (room) {
        if (!ROOM.has(room)) return refuse("There's no such forum.", 404);
        const member = await env.DB.prepare("SELECT 1 FROM chat_members WHERE user_id = ? AND room = ?").bind(me, room).first();
        if (!member) return refuse("Join this forum to read it.");
        return json({ ok: true, messages: await messages(env, me, "m.room", room) });
      }
      const d = await dmFor(env, me, dm);
      if (!d || d.closed_at || d.declined_at) return refuse("This chat has ended.", 404);
      // Before both accept there is nothing to read: a request carries no message.
      if (!d.accepted_at) return json({ ok: true, messages: [], pending: true });
      return json({ ok: true, messages: await messages(env, me, "m.dm_id", d.id) });
    }

    case "POST /api/chat/send": {
      if (c.why) return refuse(c.why === "muted" ? "Staff have turned off chat for your account." : "You can't chat right now.");
      const text = String(b.body ?? "").replace(/\s+/g, " ").trim();
      if (!text) return refuse("Write a message.", 400);
      if (text.length > MAX_LEN) return refuse(`Keep it under ${MAX_LEN} characters.`, 400);
      let room = null, dmId = null;
      if (b.room) {
        if (!ROOM.has(b.room)) return refuse("There's no such forum.", 404);
        const member = await env.DB.prepare("SELECT 1 FROM chat_members WHERE user_id = ? AND room = ?").bind(me, b.room).first();
        if (!member) return refuse("Join this forum to post in it.");
        room = b.room;
      } else {
        const d = await dmFor(env, me, b.dm);
        if (!d || d.closed_at || d.declined_at) return refuse("This chat has ended.", 404);
        if (!d.accepted_at) return refuse("You can send messages once they accept your request.");
        if (await blockedEitherWay(env, d.a_id, d.b_id)) return refuse("This chat has ended.", 404);
        dmId = d.id;
      }
      if (!(await limit(env, "chat", String(me), 8, 60)) || !(await limit(env, "chat-day", String(me), 400, 86400))) return tooMany();
      const same = await env.DB.prepare("SELECT 1 FROM chat_messages WHERE user_id = ? AND body = ? AND created_at > ?").bind(me, text, now - 120000).first();
      if (same) return refuse("You just sent that.", 400);

      const problem = textProblem(text);
      if (problem === "link" || problem === "contact")
        return refuse("To keep everyone safe, chat can't include links, emails, phone numbers, social media names or other apps.", 400);
      if (problem === "sexual") {
        // Three tries at sexual content in a day: chat is turned off until staff review.
        if (!(await limit(env, "chat-sexual", String(me), 2, 86400)) && !c.staff) {
          await env.DB.batch([
            env.DB.prepare("UPDATE profiles SET chat_muted_at = coalesce(chat_muted_at, ?) WHERE user_id = ?").bind(now, me),
            env.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?)")
              .bind(now, null, "automatic", "mute_chat", "account", String(me), "repeated sexual content blocked by the chat filter", null),
          ]);
          await mailStaff(env, `Chat muted automatically: ${c.handle}`, `"${c.handle}" tried to send sexual content in chat several times today, so their chat is off until reviewed.\n\nLast attempt: "${text}"\n\nReview: ${consoleLink(env, me)}`);
          return refuse("Chat is off for your account until staff review it. Sexual content isn't allowed.", 403);
        }
        return refuse("Sexual content, nudity and requests for pictures aren't allowed. Repeated tries turn off your chat.", 400);
      }
      if (problem === "personal") return refuse("For everyone's safety, don't ask for or share personal details like where someone lives or goes to school, phone numbers, or meeting up.", 400);
      if (problem) return refuse("That message isn't allowed by the Community Guidelines.", 400);
      const r = await env.DB.prepare("INSERT INTO chat_messages (user_id, room, dm_id, body, created_at) VALUES (?,?,?,?,?) RETURNING id").bind(me, room, dmId, text, now).first();
      return json({ ok: true, id: r.id });
    }

    // Remove a message: your own, or any as staff.
    case "POST /api/chat/delete": {
      const m = await env.DB.prepare("SELECT id, user_id FROM chat_messages WHERE id = ?").bind(Number(b.id) || 0).first();
      if (!m) return json({ ok: true });
      if (m.user_id !== me && !c.staff) return refuse("You can only remove your own messages.");
      if (m.user_id === me) await env.DB.prepare("DELETE FROM chat_messages WHERE id = ?").bind(m.id).run();
      else await env.DB.batch([
        env.DB.prepare("UPDATE chat_messages SET hidden_at = ?, hidden_why = 'staff' WHERE id = ?").bind(now, m.id),
        env.DB.prepare("INSERT INTO admin_audit (created_at, actor_id, actor_email, action, target_type, target_id, reason, ip_addr) VALUES (?,?,?,?,?,?,?,?)")
          .bind(now, me, s.email, "remove_chat_message", "account", String(m.user_id), `message ${m.id} removed from chat`, null),
      ]);
      return json({ ok: true });
    }

    // Ask for a private chat. No message goes with it.
    case "POST /api/chat/dm/request": {
      if (c.why) return refuse("You can't chat right now.");
      const h = String(b.handle || "").trim().toLowerCase();
      const t = h && (await env.DB.prepare(
        "SELECT p.user_id, p.handle, p.dm_open, p.hidden, p.held_at, p.chat_muted_at, u.age_confirmed_at, u.suspended_at FROM profiles p JOIN users u ON u.id = p.user_id WHERE p.handle_lc = ?"
      ).bind(h).first());
      const unavailable = () => refuse("That player isn't taking chat requests.", 403);
      if (!t) return refuse("There's no player with that road name.", 404);
      if (t.user_id === me) return refuse("That's you.", 400);
      if (!t.dm_open || t.suspended_at || t.hidden || t.held_at || t.chat_muted_at || !t.age_confirmed_at) return unavailable();
      if (await blockedEitherWay(env, me, t.user_id)) return unavailable();
      if (!(await limit(env, "dm-request", String(me), 10, 86400))) return tooMany();
      const [a, z] = pair(me, t.user_id);
      const d = await env.DB.prepare("SELECT * FROM dms WHERE a_id = ? AND b_id = ?").bind(a, z).first();
      if (d && !d.closed_at && !d.declined_at) {
        // They had already asked you: asking back is accepting.
        if (!d.accepted_at && d.requested_by !== me) await env.DB.prepare("UPDATE dms SET accepted_at = ? WHERE id = ?").bind(now, d.id).run();
      } else if (d) {
        if (d.declined_at && d.requested_by === me && now - d.declined_at < DECLINE_COOLDOWN) return unavailable();
        await env.DB.prepare("UPDATE dms SET requested_by = ?, created_at = ?, accepted_at = NULL, declined_at = NULL, closed_at = NULL WHERE id = ?").bind(me, now, d.id).run();
        await env.DB.prepare("DELETE FROM chat_messages WHERE dm_id = ?").bind(d.id).run();
      } else {
        await env.DB.prepare("INSERT INTO dms (a_id, b_id, requested_by, created_at) VALUES (?,?,?,?)").bind(a, z, me, now).run();
      }
      return json(await state(env, s, c));
    }

    // Accept or decline a request made to you. Only the person asked can accept.
    case "POST /api/chat/dm/respond": {
      const d = await dmFor(env, me, b.id);
      if (!d || d.closed_at || d.declined_at || d.accepted_at || d.requested_by === me) return refuse("That request isn't waiting any more.", 404);
      if (b.accept) {
        if (c.why) return refuse("You can't chat right now.");
        await env.DB.prepare("UPDATE dms SET accepted_at = ? WHERE id = ?").bind(now, d.id).run();
      } else await env.DB.prepare("UPDATE dms SET declined_at = ? WHERE id = ?").bind(now, d.id).run();
      return json(await state(env, s, c));
    }

    // End a private chat (or cancel your request). Its messages are deleted.
    case "POST /api/chat/dm/close": {
      const d = await dmFor(env, me, b.id);
      if (d && !d.closed_at) {
        await env.DB.batch([
          env.DB.prepare("UPDATE dms SET closed_at = ? WHERE id = ?").bind(now, d.id),
          // Reported messages stay as evidence (the report keeps a copy of the text).
          env.DB.prepare("DELETE FROM chat_messages WHERE dm_id = ?").bind(d.id),
        ]);
      }
      return json(await state(env, s, c));
    }
  }
  return json({ ok: false, error: "Not found." }, 404);
}

export const CHAT_KEEP_MS = KEEP_DAYS * 864e5;

/** Everything chat holds about an account, for account deletion (also used by the console). */
export function chatDeletes(env, id) {
  return [
    env.DB.prepare("DELETE FROM chat_messages WHERE user_id = ?1 OR dm_id IN (SELECT id FROM dms WHERE a_id = ?1 OR b_id = ?1)").bind(id),
    env.DB.prepare("DELETE FROM dms WHERE a_id = ?1 OR b_id = ?1").bind(id),
    env.DB.prepare("DELETE FROM chat_members WHERE user_id = ?").bind(id),
  ];
}
