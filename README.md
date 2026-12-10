# All Plates in All States

A license-plate game with a twist: spot **all 50 state plates while you're in each of the 50 states**. That's 50 × 50 = **2,500 sightings** to finish the board.

**Live:** https://allplatesinallstates.com/

One codebase serves as the website, the Android app and the iPhone/iPad app (an installable Progressive Web App). It works offline. An optional free account saves progress and syncs it across devices.

## How to play

1. **Spot**: pick the state you're in, then tap each plate as you see it. Tapping a seen plate again un-marks it, and every change can be undone from the toast.
2. **States**: see progress in all 50 states, sort it, and tap a state to switch to it.
3. **Board**: the full 50×50 grid. Rows are where you were and columns are the plates you saw.
4. **More**: your account, install instructions, and backup export/import.

## Install

| Platform | Steps |
|---|---|
| **Android** (Chrome) | Open the site and tap **Install app** (or ⋮ → *Install app*). |
| **iPhone / iPad** (Safari) | Open the site, tap **Share**, then **Add to Home Screen**. |
| **Desktop** (Chrome/Edge) | Click the install icon in the address bar. |

## Accounts and sync

- Sign up with an email address and a password. A 6-digit code is emailed to confirm the address, and the same kind of code resets a forgotten password.
- The app works fully without an account. Progress made before signing up is uploaded when you first sign in.
- Sync is automatic. Each change is saved about a second later, and again when the app is reopened or comes back online.
- Merging happens **per plate, by the time it last changed**, so un-marking a plate on one device isn't undone by an older copy on another.
- Passwords are stored as PBKDF2-SHA256 (100k iterations, per-user salt). Sessions are random tokens in an `HttpOnly; Secure; SameSite=Lax` `__Host-` cookie, stored server-side only as SHA-256 hashes. Email codes are stored as HMAC hashes, expire after 15 minutes and allow 5 tries. Sign-in, sign-up and code emails are rate-limited.
- **Passkeys** are named after their password manager from the AAGUID (`src/passkey-providers.js`), and can be renamed.
- **Passkeys and authenticator apps** (`src/mfa.js`): add them in More → Security. With either one on the account, a password sign-in asks for a second step: the passkey, then the app code, with an emailed code as the fallback.
  - A passkey also signs in on its own. The relying party is the apex domain, so one passkey works on the site and the admin console.
  - Authenticator secrets are AES-GCM encrypted with a key derived from `ACCOUNTS_KEY`. Codes can't be replayed.
  - WebAuthn, TOTP and QR code are vendored unchanged in `src/vendor/`.
  - Accounts with neither are prompted to add one after signing in ("Remind me later" waits 14 days).

## Architecture (Cloudflare)

| Piece | What |
|---|---|
| Worker `allplatesinallstates-com` | `src/worker.js`. It serves `public/` (static assets) and the API under `/api/*`, redirects `www.` to the apex, and sets security headers. |
| D1 `allplatesinallstates-db` | Tables `users`, `sessions`, `codes`, `progress`, `rate_limits`, `profiles` (leaderboard numbers), `roles` (staff), `admin_audit` and the console's security tables (migration 0008), defined in versioned migrations (`migrations/`). A daily cron at 04:23 UTC removes expired rows and sign-ups left unconfirmed for 7 days. |
| Admin console | `admin.allplatesinallstates.com`: the shared **Console kit** (`public/_admin/console`, vendored unchanged) and its `/api/console/*` contract (`src/console_api.js`), plus a staff sign-in page. It is only served on that host. |
| Email Sending | `send_email` binding `EMAIL`, sending from `accounts@allplatesinallstates.com`. The domain was enabled with `wrangler email sending enable allplatesinallstates.com`. |
| Secret `ACCOUNTS_KEY` | Random key for the code and rate-limit HMACs. Set it with `wrangler secret put ACCOUNTS_KEY`. Changing it invalidates outstanding codes only. |
| Custom domains | `allplatesinallstates.com`, `www.allplatesinallstates.com` and `admin.allplatesinallstates.com` (`wrangler.toml`). |

API (JSON): `GET /api/community?board=week|all|streak`, `GET|PUT /api/profile`, `GET /api/me`, `POST /api/signup`, `POST /api/verify`, `POST /api/resend`, `POST /api/login`, `POST /api/logout`, `POST /api/forgot`, `POST /api/reset`, `POST /api/mfa/{passkey/options,passkey,totp,email/send,email}`, `POST /api/passkey/{options,login}`, `GET /api/security`, `POST /api/security/{passkey/options,passkey,passkey/remove,totp/start,totp/confirm,totp/remove,snooze}`, `GET|PUT /api/progress`, `POST /api/delete-account`. Write requests must be `application/json`, and any `Origin` header must be same-origin.

## Community and stats

- `public/js/stats.js` computes XP, tiers, streaks (Mon–Wed required, Thu–Sun never reset, 3 restores a month), weekly XP, badges and the Stats screen from a progress document. The app and the Worker share it, so the leaderboards match what players see.
- On every sync the Worker recomputes the player's row in `profiles`, and the leaderboards read from there.

## Location and voice

- `public/js/geo.js` finds the state for a GPS fix on the device, using `public/data/states.geo.json`. That file holds US Census cartographic boundaries (2024, 1:5M), simplified to ~250 m, and is rebuilt with `scripts/build-geo.mjs`. It loads only when location is turned on, and the service worker keeps it for offline use.
- `public/js/voice.js` turns speech into plates. `parse()` is pure and unit-tested, and handles names, nicknames, "in <state>" and "undo". `listen()` wraps the browser's Web Speech API, which may use the browser's speech service. The mic button only appears where speech recognition is available.

## Android app

- `android/` is a Kotlin Android project: a Trusted Web Activity that opens the site full screen as an app called "All Plates" (`com.allplatesinallstates.app`).
  - It targets API 36 and needs API 24 or newer.
  - Its version comes from `package.json`.
- `node scripts/build-android.mjs [--upload]` builds a signed APK and Play bundle into `dist/android/`, and checks that the signature matches `/.well-known/assetlinks.json`.
  - `--upload` attaches the APK to this version's GitHub release. **Every release attaches it.**
  - It needs `JAVA_HOME` (JDK 17+), `ANDROID_HOME` (with the SDK licenses accepted) and `ALLPLATES_KEYSTORE_PROPERTIES`, which points to the upload key. The key is kept outside the repo and is never committed.
- `/android` redirects to the current release's APK while `ANDROID_APK` in `public/js/android-app.js` is true.
- Google Play: see `docs/play-store/` for the checklist, listing, and Data safety answers.

## Privacy and community guidelines

- **Pages:** `/privacy`, `/guidelines`, `/child-safety` and `/contact` (static pages in `public/`). Contact messages are stored and emailed to the owner, super admins and admins.
- **Rules agreed before posting:** a road name appears on leaderboards only after the player agrees to the guidelines (`profiles.guidelines_at`).
- **Name filter:** `src/moderation.js` `nameProblem` (tests: `test/moderation.test.mjs`).
- **Reports:** `POST /api/report` (no sign-in needed). Staff are emailed. Three or more distinct signed-in reporters hold the player off the leaderboards (`profiles.held_at`) until staff act.
- **Blocks:** `POST /api/block`, `GET /api/blocks` when signed in; kept on the device when signed out.
- **In the console:** the "Open reports" tile and the "Reported" filter. Staff close reports by renaming, clearing, hiding or suspending, or by setting "Reports → Reviewed".

## Chat

- `src/chat.js` holds forums (`ROOMS`) and private chats (`dms`). All of it requires sign-in, a road name, agreement to the guidelines, and 13+ confirmation (`users.age_confirmed_at`).
- **Consent:**
  - Forum membership (`chat_members`) is only ever changed by the player themselves.
  - A private chat is a request with no message. `POST /api/chat/send` refuses until `dms.accepted_at` is set.
- **Moderation:**
  - `textProblem` in `src/moderation.js` filters messages before they're sent.
  - Reports with a `messageId` copy the text into `reports.message_body`. Reports for "sexual" and "child_safety" take a message down at once.
  - Mutes are stored in `profiles.chat_muted_at`.
- **Retention:** messages are deleted after 30 days by the cron job.
- **Routes:**
  - `GET /api/chat`, `POST /api/chat/agree`, `POST /api/chat/settings`, `POST /api/chat/room`;
  - `GET /api/chat/messages?room=|dm=`, `POST /api/chat/send`, `POST /api/chat/delete`;
  - `POST /api/chat/dm/request`, `POST /api/chat/dm/respond`, `POST /api/chat/dm/close`.

## Admin console and roles

- Roles are five fixed tiers (`src/roles.js`): **owner**, **super admin**, **admin**, **assistant admin** and **member**. Staff act only on people below their tier and give only roles below their own.
- Invite people from the console's Invitations page. The role is granted when the invited address is confirmed (`src/invites.js`).
- The owner row is added by hand, so the address isn't in the repo: `npx wrangler d1 execute allplatesinallstates-db --remote --command "INSERT INTO roles (email, role, granted_at) VALUES ('you@example.com', 'owner', 0)"`.
- Staff sign in at `admin.allplatesinallstates.com/sign-in` with their normal account. The session cookie is for that host only.
- Admins and above can remove someone's passkey or reset their authenticator app (People → person → Sign-in). Use the "No MFA" filter to find unprotected accounts.
- Every staff action is recorded in `admin_audit` and shown in the console's Audit log. The log is hash-chained (`src/audit.js`): rows are sealed in id order, so "Verify integrity" names a row that was edited or removed. Deleting an account anonymises its rows without breaking the chain. Changes with an undo record can be reverted by super admins and the owner, with the same tier and lockout checks as the original change.
- **The full Console kit suite** (`src/console_api.js`, `src/console_security.js`, `src/security.js`):
  - **Settings** (`console_settings`): admin allowlist, device approval, staff MFA policy, auto-blacklist thresholds, alert email and throttle, record retention.
  - **Security visitors** (`visitors`): admin-host requests and sign-in attempts anywhere, one row per address per UTC day (players' page views are not recorded), scored at read time, pruned by the cron (`visitor_days`).
  - **IP allowlist** (`allowed_ips`, tiers 0/1/2) and **country rule**: admin host only. They never apply to players.
  - **Deny list** (`denied_ips`, manual or automatic, optional expiry): admin host plus every API write on the site. Page views stay open.
  - **Auto-blacklist**: blocks on failed sign-ins, many accounts tried, scanner paths or a hostile score. It never blocks an allowlisted address or one the owner or a super admin has a live session from; it alerts instead.
  - **Devices** (`admin_devices`, a `__Host-apas_device` cookie on the admin host): approve, block or revoke them. Optional gating refuses console sign-in from unapproved browsers; tier-2 addresses skip it.
  - **Security alerts** (`security_alerts`): emailed through `EMAIL` to the owner and super admins, throttled per event and subject.
  - **People**: lock and unlock (`users.locked_until`), close accounts (`users.status_kind = 'disabled'`), email a player, email-code toggle (`email_otp_off`), per-person second-factor rule (`mfa_required`), and the addresses sessions came from (`sessions.ip`).
  - **Self-lockout guard**: any write that would refuse the acting staff member's own address, country or browser is refused (409 `self_lockout`).
  - **Who can do what**: admins read the security pages and export. Super admins and the owner change them, close accounts and revert.
  - **Kit features left off on purpose**:
    - `people_create`: players create their own accounts and confirm they're 13+; staff invite instead.
    - `people_phones`: there are no phone numbers or SMS codes.
    - `people_permissions`, `people_account_type`, `people_multi_role`: access is the five fixed tiers.
    - `access_requests`: sign-up is open, and staff are invited.
    - `streak_restores`: restores belong to the player's own progress, and staff don't edit leaderboard streaks.

## Development

```sh
npm install
echo 'ACCOUNTS_KEY=dev-key-change-me' > .dev.vars
npx wrangler d1 migrations apply allplatesinallstates-db --local
npx wrangler dev --local-upstream localhost   # http://localhost:8787. Emails are written to .wrangler/tmp/email/
npm test                                       # unit tests, including the console over a D1 stand-in (node:sqlite)
```

- `public/`: the app (`index.html`, `css/`, `js/app.js`, `js/states.js`, `js/merge.js`, `sw.js`, `manifest.webmanifest`, `icons/`)
- `public/js/merge.js`: the progress document and merge rules, shared by the app and the Worker
- `public/js/version.js`: the app version (change it with `scripts/version.mjs`). Its value is also the service-worker cache name, so every release updates installed apps.

## Versioning and releases

The project is in **alpha**. Versions follow `MAJOR.MINOR.PATCH-alpha` (then `-beta`, `-rc`, and finally `1.0.0`). History is in [CHANGELOG.md](CHANGELOG.md).

The version lives in one place, `public/js/version.js`, and the bump script copies it everywhere else. To release:

1. `node scripts/version.mjs 0.0.3-alpha` (the next number). This updates `version.js`, the service-worker cache name (`public/sw.js`) and `package.json`, and opens a CHANGELOG section.
2. Fill in the CHANGELOG section, then open a PR and merge it. CI fails if the version files and the CHANGELOG disagree.
3. Deploy with `npm run deploy`. This applies D1 migrations and labels the Cloudflare Worker version with the release.
4. Tag and publish: `gh release create v0.0.3-alpha --prerelease --notes-file <section>`.

Every release bumps the last number by one (`0.0.1-alpha` → `0.0.2-alpha` → `0.0.3-alpha` …), whatever its size.

## Deploying

`npm run deploy` (`scripts/deploy.mjs`) applies pending D1 migrations and runs `wrangler deploy`, tagged with the app version.

The **Test & deploy to Cloudflare** workflow runs the tests on every push and PR. It deploys `main` automatically once the repo has the secrets `CLOUDFLARE_API_TOKEN` (a token with *Workers Scripts: Edit*, *D1: Edit*, *Workers Routes/Custom Domains: Edit* and *Email Sending: Edit*) and `CLOUDFLARE_ACCOUNT_ID`. Without them it only runs the tests.

The old GitHub Pages address (`chaimyuirbrief.github.io/allplatesinallstates`) now redirects here and retires its old service worker.

## Play Store / App Store (later)

- **Google Play:** wrap the PWA as a Trusted Web Activity with [Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap) or [PWABuilder](https://www.pwabuilder.com/), and serve `/.well-known/assetlinks.json` from `public/`.
- **Apple App Store:** PWABuilder can generate an iOS wrapper project. Building it needs a Mac, Xcode and an Apple Developer account.
