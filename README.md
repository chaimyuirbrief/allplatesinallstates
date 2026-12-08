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

## Architecture (Cloudflare)

| Piece | What |
|---|---|
| Worker `allplatesinallstates-com` | `src/worker.js`. It serves `public/` (static assets) and the API under `/api/*`, redirects `www.` to the apex, and sets security headers. |
| D1 `allplatesinallstates-db` | Tables `users`, `sessions`, `codes`, `progress` and `rate_limits` (`schema.sql`). A daily cron at 04:23 UTC removes expired rows and sign-ups left unconfirmed for 7 days. |
| Email Sending | `send_email` binding `EMAIL`, sending from `accounts@allplatesinallstates.com`. The domain was enabled with `wrangler email sending enable allplatesinallstates.com`. |
| Secret `ACCOUNTS_KEY` | Random key for the code and rate-limit HMACs. Set it with `wrangler secret put ACCOUNTS_KEY`. Changing it invalidates outstanding codes only. |
| Custom domains | `allplatesinallstates.com`, `www.allplatesinallstates.com` (`wrangler.toml`). |

API (JSON): `GET /api/me`, `POST /api/signup`, `POST /api/verify`, `POST /api/resend`, `POST /api/login`, `POST /api/logout`, `POST /api/forgot`, `POST /api/reset`, `GET|PUT /api/progress`, `POST /api/delete-account`. Write requests must be `application/json`, and any `Origin` header must be same-origin.

## Development

```sh
npm install
echo 'ACCOUNTS_KEY=dev-key-change-me' > .dev.vars
npx wrangler d1 execute allplatesinallstates-db --local --file schema.sql
npx wrangler dev --local-upstream localhost   # http://localhost:8787. Emails are written to .wrangler/tmp/email/
npm test                                       # merge/sync unit tests
```

- `public/`: the app (`index.html`, `css/`, `js/app.js`, `js/states.js`, `js/merge.js`, `sw.js`, `manifest.webmanifest`, `icons/`)
- `public/js/merge.js`: the progress document and merge rules, shared by the app and the Worker
- `public/js/version.js`: the app version (change it with `scripts/version.mjs`). Its value is also the service-worker cache name, so every release updates installed apps.

## Versioning and releases

The project is in **alpha**. Versions follow `MAJOR.MINOR.PATCH-alpha` (then `-beta`, `-rc`, and finally `1.0.0`). History is in [CHANGELOG.md](CHANGELOG.md).

The version lives in one place, `public/js/version.js`, and the bump script copies it everywhere else. To release:

1. `node scripts/version.mjs 0.0.2-alpha`. This updates `version.js`, the service-worker cache name (`public/sw.js`) and `package.json`, and opens a CHANGELOG section.
2. Fill in the CHANGELOG section, then open a PR and merge it. CI fails if the version files and the CHANGELOG disagree.
3. Deploy with `npm run deploy`. This labels the Cloudflare Worker version `v0.0.2-alpha`.
4. Tag and publish: `gh release create v0.0.2-alpha --prerelease --notes-file <section>`.

Patch (`0.0.x`) is for fixes and small changes, and minor (`0.x.0`) is for notable features.

## Deploying

`npm run deploy` (`scripts/deploy.mjs`) applies `schema.sql` (idempotent) and runs `wrangler deploy`, tagged with the app version.

The **Test & deploy to Cloudflare** workflow runs the tests on every push and PR. It deploys `main` automatically once the repo has the secrets `CLOUDFLARE_API_TOKEN` (a token with *Workers Scripts: Edit*, *D1: Edit*, *Workers Routes/Custom Domains: Edit* and *Email Sending: Edit*) and `CLOUDFLARE_ACCOUNT_ID`. Without them it only runs the tests.

The old GitHub Pages address (`chaimyuirbrief.github.io/allplatesinallstates`) now redirects here and retires its old service worker.

## Play Store / App Store (later)

- **Google Play:** wrap the PWA as a Trusted Web Activity with [Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap) or [PWABuilder](https://www.pwabuilder.com/), and serve `/.well-known/assetlinks.json` from `public/`.
- **Apple App Store:** PWABuilder can generate an iOS wrapper project. Building it needs a Mac, Xcode and an Apple Developer account.
