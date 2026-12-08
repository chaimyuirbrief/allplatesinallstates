# Changelog

All notable changes to All Plates in All States are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) with an `-alpha` / `-beta` / `-rc` pre-release tag until 1.0.0.

## [0.0.7-alpha] - 2026-12-08

Passkeys and authenticator-app codes, and a prompt to set one up.

### Added
- **Passkeys.** Add one in More → Security; it uses Face ID, a fingerprint or the screen lock.
  - "Sign in with a passkey" signs in with no email or password.
  - It works on the site and the admin console.
- **Authenticator app codes (OTP).** Scan a QR code with Google Authenticator, 1Password, Authy or similar, then confirm with a code.
- **A second step at sign-in.** When an account has a passkey or an app, a password alone no longer signs in.
  - It asks for the passkey first, then the app's 6-digit code.
  - "Email me a code instead" is always there as a fallback.
- **A prompt to protect your account.** After signing in, accounts without a passkey or app are asked to add one.
  - "Remind me later" waits 14 days.
- **Staff sign-in:** the admin console's sign-in page has the passkey button and the second step.
- **Console updates:**
  - Each person's passkeys and authenticator app are listed, with a "No MFA" filter.
  - Admins and above can remove a passkey or reset an authenticator app for people below their tier. Both actions are audited.

### Changed
- After a password reset, an account with a passkey or app signs in again (with the second step) instead of being signed in automatically.
- Removing a passkey or turning off the app needs your password.
- Authenticator secrets are encrypted at rest (AES-GCM). Each code works only once.
- Sign-in steps expire after 10 minutes and allow 5 tries.

## [0.0.6-alpha] - 2026-12-08

Weekend-proof streaks and restores.

### Changed
- **Streaks never reset from Thursday morning to Monday night.**
  - Only Monday, Tuesday and Wednesday need a sighting.
  - Every day you do spot (weekends included) still adds to the streak.
  - Days follow your own time zone.
- **3 streak restores a month**, replacing streak freezes.
  - If you miss a Monday–Wednesday, the Community tab offers "Restore my streak", using one restore per missed day within 14 days.
  - Restores sync with your account and count toward the leaderboards.
- Streak notes say exactly when your streak is safe until ("safe until Monday night").

## [0.0.5-alpha] - 2026-12-08

Staff tiers and invitations.

### Added
- **Five tiers**, highest first:
  1. **Owner**: everything.
  2. **Super admin**: also deletes accounts and names admins.
  3. **Admin**: invites people, names assistant admins, suspends and signs out players, and sees full emails.
  4. **Assistant admin**: renames players and hides them from leaderboards, and sees masked emails.
  5. **Member**: everyone else.
  - Staff act only on people below their tier and give only roles below their own.
- **Invitations** in the admin console (Invite someone, Resend, Revoke), with an email from accounts@allplatesinallstates.com.
  - The link pre-fills sign-up. The role is granted only when the invited address is confirmed with its emailed code.
  - Someone who already has an account gets the role right away.
- Staff see their tier on their account and an "Open the admin console" link. Leaderboard tags show the tier.

### Changed
- "Moderator" is now **Assistant admin**. Existing moderators keep the same powers.
- Request bodies may be up to 32 KB (needed for passkeys, coming next).

## [0.0.4-alpha] - 2026-12-08

### Changed
- **"Set my state from my location" is on by default.** The app asks for location permission as soon as it opens and starts following your state, with no tap needed. The "Let the app follow your state" card is gone.
- Picking a state by hand pauses location until you next open the app. To keep it off, turn it off in More → Location & voice.
- If you decline the browser's location prompt, the app keeps working with the state picker and asks again on a later visit. Your browser may stop asking after repeated declines.

## [0.0.3-alpha] - 2026-12-08

Location and voice: log plates hands-free.

### Added
- **Follow your location.** On first visit the app offers to use your location. Once allowed, it switches to whichever state you're in as you drive (for example "📍 Welcome to Kentucky!").
  - The state is worked out **on your device** from US Census state boundaries, which are downloaded once and kept for offline use. Your position is never sent or saved.
  - Choosing a state by hand pauses it. Tap 📍 to turn it back on.
  - On a bridge, a lake shore or a small island it picks the nearest state within ~5 km. Outside the 50 states it says so.
- **Voice logging.** Tap the mic on the Spot screen and say a plate:
  - "Jersey spotted", "Texas and Ohio", "Cali", "Mass plate". Full names, common nicknames and capital-letter codes all work.
  - "Cali in Nevada" logs it in another state. "I'm in Ohio" switches your state.
  - "Undo" takes back the last thing you said. A plate you already have is noted, not counted twice.
  - The mic keeps listening until you tap Done, switch apps, or stay quiet for 2 minutes.
  - Entries are read back ("New Jersey, logged in Tennessee") so you can keep your eyes up. You can turn this off in More → Location & voice.
- More → Location & voice settings.

### Changed
- The site now allows location and the microphone for its own pages (they were turned off before).

## [0.0.2-alpha] - 2026-12-08

Community, stats and admin console.

### Added
- **Stats tab** (replaces the States tab):
  - Total % of all 2,500 combinations, with a progress ring and how many are left.
  - States completed and visited, different plates found, and "home plates" (a state's own plate spotted in that state).
  - Days spotting, best day, plates per spotting day, the last 7 and 30 days, and the time to finish at your 30-day pace.
  - Completion by region (Northeast, Midwest, South, West).
  - Plates seen in the most and fewest states, and your rarest finds.
  - When you spot, by weekday and by hour.
  - The per-state progress list, sortable.
- **Community tab**:
  - **Tiers**: 8 ranks from Learner's Permit to Hall of Fame, by total sightings, with a progress bar and a celebration when you rank up.
  - **XP**: 10 per plate and a 500 bonus per completed state.
  - **Streaks**: spot a plate every day. Each 7 days in a row earns a streak freeze (hold up to 2), which covers a missed day. Days follow your own time zone.
  - **Leaderboards**: this week (resets Monday 00:00 UTC), all-time XP and current streaks, with your own rank shown.
  - **16 badges**, such as Aloha!, Rare Pair, Sea to Shining Sea and Week Warrior.
  - **Road names**: a public name, optional home state, and an option to stay off the leaderboards. Emails are never shown.
- Streak / tier / XP strip on the Spot screen, plus XP, streak and badge callouts when you spot a plate.
- **Admin console** at admin.allplatesinallstates.com, built on the same **Console kit** (v1.1.3, vendored unchanged) and `/api/console/*` contract as the owner's other sites:
  - Overview: accounts, activity, average and best board completion, live streaks, plates logged, and the setup checks.
  - People: search, details, road-name edit, staff notes, hide from leaderboards, suspend, role, end sessions and delete.
  - Roles & permissions, Streaks (the spotting-streak leaderboard), Sessions and the Audit log, with Export to TXT, JSON, CSV, Word, PDF or HTML.
  - Owner: everything. Moderators: rename and hide players, and they see masked emails.
- Staff roles (owner, moderator), shown as tags on the leaderboards.
- Suspended accounts are signed out everywhere and can't sign in.

### Changed
- The database schema now lives in versioned D1 migrations (`migrations/`), and deploys apply them.

## [0.0.1-alpha] - 2026-12-08

First alpha release.

### Added
- **Game:** track all 50 state plates spotted in each of the 50 states (2,500 sightings).
  - Spot screen: choose the state you're in and tap plates. Includes search, Need/Seen filters, undo, the date each plate was spotted, and a celebration when a state reaches 50/50.
  - States screen: progress for every state, sightings out of 2,500, states completed and started, and sorting.
  - Board screen: the full 50×50 grid. Tap a row to spot in that state.
  - Backup export/import (merge or replace) and per-state or full reset, each with undo.
- **Installable app (PWA)** for Android, iPhone/iPad and desktop: works offline and has app icons, Android install button and iOS "Add to Home Screen" hint.
- **Accounts** at allplatesinallstates.com: email and password sign-up confirmed with a 6-digit emailed code, sign in and out, password reset by emailed code, and account deletion.
- **Progress sync** across devices: automatic, merged per plate so the most recent change wins (marks and un-marks), and progress made before signing up is uploaded.
- **Infrastructure:** Cloudflare Worker `allplatesinallstates-com`, D1 database `allplatesinallstates-db`, Cloudflare Email Sending from `accounts@allplatesinallstates.com`, daily cleanup cron, security headers and rate limits.
- Version shown in the app (More tab), in the `X-App-Version` header and in `/api/me`.

### Changed
- The old GitHub Pages address redirects to https://allplatesinallstates.com/.

[0.0.2-alpha]: https://github.com/chaimyuirbrief/allplatesinallstates/releases/tag/v0.0.2-alpha
[0.0.1-alpha]: https://github.com/chaimyuirbrief/allplatesinallstates/releases/tag/v0.0.1-alpha
