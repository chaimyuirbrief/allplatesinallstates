# Changelog

All notable changes to All Plates in All States are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) with an `-alpha` / `-beta` / `-rc` pre-release tag until 1.0.0.

## [0.0.12-alpha] - 2026-12-10

The admin console gets the full set of tools the owner's other sites have. Players see no difference.

### Added
- **Settings** in the console: who can reach the console, the auto-blacklist, security alert emails, and how long security records are kept. Every change is recorded and emailed to the owner and super admins.
- **Security**: every address that reached the admin console or tried to sign in (on the site or the console), one row per address per day, scored and sorted worst first. Open one to see why it scored, or export the list as CSV.
- **IP allowlist** and **country rule** for the admin console only. They are off until turned on, and they never apply to players.
- **Deny list**: block an address or range, for a while or for good. A blocked address can't reach the console or sign in, sign up, reset a password or sync on the site; it can still view pages.
- **Auto-blacklist**: an address that keeps failing sign-ins, tries many accounts, or probes the console for things like `/.env` is blocked for a day by itself. It never blocks an allowlisted address or one the owner or a super admin is signed in from; it sends an alert instead.
- **Devices**: browsers staff use for the console. Approve, rename, block or revoke them, and optionally let only approved browsers sign in.
- **Security alerts**: a list of every alert, who it went to and whether it was sent, plus a "Send test alert" button.
- **On a person's record**: lock sign-in (for a while or until unlocked), close an account (super admins), email a player, switch email codes off for someone who has a passkey or app, require a second step for someone, reset every second factor, and see the addresses they signed in from.
- **Audit log**: entries are hash-chained, so "Verify integrity" shows if one was changed or removed; many changes can be reverted; the log can be exported as CSV.

### Changed
- Nothing in the console can cut off the person using it: a change that would block your own address, country or browser is refused with a note saying what to do first.
- Roles show their rank (1 is the owner). Admins can now read the security pages; super admins and the owner can change them.
- A wrong password is counted on the account, and the count shows in the console.
- The staff sign-in page now says why the console refused an account (not staff, browser waiting for approval, or no second factor).

## [0.0.11-alpha] - 2026-12-09

### Added
- **Rename passkeys in the admin console.** On a person's **Sign-in & MFA** tab, each passkey now has **Rename** next to **Remove**. Staff can always rename their own. Renaming someone else's takes the same rights as removing it, and it's recorded in the audit log.

### Fixed
- **Renaming a passkey in the app** (More → Security) now opens a name field right in the list instead of a browser pop-up, which some browsers and in-app browsers block or silence. Save keeps the new name; Cancel leaves it as it was.

## [0.0.10-alpha] - 2026-12-09

Fixes found by testing the Android app on an Android 16 emulator.

### Changed
- **Location is asked for only when you tap "Use my location".** A first visit no longer asks the moment the game opens, as the Privacy Policy and Google Play expect. Once you've allowed it, the game follows your location automatically, as before.
- **Location works without Google's network location.** If the quick low-power fix never arrives (no Google location services, or offline), the game tries GPS instead of stopping at "Location unavailable".

### Fixed
- **The Android app crashed as soon as it opened** (every build so far). The browser helper turns on its "Manage space" screen at start-up, and the app never declared it. It's declared now, so Android's **Manage space** button opens the site's data settings.
- **No analytics script on the site's pages.** Cloudflare was adding its Web Analytics script to every page. The site's security policy already blocked it, so nothing was collected, but each page logged an error. Pages are now sent so Cloudflare leaves them unchanged, and the site compresses them itself.

## [0.0.9-alpha] - 2026-12-09

Chat, with consent built in and moderation for Google Play and the App Store.

### Added
- **Chat** in the Community tab. It's text only, for signed-in players 13 and older.
  - **Forums:** Road chat, Rare plates, Northeast, South, Midwest and West. You see and post in a forum only after joining it yourself, and you can leave any time. Nobody can add anyone else.
  - **Private chats:** ask a player from ⋯ on their name or message, or by road name. A request carries no message, and nothing can be sent by either player until the other accepts.
    - You can decline (they aren't told why) or end a chat, which deletes its messages.
    - You can turn off requests completely.
    - Blocking ends a private chat and hides each player's messages from the other.
- **Chat safety:**
  - **Filtered before sending:** links, emails, phone numbers, @handles, other apps, sexual content and requests for pictures, questions about where someone lives or goes to school, plans to meet, "keep it a secret", and abuse.
  - **Automatic mute:** trying to send sexual content three times in a day turns off chat until staff review it.
  - **Report any message.** "Nudity or sexual content" and "A child may be at risk" take a message down at once, and a child-safety report also mutes the sender. Any other message comes down after two players report it. Staff get an email, marked URGENT for these two reasons.
  - **Staff tools:** staff can remove any message from the app, and in the admin console they can mute or unmute chat, see a player's recent forum posts and the text of reported messages, and remove reported messages. There's also a "Muted in chat" filter and overview item.
  - **Privacy:** staff never see private messages unless someone in that chat reports one.
- **Age confirmation:** creating an account now needs a tick for "I'm 13 or older". Existing players confirm before their first chat.
- **Child Safety Standards** page (/child-safety), with "A child safety concern" as a contact-form topic, flagged URGENT for staff.

### Changed
- **Privacy Policy and Community Guidelines** now cover chat:
  - who sees messages, and that staff read private messages only when reported;
  - 30-day message retention;
  - the chat rules;
  - reporting child exploitation to NCMEC.
- Deleting an account also deletes its chat messages, private chats and forum memberships.
- **Play Store drafts updated:**
  - Data safety adds "Other in-app messages".
  - Content rating answers: chat moderation Yes, friends-only No, online content Yes.
  - New App access, Advertising ID and Child Safety Standards answers.
  - Listing mentions chat.

### Fixed
- After a reload on the Community tab, chat now appears once your profile arrives, instead of asking you to sign in.

## [0.0.8-alpha] - 2026-12-08

The Android app, a Privacy Policy and Community Guidelines that are enforced, and named passkeys.

### Added
- **Android app** ("All Plates"). It opens the game full screen as a real app, so there's no need for a Chrome shortcut.
  - Download it from More → Install, at allplatesinallstates.com/android, or from the release files. From now on, every release attaches the APK.
  - Built from a Kotlin project in `android/` as a Trusted Web Activity, so it always runs the current site. It targets Android 16 and needs Android 7.0 or newer.
  - The same build produces a Google Play bundle (`.aab`). Store listing, Data safety answers and graphics are in `docs/play-store/`.
- **Privacy Policy** (/privacy), **Community Guidelines** (/guidelines) and a **contact form** (/contact), linked from More, sign-up and the leaderboards.
- **Report and block players.** Tap ⋯ next to anyone on a leaderboard.
  - Reports go to staff by email and into a queue in the admin console. Staff aim to review within 24 hours.
  - Blocked players disappear from your boards. Manage them in More → Blocked players.
- **Automatic hold.** A player reported by 3 or more different signed-in players leaves the leaderboards until staff review the reports.
- **Agreeing to the guidelines.** Choosing a road name now needs a tick to agree to the Community Guidelines. Players who already have a name are asked once.
- **Passkey names:**
  - New passkeys are named after the password manager that holds them: 1Password, Windows Hello, Google Password Manager, Apple Passwords, Bitwarden, Dashlane, Samsung Pass and more.
  - **Rename** any passkey in More → Security.
- **Admin console:**
  - "Open reports" tile and a "Reported" filter.
  - Each report (reason, details, who sent it) appears on the person's record.
  - Set "Reports → Reviewed" to close reports with no action. Renaming, clearing the name, hiding or suspending also closes them.

### Changed
- **Stronger road-name filter:** catches look-alike spellings (numbers and symbols for letters, repeated letters, split words) and names that pretend to be staff, while allowing words like "Peacock" or "Dickens".
- **Deleting an account** also removes its blocks, the reports about it and its contact messages, and removes its email from the staff log.
- Resolved reports and contact messages are deleted after a year.

### Fixed
- The offline copy of the game is no longer replaced by another page (like /privacy) after visiting it.
- On a fresh load of the Community tab, the road-name form now appears once your profile arrives.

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
