# Google Play: Data safety, content rating and app content (draft answers)

Answers for Play Console → **Policy → App content**. They match the
[Privacy Policy](https://allplatesinallstates.com/privacy) and the code as of v0.0.8-alpha.
If the app starts collecting something new, update the policy, this file and the form together.

## Data safety form

**Does your app collect or share any of the required user data types?** Yes (only for the optional account).

**Is all of the user data collected by your app encrypted in transit?** Yes (HTTPS only).

**Do you provide a way for users to request that their data is deleted?** Yes.
- In the app: More → Delete account.
- Web link (Play asks for one): `https://allplatesinallstates.com/privacy#delete`.

**Data shared with third parties:** None. (Cloudflare and GitHub are service providers that process data on our behalf, which Play does not count as "sharing".)

### Data types collected

| Play category → type | Collected | Optional? | Purposes | Notes |
|---|---|---|---|---|
| Personal info → **Email address** | Yes | Optional (account only) | App functionality, Account management | Sign-in, codes, replies. Never shown publicly. |
| Personal info → **User IDs** | Yes | Optional | App functionality, Account management | The road name (screen name) on leaderboards, and the account number. |
| App activity → **Other actions** | Yes | Optional | App functionality | Game progress: which plates were spotted in which state, and when; streak restores. |
| App activity → **Other user-generated content** | Yes | Optional | App functionality | Reports about players, contact-form messages. |
| Personal info → **Other info** | Yes | Optional | App functionality | Home state (optional), time zone. |

**Not collected:** precise or approximate location (computed on the device only, never sent: Play doesn't count on-device processing as collection), audio and voice (speech-to-text is done by the phone's browser speech service; the app never receives audio), contacts, photos, files, calendar, health, financial info, device or advertising IDs, crash logs, diagnostics, web browsing history.

**A judgment call to review:**
- **Network address (IP):** request limiting stores a keyed one-way hash of the IP address for up to 24 hours (`rate_limits`), and never the address itself. We treat this as security processing of a non-identifying value, so it isn't declared.
  - If you'd rather be conservative, declare **Device or other IDs** with the purpose **Fraud prevention, security, and compliance**.

**Security practices to tick:** Data encrypted in transit ✔ · Users can request deletion ✔. Don't claim an independent security review.

## Target audience and content
- **Target age groups:** 13–15, 16–17, 18+. Accounts are 13+ (Privacy Policy, "Children").
  - Don't select under-13 groups. That would put the app under the Families policy (no account sign-up without verified parental consent, and more).
- **Could the app unintentionally appeal to children?** Answer honestly. If Google decides it appeals to kids, the fix is the "Children" section already in the policy plus an age gate at sign-up. Ask Claude to add the gate if needed.
- **Ads:** No ads.
- **In-app purchases:** None.
- **App access:** All functionality is available without special access. Accounts are optional and free, and reviewers can create one with any email address.
- **Government app / financial features / health / news:** No.
- **Data deletion URL:** `https://allplatesinallstates.com/privacy#delete`.

## Content rating (IARC questionnaire)
- Category: **Game** (or "All other app types" if listed under Travel & Local).
- Violence, fear, sexuality, language, controlled substances, gambling, crude humor: **No**.
- **Users can interact or exchange content?** **Yes**, limited: public road names on leaderboards. There is no chat or messaging.
  - Mention the moderation: a name filter, report and block for every player, staff review within 24 hours, and an automatic hold after reports.
- Shares the user's location with other users: **No**.
- Allows purchasing digital goods: **No**.
- Expected result: Everyone / PEGI 3, with the "Users Interact" notice.

## User-generated content policy (Play) and App Store guideline 1.2: how the app complies
- Published rules, accepted before posting: [Community Guidelines](https://allplatesinallstates.com/guidelines). There's a checkbox before a road name can appear, and agreement is stored (`profiles.guidelines_at`).
- Filtering objectionable content: road-name filter covering profanity, slurs, look-alike spellings and impersonation (`src/moderation.js`, tested in `test/moderation.test.mjs`).
- In-app reporting: **⋯ → Report this player**, with reasons and details. No sign-in needed.
- Blocking abusive users: **⋯ → Block**. Blocked players are managed in More → Blocked players.
- Timely action: staff get an email for each report. The console has an "Open reports" tile and filter, and the guidelines promise review within 24 hours. Players reported by three or more different signed-in players are taken off the leaderboards automatically until reviewed.
- Removing content and users: rename or clear the road name, hide from leaderboards, suspend, or delete (all audited).
- Published contact: https://allplatesinallstates.com/contact.
- Account deletion in the app: More → Delete account.
