# Google Play: Data safety, content rating and app content (draft answers)

Answers for Play Console → **Policy → App content**. They match the
[Privacy Policy](https://allplatesinallstates.com/privacy) and the code as of v0.0.9-alpha.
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
| App activity → **Other actions** | Yes | Optional | App functionality | Game progress: which plates were spotted in which state, and when; bonus reports (no-tag vehicles, temporary tags, U.S. government plates); streak restores. |
| App activity → **Other user-generated content** | Yes | Optional | App functionality | Reports about players, contact-form messages. |
| Personal info → **Other info** | Yes | Optional | App functionality | Home state (optional), time zone, age confirmation (13+). |
| Messages → **Other in-app messages** | Yes | Optional | App functionality | Chat: forum posts and private messages, deleted after 30 days. Seen by other players by design (the user sends them), which Play doesn't count as sharing. |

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
- **Category:** the app is created as a **Game**, so use the **Game** questionnaire, not "All other app types". IARC can revoke a rating filed under the wrong category.
- Violence, fear, sexuality, language, controlled substances, gambling, crude humor: **No**.

| Question | Answer | Why |
|---|---|---|
| Downloaded app contains ratings-relevant content | No | Nothing objectionable, in the download or online. |
| Users can interact or exchange content | **Yes** | Text chat (forums and private chats) and public road names. No voice, images or audio. |
| Shared UGC is the primary source of content | No | The game is plate spotting; names are incidental. |
| Public sharing of nudity / real-world graphic violence | No | Text road names only, no images. |
| Ability to block users | **Yes** | ⋯ → Block. |
| Ability to report users | **Yes** | ⋯ → Report this player. |
| Chat moderation | **Yes** | Since v0.0.9: every message is filtered before it's sent, any message can be reported (nudity, sexual content and child-safety reports take it down at once), staff review reports within 24 h, and staff can remove messages and mute players. |
| Interactions limited to invited friends only | **No** | Leaderboards are public, and forums are open to any signed-in player 13+ who joins them. (Private chats need both players to accept, but the forums don't.) |
| Online content not in the download | **Yes** | The app is a Trusted Web Activity: the whole game loads from allplatesinallstates.com. |
| Promotes age-restricted products | No | |
| Shares precise location with other users | No | Location is used on the device only and never sent. |
| Purchase of digital goods | No | |
| Cash rewards, gift cards, play-to-earn, crypto, NFTs | No | |
| Web browser or search engine | No | It opens only its own site. |
| Primarily news or educational | No | |

- Expected result: Everyone / PEGI 3. Chat doesn't raise the age rating; it adds the "Users Interact" notice.

## Other App content declarations
- **App access:** parts of the app (sync, leaderboard profile, chat) need an account. Choose "All or some functionality is restricted" and give the reviewer account (stored outside the repo: `C:\Users\AE48702\.allplates-android\play-review-account.txt`). Instructions for the reviewer: "Sign in from More → Account. Chat is in the Community tab."
- **Ads:** No.
- **Advertising ID:** No. The app doesn't use it, and the build includes no ads or analytics SDK.
- **Child Safety Standards** (asked for apps with social features): published standards at https://allplatesinallstates.com/child-safety. Point of contact: info@chaimyuirmafia.com. Answer yes to the in-app reporting mechanism, to addressing CSAM, and to complying with child safety laws.
- **Government app, Financial features, Health, News, COVID-19:** No / not applicable.
- **Permissions:** the app requests only Internet. Location and microphone are requested by the web page in Chrome and are used on the device only, so no permission declaration is needed.

## User-generated content policy (Play) and App Store guideline 1.2: how the app complies
- Published rules, accepted before posting: [Community Guidelines](https://allplatesinallstates.com/guidelines). There's a checkbox before a road name can appear and before chatting, and agreement is stored (`profiles.guidelines_at`, `users.age_confirmed_at`).
- Consent: forums are joined only by the player; private chats need both players to accept, and a request carries no message.
- Filtering objectionable content: road-name filter covering profanity, slurs, look-alike spellings and impersonation (`src/moderation.js`, tested in `test/moderation.test.mjs`).
- In-app reporting: **⋯ → Report this player** or **Report this message**, with reasons and details. Nudity, sexual content and child-safety reports take a message down immediately.
- Blocking abusive users: **⋯ → Block**. Blocked players are managed in More → Blocked players.
- Timely action: staff get an email for each report. The console has an "Open reports" tile and filter, and the guidelines promise review within 24 hours. Players reported by three or more different signed-in players are taken off the leaderboards automatically until reviewed.
- Removing content and users: rename or clear the road name, hide from leaderboards, suspend, or delete (all audited).
- Published contact: https://allplatesinallstates.com/contact.
- Account deletion in the app: More → Delete account.
