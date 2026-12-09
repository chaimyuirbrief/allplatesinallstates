# Publishing the Android app on Google Play

The app (`android/`, Kotlin) is a Trusted Web Activity: it opens https://allplatesinallstates.com full screen, so site updates reach the app without a new upload. Package: `com.allplatesinallstates.app`.

## Ready
- [x] Signed release builds. `node scripts/build-android.mjs` makes:
  - `dist/android/allplatesinallstates-vX.apk`, attached to every GitHub release;
  - `…aab`, the bundle Play wants.
- [x] Target API 36 (Android 16), min API 24. The version code comes from `package.json`, so it always goes up.
- [x] Digital Asset Links at `/.well-known/assetlinks.json`, so the app opens with no URL bar.
- [x] [Privacy Policy](https://allplatesinallstates.com/privacy), [Community Guidelines](https://allplatesinallstates.com/guidelines), [Child Safety Standards](https://allplatesinallstates.com/child-safety), [Contact](https://allplatesinallstates.com/contact).
- [x] In-app account deletion, plus a web deletion link (`/privacy#delete`).
- [x] User-generated content controls: name and chat filters, report, block, staff review, an automatic hold after reports, and immediate take-down of messages reported for nudity, sexual content or child safety.
- [x] Chat with consent: forums are opt-in; private chats need both players to accept, and a request carries no message.
- [x] Age confirmation (13+) at sign-up and before chat.
- [x] A reviewer account for Play's "App access" section (credentials kept outside the repo, in the keys folder below).
- [x] Store listing text and graphics: [listing.md](listing.md), `assets/`.
- [x] Data safety, content rating and target-audience answers: [data-safety.md](data-safety.md).

## Only you can do these (they need you personally)
1. **Create a Google Play developer account** at https://play.google.com/console/signup, as a personal or organization account, and verify your identity.
2. **Pay the one-time $25 registration fee.**
3. **Accept the Google Play Developer Distribution Agreement** during sign-up.

Play will also ask you for a public developer contact email (and, for organizations, an address and phone number). Use whichever you want to be public.

## After the account exists (Claude can do these with you)
- Create the app, then fill in the listing and App content from the two drafts above.
- The developer account is an **organization** account, so the 12-tester closed test doesn't apply. Developer contact email: info@chaimyuirmafia.com.
- App content → **App access:** paste the reviewer account from `play-review-account.txt` in the keys folder.
- **Play App Signing:** after the first upload, Play re-signs the app with its own key. Copy the **App signing key certificate SHA-256** from Play Console → Test and release → App integrity into `ANDROID_CERT_SHA256` in `src/android.js`, then deploy.
  - Without this step, the Play version shows a URL bar.
  - Keep the upload key's fingerprint too, so the GitHub APK keeps working.

## Keys
- Upload key: `C:\Users\AE48702\.allplates-android\` (`upload-keystore.jks` plus `keystore.properties`).
  - Never commit it. Back up both files somewhere safe.
  - If it's lost, Play can reset an upload key, but the GitHub APK can't be updated in place.
