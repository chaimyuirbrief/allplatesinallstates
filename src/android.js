// The Android app (android/): a Trusted Web Activity for this site.
// The fingerprint is the SHA-256 of the upload signing certificate (public by design).
// If the app is published on Google Play with Play App Signing, add Play's app-signing
// certificate fingerprint (Play Console → Test and release → App integrity) to the list too.
export const ANDROID_PACKAGE = "com.allplatesinallstates.app";
export const ANDROID_CERT_SHA256 = [
  "8E:34:3F:32:E4:BE:4B:81:68:EC:37:BF:6C:A2:22:4F:A4:7F:8A:47:23:F2:24:CF:0D:CA:8F:60:FE:88:4C:D6",
];

export const assetLinks = [
  {
    relation: ["delegate_permission/common.handle_all_urls"],
    target: { namespace: "android_app", package_name: ANDROID_PACKAGE, sha256_cert_fingerprints: ANDROID_CERT_SHA256 },
  },
];

// Every release attaches the APK under this name (scripts/build-android.mjs).
export const apkName = (version) => `allplatesinallstates-v${version}.apk`;
export const androidApkUrl = (version) =>
  `https://github.com/chaimyuirbrief/allplatesinallstates/releases/download/v${version}/${apkName(version)}`;
