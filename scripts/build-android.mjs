#!/usr/bin/env node
// Build the Android app (android/) for a release: a signed APK to attach to the GitHub
// release, and an AAB bundle for Google Play. Outputs go to dist/android/.
//
// Needs JDK 17+ (JAVA_HOME), the Android SDK with licenses accepted (ANDROID_HOME), and
// ALLPLATES_KEYSTORE_PROPERTIES pointing at the upload key's properties file, which is kept
// outside the repo. Always sign with the same key, or installed apps can't update.
//
//   node scripts/build-android.mjs            build
//   node scripts/build-android.mjs --upload   build, then attach the APK to this version's release
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { apkName } from "../src/android.js";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const { version } = JSON.parse(fs.readFileSync(path.join(root, "package.json"), "utf8"));
const props = process.env.ALLPLATES_KEYSTORE_PROPERTIES;
if (!props || !fs.existsSync(props)) {
  console.error("Set ALLPLATES_KEYSTORE_PROPERTIES to the upload key's properties file (kept outside the repo).");
  process.exit(1);
}
for (const v of ["JAVA_HOME", "ANDROID_HOME"]) if (!process.env[v]) { console.error(`Set ${v}.`); process.exit(1); }

const android = path.join(root, "android");
const gradlew = path.join(android, process.platform === "win32" ? "gradlew.bat" : "gradlew");
execFileSync(gradlew, ["--no-daemon", "clean", "assembleRelease", "bundleRelease"], { cwd: android, stdio: "inherit" });

const out = path.join(root, "dist", "android");
fs.mkdirSync(out, { recursive: true });
const apk = path.join(out, apkName(version));
const aab = path.join(out, `allplatesinallstates-v${version}.aab`);
fs.copyFileSync(path.join(android, "app/build/outputs/apk/release/app-release.apk"), apk);
fs.copyFileSync(path.join(android, "app/build/outputs/bundle/release/app-release.aab"), aab);

// Refuse an APK that isn't signed with the key in assetlinks.json (it would open with a URL bar).
const apksigner = fs.readdirSync(path.join(process.env.ANDROID_HOME, "build-tools")).sort().reverse()
  .map((v) => path.join(process.env.ANDROID_HOME, "build-tools", v, "apksigner")).find((p) => fs.existsSync(p));
const javaEnv = { ...process.env, PATH: `${path.join(process.env.JAVA_HOME, "bin")}${path.delimiter}${process.env.PATH}` };
const certs = execFileSync(apksigner, ["verify", "--print-certs", apk], { encoding: "utf8", env: javaEnv });
const sha = (certs.match(/SHA-256 digest: ([0-9a-f]+)/) || [])[1]?.toUpperCase().match(/../g).join(":");
const { ANDROID_CERT_SHA256 } = await import("../src/android.js");
if (!sha || !ANDROID_CERT_SHA256.includes(sha)) {
  console.error(`APK signed with ${sha || "no key"}, which isn't in src/android.js. Not using it.`);
  process.exit(1);
}
console.log(`\nBuilt ${path.relative(root, apk)} and ${path.relative(root, aab)} (v${version}, signed ${sha.slice(0, 11)}…)`);

if (process.argv.includes("--upload")) {
  execFileSync("gh", ["release", "upload", `v${version}`, apk, "--clobber"], { cwd: root, stdio: "inherit" });
  console.log(`Attached ${path.basename(apk)} to release v${version}.`);
}
