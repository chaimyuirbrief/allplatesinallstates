#!/usr/bin/env node
// Bump the version everywhere it lives:
//   node scripts/version.mjs 0.0.2-alpha
// Updates public/js/version.js, public/sw.js (cache name), package.json,
// and opens a new section at the top of CHANGELOG.md.
import { readFileSync, writeFileSync } from "node:fs";

const v = process.argv[2];
if (!/^\d+\.\d+\.\d+(-(alpha|beta|rc)(\.\d+)?)?$/.test(v || "")) {
  console.error("Usage: node scripts/version.mjs <MAJOR.MINOR.PATCH[-alpha|-beta|-rc[.N]]>");
  process.exit(1);
}
const edit = (file, fn) => writeFileSync(file, fn(readFileSync(file, "utf8")));

edit("public/js/version.js", (s) => s.replace(/APP_VERSION = "[^"]+"/, `APP_VERSION = "${v}"`));
edit("public/sw.js", (s) => s.replace(/const VERSION = "[^"]+"/, `const VERSION = "${v}"`));
edit("package.json", (s) => s.replace(/"version": "[^"]+"/, `"version": "${v}"`));
edit("CHANGELOG.md", (s) => {
  if (s.includes(`## [${v}]`)) return s;
  const date = new Date().toISOString().slice(0, 10);
  return s.replace("## [", `## [${v}] - ${date}\n\n### Added\n\n### Changed\n\n### Fixed\n\n## [`);
});
console.log(`Version set to ${v}. Fill in CHANGELOG.md, then commit, deploy, and tag v${v}.`);
