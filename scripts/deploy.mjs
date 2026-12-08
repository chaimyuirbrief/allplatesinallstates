#!/usr/bin/env node
// Deploys to Cloudflare, labeling the Worker version with the app version
// (visible under the Worker's Deployments tab).
import { execSync } from "node:child_process";
import { readFileSync } from "node:fs";

const v = readFileSync("public/js/version.js", "utf8").match(/APP_VERSION = "([^"]+)"/)[1];
let sha = "";
try { sha = execSync("git rev-parse --short HEAD").toString().trim(); } catch {}
const run = (cmd) => execSync(cmd, { stdio: "inherit" });
run("npx --yes wrangler@4 d1 execute allplatesinallstates-db --remote --file schema.sql -y");
run(`npx --yes wrangler@4 deploy --tag v${v} --message "v${v}${sha ? ` (${sha})` : ""}"`);
