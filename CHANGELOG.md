# Changelog

All notable changes to All Plates in All States are recorded here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow
[Semantic Versioning](https://semver.org/) with an `-alpha` / `-beta` / `-rc` pre-release tag until 1.0.0.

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

[0.0.1-alpha]: https://github.com/chaimyuirbrief/allplatesinallstates/releases/tag/v0.0.1-alpha
