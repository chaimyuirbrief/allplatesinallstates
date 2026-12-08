# All Plates in All States

A license-plate game with a twist: spot **all 50 state plates while you're in each of the 50 states**. That's 50 × 50 = **2,500 sightings** to finish the board.

**Live app:** https://chaimyuirbrief.github.io/allplatesinallstates/

One codebase serves as the website, the Android app and the iPhone/iPad app (an installable Progressive Web App). It works offline, and progress stays on the device.

## How to play

1. **Spot**: pick the state you're in, then tap each plate as you see it. Tapping a seen plate again un-marks it, and every change can be undone from the toast.
2. **States**: see progress in all 50 states, sort it, and tap a state to switch to it.
3. **Board**: the full 50×50 grid. Rows are where you were and columns are the plates you saw.
4. **More**: install instructions, and backup export/import for moving progress between devices.

## Install

| Platform | Steps |
|---|---|
| **Android** (Chrome) | Open the site and tap **Install app** (or ⋮ → *Install app*). |
| **iPhone / iPad** (Safari) | Open the site, tap **Share**, then **Add to Home Screen**. |
| **Desktop** (Chrome/Edge) | Click the install icon in the address bar. |

## Development

It's plain HTML, CSS and ES modules with no build step.

```sh
python3 -m http.server 8000   # then open http://localhost:8000
```

- `index.html`: the app shell
- `css/styles.css`: styles
- `js/states.js`: the 50 states
- `js/app.js`: app logic (data in `localStorage` under `allplates.v1`)
- `sw.js`: offline service worker. **Bump `VERSION` whenever you change any file** so installed apps update.
- `manifest.webmanifest` and `icons/`: install metadata

Every push to `main` deploys to GitHub Pages through `.github/workflows/pages.yml`.

## Custom domain

Add a `CNAME` file containing the domain at the repo root (the workflow copies it into the site), point DNS at GitHub Pages, and set the domain under **Settings → Pages**.

## Play Store / App Store (later)

- **Google Play:** wrap this PWA as a Trusted Web Activity with [Bubblewrap](https://github.com/GoogleChromeLabs/bubblewrap) or [PWABuilder](https://www.pwabuilder.com/). This needs the final domain for `/.well-known/assetlinks.json`.
- **Apple App Store:** PWABuilder can generate an iOS wrapper project. Building it needs a Mac, Xcode and an Apple Developer account.
