// Vendored unchanged from the owner's lakewoodpolicenj.org (src/lib/qr.js).
/**
 * QR encoder -> inline SVG. BYTE mode, error correction level M, versions 1-10.
 *
 * It lives in the Worker rather than being a call out to a QR service because
 * the thing being drawn on the enrolment page is an otpauth:// URI, and that
 * URI carries the TOTP secret itself — posting it to a third party hands
 * someone else a working second factor. A browser-side library is out for a
 * separate reason: the portal serves `default-src 'none'; script-src
 * 'unsafe-inline'`, so nothing loads from a CDN even if we wanted it to.
 *
 * Versions 1-10 at level M top out at 213 bytes, which covers an otpauth URI
 * (~130 characters) with room over. Past that the callers get null rather than a
 * bigger symbol: nothing on this portal should be encoding that much, and a
 * silent jump to version 20 would hide a bug rather than surface it.
 *
 * Every step is the real algorithm — Reed-Solomon over GF(256), the per-version
 * block split, all eight masks scored, BCH-protected format and version
 * information. Approximately right is not a degraded QR code, it is a QR code
 * scanners refuse, which is indistinguishable from having drawn nothing.
 */

// GF(256) under the QR primitive polynomial x^8+x^4+x^3+x^2+1. The antilog
// table is doubled so a log sum up to 508 indexes it without a modulo.
const EXP = new Uint8Array(512);
const LOG = new Uint8Array(256);
for (let i = 0, x = 1; i < 255; i++) {
  EXP[i] = x;
  LOG[x] = i;
  x = (x << 1) ^ (x & 0x80 ? 0x11d : 0);
}
for (let i = 255; i < 512; i++) EXP[i] = EXP[i - 255];

// LOG[0] is meaningless (there is no log of zero), so zero is short-circuited
// rather than allowed to read the table.
function mul(a, b) {
  return a === 0 || b === 0 ? 0 : EXP[LOG[a] + LOG[b]];
}

// One generator polynomial per block length, and the same few lengths recur on
// every call, so they are built once per isolate.
const GENERATORS = new Map();
function generator(degree) {
  const cached = GENERATORS.get(degree);
  if (cached) return cached;
  // g(x) = product of (x - alpha^i). Coefficients run highest power first.
  let g = Uint8Array.of(1);
  for (let i = 0; i < degree; i++) {
    const next = new Uint8Array(g.length + 1);
    for (let j = 0; j < g.length; j++) {
      next[j] ^= g[j];
      next[j + 1] ^= mul(g[j], EXP[i]);
    }
    g = next;
  }
  GENERATORS.set(degree, g);
  return g;
}

/** The Reed-Solomon check codewords for one block: data mod the generator. */
function remainder(data, ecLength) {
  const gen = generator(ecLength);
  const rem = new Uint8Array(ecLength);
  for (let i = 0; i < data.length; i++) {
    const factor = data[i] ^ rem[0];
    rem.copyWithin(0, 1);
    rem[ecLength - 1] = 0;
    // gen[0] is always 1 and its term is the one just shifted out, so the
    // multiply starts at gen[1].
    for (let j = 0; j < ecLength; j++) rem[j] ^= mul(gen[j + 1], factor);
  }
  return rem;
}

// Level M, indexed by version. `total` is every codeword in the symbol, `ec` is
// the check codewords per block, and `groups` is [blockCount, dataCodewords]
// pairs. From version 8 the blocks come in two sizes; the shorter group is
// listed first because that is the order the interleave below walks them in,
// and it is the order the standard specifies.
const VERSIONS = [
  null,
  { total: 26, ec: 10, groups: [[1, 16]] },
  { total: 44, ec: 16, groups: [[1, 28]] },
  { total: 70, ec: 26, groups: [[1, 44]] },
  { total: 100, ec: 18, groups: [[2, 32]] },
  { total: 134, ec: 24, groups: [[2, 43]] },
  { total: 172, ec: 16, groups: [[4, 27]] },
  { total: 196, ec: 18, groups: [[4, 31]] },
  { total: 242, ec: 22, groups: [[2, 38], [2, 39]] },
  { total: 292, ec: 22, groups: [[3, 36], [2, 37]] },
  { total: 346, ec: 26, groups: [[4, 43], [1, 44]] },
];

// Alignment pattern centre coordinates per version; every pairing of these is a
// pattern except the three that would land on a finder.
const ALIGNMENT = [
  null, [], [6, 18], [6, 22], [6, 26], [6, 30],
  [6, 34], [6, 22, 38], [6, 24, 42], [6, 26, 46], [6, 28, 50],
];

const MIN_VERSION = 1;
const MAX_VERSION = 10;

/** Data codewords available at a version, before the header is taken out. */
function dataCodewords(version) {
  let n = 0;
  for (const [count, k] of VERSIONS[version].groups) n += count * k;
  return n;
}

// Mode indicator is 4 bits; the character count is 8 bits up to version 9 and
// 16 from version 10, which is why the boundary shows up in two places here.
function headerBits(version) {
  return 4 + (version < 10 ? 8 : 16);
}

/** How many payload bytes a version holds once the header is deducted. */
function capacity(version) {
  return (dataCodewords(version) * 8 - headerBits(version)) >> 3;
}

function smallestVersion(byteLength) {
  for (let v = MIN_VERSION; v <= MAX_VERSION; v++) if (capacity(v) >= byteLength) return v;
  return 0;
}

/** Header, payload, terminator and the specified filler, as data codewords. */
function buildData(bytes, version) {
  const count = dataCodewords(version);
  const limit = count * 8;
  const bits = [];
  const push = (value, width) => {
    for (let i = width - 1; i >= 0; i--) bits.push((value >>> i) & 1);
  };
  push(0b0100, 4);
  push(bytes.length, version < 10 ? 8 : 16);
  for (let i = 0; i < bytes.length; i++) push(bytes[i], 8);

  // Terminator, clipped if the payload already reaches the end, then zeros up
  // to the codeword boundary.
  for (let i = 0; i < 4 && bits.length < limit; i++) bits.push(0);
  while (bits.length % 8) bits.push(0);

  const out = new Uint8Array(count);
  for (let i = 0; i < bits.length; i++) out[i >> 3] |= bits[i] << (7 - (i & 7));
  // 0xEC/0x11 alternating is the filler the standard names. It matters that it
  // is these two and not zeros: a decoder reading past the terminator has to
  // find something it recognises as padding.
  for (let i = bits.length / 8, odd = false; i < count; i++, odd = !odd) {
    out[i] = odd ? 0x11 : 0xec;
  }
  return out;
}

/**
 * Split into blocks, add the check codewords, and interleave. The interleave is
 * the whole point of the block structure: a scratch across the symbol damages a
 * few codewords in every block instead of destroying one block outright.
 */
function interleave(data, version) {
  const spec = VERSIONS[version];
  const blocks = [];
  let at = 0;
  for (const [count, k] of spec.groups) {
    for (let i = 0; i < count; i++) {
      const slice = data.subarray(at, at + k);
      at += k;
      blocks.push({ data: slice, ec: remainder(slice, spec.ec) });
    }
  }
  const out = new Uint8Array(spec.total);
  let o = 0;
  let longest = 0;
  for (const b of blocks) longest = Math.max(longest, b.data.length);
  for (let i = 0; i < longest; i++) {
    for (const b of blocks) if (i < b.data.length) out[o++] = b.data[i];
  }
  for (let i = 0; i < spec.ec; i++) {
    for (const b of blocks) out[o++] = b.ec[i];
  }
  return out;
}

// Writing a function module also marks it, because the data walk and the mask
// both have to step over everything that is not payload.
function set(modules, fixed, x, y, dark) {
  modules[y][x] = dark;
  fixed[y][x] = true;
}

function drawFunctionPatterns(modules, fixed, version) {
  const size = modules.length;

  // Finders plus separators in one sweep. Chebyshev distance from the centre
  // names the rings: 0 and 1 are the dark core, 2 is the light ring, 3 is the
  // dark border, and 4 is the separator — light, like ring 2, which is why one
  // test covers both.
  for (const [ox, oy] of [[0, 0], [size - 7, 0], [0, size - 7]]) {
    for (let dy = -1; dy <= 7; dy++) {
      for (let dx = -1; dx <= 7; dx++) {
        const x = ox + dx;
        const y = oy + dy;
        if (x < 0 || x >= size || y < 0 || y >= size) continue;
        const ring = Math.max(Math.abs(dx - 3), Math.abs(dy - 3));
        set(modules, fixed, x, y, ring <= 1 || ring === 3);
      }
    }
  }

  // Timing patterns. They start at 8 because 0-7 is finder and separator, and
  // the parity is chosen so the alternation continues the finder's dark edge.
  for (let i = 8; i < size - 8; i++) {
    set(modules, fixed, 6, i, i % 2 === 0);
    set(modules, fixed, i, 6, i % 2 === 0);
  }

  const centres = ALIGNMENT[version];
  for (const cy of centres) {
    for (const cx of centres) {
      // The last centre is always size - 7, so these three comparisons are the
      // three pairings that would sit on top of a finder pattern.
      if ((cx === 6 && cy === 6) || (cx === 6 && cy === size - 7) || (cx === size - 7 && cy === 6)) continue;
      for (let dy = -2; dy <= 2; dy++) {
        for (let dx = -2; dx <= 2; dx++) {
          set(modules, fixed, cx + dx, cy + dy, Math.max(Math.abs(dx), Math.abs(dy)) !== 1);
        }
      }
    }
  }

  // Reserve both format strips so the data walk skips them; the bits go in
  // after a mask has been chosen. Index 6 is skipped in the top-left strip
  // because row 6 and column 6 are timing patterns, not format information.
  for (let i = 0; i <= 8; i++) {
    if (i === 6) continue;
    set(modules, fixed, 8, i, false);
    set(modules, fixed, i, 8, false);
  }
  for (let i = 0; i < 8; i++) {
    set(modules, fixed, size - 1 - i, 8, false);
    set(modules, fixed, 8, size - 1 - i, false);
  }

  // Version information, from version 7 up. A version 7+ symbol without it is
  // not a stricter symbol, it is an invalid one: the scanner has no other way
  // to learn the size once the symbol fills its view.
  if (version >= 7) {
    let rem = version;
    for (let i = 0; i < 12; i++) rem = (rem << 1) ^ ((rem >>> 11) * 0x1f25);
    const bits = (version << 12) | rem;
    for (let i = 0; i < 18; i++) {
      const dark = ((bits >>> i) & 1) === 1;
      const far = size - 11 + (i % 3);
      const near = Math.floor(i / 3);
      set(modules, fixed, far, near, dark);
      set(modules, fixed, near, far, dark);
    }
  }
}

/**
 * The 15-bit format string: two bits of EC level, three of mask, ten of BCH.
 * Level M is 00, so the data half is the mask number alone. The final XOR
 * against 0x5412 is there so the all-zero string is unreachable — without it a
 * blank region would read as a valid format.
 */
function formatBits(mask) {
  let rem = mask;
  for (let i = 0; i < 10; i++) rem = (rem << 1) ^ ((rem >>> 9) * 0x537);
  return ((mask << 10) | rem) ^ 0x5412;
}

// Both copies, bit 0 first in each. The positions are not a formula; they are
// the two L-shapes the standard lays out, which is why they are spelled out.
function drawFormat(modules, mask) {
  const size = modules.length;
  const bits = formatBits(mask);
  const bit = (i) => ((bits >>> i) & 1) === 1;
  for (let i = 0; i <= 5; i++) modules[i][8] = bit(i);
  modules[7][8] = bit(6);
  modules[8][8] = bit(7);
  modules[8][7] = bit(8);
  for (let i = 9; i < 15; i++) modules[8][14 - i] = bit(i);
  for (let i = 0; i < 8; i++) modules[8][size - 1 - i] = bit(i);
  for (let i = 8; i < 15; i++) modules[size - 15 + i][8] = bit(i);
  modules[size - 8][8] = true; // the dark module, always set
}

/**
 * The zigzag: two-module columns from the right edge, alternating up and down.
 * Column 6 is the vertical timing pattern and is never half of a pair, so the
 * right edge of the pair steps from 7 to 5 across it.
 */
function drawCodewords(modules, fixed, words) {
  const size = modules.length;
  const total = words.length * 8;
  let i = 0;
  for (let right = size - 1; right >= 1; right -= 2) {
    if (right === 6) right = 5;
    for (let vert = 0; vert < size; vert++) {
      for (let j = 0; j < 2; j++) {
        const x = right - j;
        const upward = ((right + 1) & 2) === 0;
        const y = upward ? size - 1 - vert : vert;
        // Past the last codeword the remaining modules stay light. Those are
        // the spec's remainder bits, which are zero before masking.
        if (!fixed[y][x] && i < total) {
          modules[y][x] = ((words[i >> 3] >>> (7 - (i & 7))) & 1) === 1;
          i++;
        }
      }
    }
  }
}

// The eight mask conditions, in the standard's order. Index is the mask number
// that goes into the format string, so the order is not negotiable.
const MASKS = [
  (x, y) => (x + y) % 2 === 0,
  (x, y) => y % 2 === 0,
  (x, y) => x % 3 === 0,
  (x, y) => (x + y) % 3 === 0,
  (x, y) => (Math.floor(x / 3) + Math.floor(y / 2)) % 2 === 0,
  (x, y) => ((x * y) % 2) + ((x * y) % 3) === 0,
  (x, y) => (((x * y) % 2) + ((x * y) % 3)) % 2 === 0,
  (x, y) => (((x + y) % 2) + ((x * y) % 3)) % 2 === 0,
];

function applyMask(modules, fixed, mask) {
  const condition = MASKS[mask];
  const size = modules.length;
  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      if (!fixed[y][x] && condition(x, y)) modules[y][x] = !modules[y][x];
    }
  }
}

// Run history for the finder-ratio rule, newest run first. A leading zero means
// nothing has been recorded yet, so this is the line's first run and the quiet
// zone past the edge counts as light modules attached to it.
function addRun(history, length, size) {
  if (history[0] === 0) length += size;
  history.pop();
  history.unshift(length);
}

// Seven runs, oldest last, alternating light/dark/.../light. A finder is
// 1:1:3:1:1 dark-light-dark-light-dark with four light on one flank and at
// least one on the other; anything matching that outside a real finder is
// something a scanner can lock onto by mistake.
function finderLike(h) {
  const n = h[1];
  const core = n > 0 && h[2] === n && h[3] === n * 3 && h[4] === n && h[5] === n;
  return (core && h[0] >= n * 4 && h[6] >= n ? 1 : 0)
    + (core && h[6] >= n * 4 && h[0] >= n ? 1 : 0);
}

/** The four penalty rules. Lowest total wins, which is how a mask is picked. */
function penalty(modules) {
  const size = modules.length;
  let score = 0;

  // Rules 1 and 3 read the same lines, so they share the traversal: pass 0 is
  // rows, pass 1 is columns.
  for (let pass = 0; pass < 2; pass++) {
    for (let i = 0; i < size; i++) {
      const history = [0, 0, 0, 0, 0, 0, 0];
      let colour = false;
      let run = 0;
      for (let j = 0; j < size; j++) {
        const cell = pass ? modules[j][i] : modules[i][j];
        if (cell === colour) {
          run++;
          if (run === 5) score += 3;
          else if (run > 5) score += 1;
        } else {
          addRun(history, run, size);
          // Only measured when a light run just closed, so the history is
          // always aligned light-dark-light-dark-light-dark-light.
          if (!colour) score += finderLike(history) * 40;
          colour = cell;
          run = 1;
        }
      }
      // Close the line, then give it the light border the quiet zone provides.
      if (colour) { addRun(history, run, size); run = 0; }
      addRun(history, run + size, size);
      score += finderLike(history) * 40;
    }
  }

  // Rule 2: every 2x2 block of one colour, counted at its top-left corner, so
  // a 3x3 solid area scores four times.
  for (let y = 0; y < size - 1; y++) {
    for (let x = 0; x < size - 1; x++) {
      const c = modules[y][x];
      if (c === modules[y][x + 1] && c === modules[y + 1][x] && c === modules[y + 1][x + 1]) score += 3;
    }
  }

  // Rule 4: how far the dark proportion strays from half, in 5% steps.
  let dark = 0;
  for (let y = 0; y < size; y++) for (let x = 0; x < size; x++) if (modules[y][x]) dark++;
  const total = size * size;
  score += (Math.ceil(Math.abs(dark * 20 - total * 10) / total) - 1) * 10;
  return score;
}

/**
 * The raw matrix. Exported separately from qrSvg so correctness can be checked
 * against the modules themselves rather than by parsing markup.
 *
 * @param text  the string to encode; UTF-8 bytes go into the symbol
 * @returns {{size: number, modules: boolean[][]}|null} null when the text is
 *          not a non-empty string, or does not fit version 10
 */
export function qrMatrix(text) {
  if (typeof text !== 'string' || text.length === 0) return null;
  const bytes = new TextEncoder().encode(text);
  const version = smallestVersion(bytes.length);
  if (!version) return null;

  const size = 17 + 4 * version;
  const words = interleave(buildData(bytes, version), version);

  const base = [];
  const fixed = [];
  for (let y = 0; y < size; y++) {
    base.push(new Array(size).fill(false));
    fixed.push(new Array(size).fill(false));
  }
  drawFunctionPatterns(base, fixed, version);
  drawCodewords(base, fixed, words);

  // All eight masks are built and scored, and the best is kept. Ties go to the
  // lower mask number, which falls out of the strict comparison.
  let best = null;
  let bestScore = Infinity;
  for (let mask = 0; mask < 8; mask++) {
    const candidate = base.map((row) => row.slice());
    applyMask(candidate, fixed, mask);
    drawFormat(candidate, mask);
    const score = penalty(candidate);
    if (score < bestScore) {
      bestScore = score;
      best = candidate;
    }
  }
  return { size, modules: best };
}

// Colours end up inside attributes, so they are matched against an allowlist
// rather than escaped: a hex triplet, a CSS keyword, or an rgb()/rgba() call,
// none of which can contain a quote or an angle bracket. Anything else is
// replaced by the default, because the one outcome that must be impossible is a
// caller's string closing the attribute and opening a tag.
const COLOUR = /^(#([0-9a-f]{3,4}|[0-9a-f]{6}|[0-9a-f]{8})|[a-z]{3,20}|rgba?\(\s*[\d.%]+\s*,\s*[\d.%]+\s*,\s*[\d.%]+\s*(,\s*[\d.%]+\s*)?\))$/i;

// Only an actual string is considered. Coercing would mean calling a caller's
// toString, which can throw, and a crafted opts object must not be able to take
// the Worker down mid-response.
function colour(value, fallback) {
  if (typeof value !== 'string') return fallback;
  const s = value.trim();
  return COLOUR.test(s) ? s : fallback;
}

// Same rule for the numbers, and for the same reason: Number() on a symbol
// throws outright. Out of range falls back too, and the upper bounds are what
// keep the formatted value out of exponential notation.
//
// A blank string is rejected before Number() sees it, because Number('') is 0
// rather than NaN. Zero is a legitimate margin, so the range check cannot catch
// it, and an empty query parameter or an unfilled form field would otherwise
// arrive here as a deliberate request for no quiet zone at all.
function bounded(value, fallback, min, max) {
  if (typeof value !== 'number' && typeof value !== 'string') return fallback;
  if (typeof value === 'string' && value.trim() === '') return fallback;
  const n = Math.round(Number(value));
  return Number.isFinite(n) && n >= min && n <= max ? n : fallback;
}

/**
 * A standalone <svg> for inlining into a page.
 *
 * `text` is never interpolated into the output — only geometry derived from it
 * — so there is nothing for a hostile payload to escape from. The two colours
 * are the only caller strings that reach the markup, and they go through
 * colour() above.
 *
 * @param opts  { size = 256, margin = 4, dark = '#000', light = '#fff' }
 *              `size` is the rendered square in pixels; `margin` is the quiet
 *              zone in modules, 4 being the minimum the standard asks for.
 * @returns {string|null} null on the same inputs qrMatrix rejects
 */
export function qrSvg(text, opts) {
  const matrix = qrMatrix(text);
  if (!matrix) return null;
  const o = opts && typeof opts === 'object' ? opts : {};
  const px = bounded(o.size, 256, 1, 100000);
  // The quiet zone is measured in whole modules; a fraction of one only blurs
  // the edge without widening the margin a scanner needs.
  const margin = bounded(o.margin, 4, 0, 1000);
  const dark = colour(o.dark, '#000');
  const light = colour(o.light, '#fff');
  const span = matrix.size + 2 * margin;

  // Horizontal runs rather than a rect per module: same picture, a fraction of
  // the bytes, and the page this is inlined into is already large.
  let d = '';
  for (let y = 0; y < matrix.size; y++) {
    const row = matrix.modules[y];
    let x = 0;
    while (x < matrix.size) {
      if (!row[x]) { x++; continue; }
      let run = 1;
      while (x + run < matrix.size && row[x + run]) run++;
      d += `M${margin + x} ${margin + y}h${run}v1h-${run}z`;
      x += run;
    }
  }

  return '<svg xmlns="http://www.w3.org/2000/svg" ' +
    `width="${px}" height="${px}" viewBox="0 0 ${span} ${span}" ` +
    'shape-rendering="crispEdges">' +
    `<rect width="${span}" height="${span}" fill="${light}"/>` +
    (d ? `<path fill="${dark}" d="${d}"/>` : '') +
    '</svg>';
}
