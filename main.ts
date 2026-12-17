// Fastest Log Secret Redactor: Mask PII & Keys
//
// Candidates considered (win method: draft 3, ship the sharpest):
//  A. Three ordered regex replaces on a latin1 string. Exact, but the
//     email regex rescans every word run hunting for '@', and each
//     replace rebuilds the whole string even when nothing matches.
//  B. One combined alternation regex in a single pass. Rejected: it
//     breaks the mandated order -- a key inside an email must be masked
//     first and break that email, and cards must see the post-email text.
//  C. Ordered passes that hop between triggers with indexOf (every key
//     prefix sk_/pk_/mfk_ contains "k_", every email contains '@'), so
//     native indexOf skips clean log text at memchr speed and only a
//     trigger's neighbourhood is scanned by hand. Keys and emails are
//     collected as intervals on the ORIGINAL text and built into the
//     output once; cards keep the exact regex on that built string
//     (a hand-rolled card scanner benchmarked slower: per-digit-run
//     regex exec allocations lose to one C++ replace). Winner: C.
//
// Why intervals on the original text are exact for pass 2: pass 1
// replaces each key with "[KEY]", whose brackets belong to no email
// character class, so an email match can never overlap or cross a key
// replacement -- the key interval acts as a hard barrier. Scanning the
// original with those barriers (local part may not expand past a key's
// end, domain run may not pass a key's start) finds exactly the matches
// the email regex would find on the key-masked text, at the same
// positions. Pass 3 then runs on the built string, so card boundaries
// see the real "[KEY]"/"[EMAIL]" neighbours.
//
// Byte preservation: input is decoded as latin1 (one byte = one code
// unit) and encoded back the same way, so non-UTF-8 bytes and every
// non-sensitive character survive byte-for-byte, with no UTF-8
// decode/validate cost.
//
// Exact semantics, in the mandated order:
//  1. /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g                  -> [KEY]
//  2. /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g  -> [EMAIL]
//  3. /\b(?:\d{4}[- ]?){3}\d{4}\b/g                      -> [CARD]

import { readFileSync, writeFileSync, readdirSync } from 'node:fs';

// Character-class tables indexed by char code (< 128; latin1 bytes
// >= 128 belong to no class here, exactly as in the ASCII regexes).
function table(chars) {
  const t = new Uint8Array(128);
  for (let i = 0; i < chars.length; i++) t[chars.charCodeAt(i)] = 1;
  return t;
}
const ALNUM = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789';
const KEY_BODY = table(ALNUM + '_-');     // [A-Za-z0-9_-]
const LOCAL = table(ALNUM + '._%+-');     // email local part
const DOMAIN = table(ALNUM + '.-');       // email domain run
const LETTER = table(ALNUM.slice(0, 52)); // [A-Za-z]

// Pass 1: collect API-token intervals. Hop from one "k_" to the next;
// a real token has 's' or 'p' immediately before the k, or "mf".
function collectKeys(s, starts, ends) {
  const n = s.length;
  let probe = s.indexOf('k_');
  while (probe !== -1) {
    let start = -1;
    const before = probe > 0 ? s.charCodeAt(probe - 1) : 0;
    if (before === 115 || before === 112) start = probe - 1; // sk_ / pk_
    else if (before === 102 && probe > 1 && s.charCodeAt(probe - 2) === 109) {
      start = probe - 2;                                     // mfk_
    }
    if (start === -1) {
      probe = s.indexOf('k_', probe + 1);
      continue;
    }
    // Token body: maximal run of [A-Za-z0-9_-] after the underscore.
    let end = probe + 2;
    while (end < n) {
      const c = s.charCodeAt(end);
      if (c >= 128 || KEY_BODY[c] === 0) break;
      end++;
    }
    if (end - probe < 14) { // prefix "k_" + fewer than 12 body chars
      // Too short: the regex retries at every later start position,
      // including a nested "k_" inside this short body, so step by one.
      probe = s.indexOf('k_', probe + 1);
      continue;
    }
    starts.push(start);
    ends.push(end);
    probe = s.indexOf('k_', end);
  }
}

// Pass 2: collect email intervals, treating key intervals as barriers.
// Hop between '@' signs. The local part is the maximal local-class run
// ending at the '@' (the leftmost regex start), never crossing the
// previous match or a key interval. The domain match takes the maximal
// domain-class run (capped at the next key's start) and backs up to the
// rightmost dot leaving >= 1 domain character before it and >= 2
// letters after it -- precisely how the greedy regex backtracks.
function collectEmails(s, keyStarts, keyEnds, starts, ends) {
  const n = s.length;
  let at = s.indexOf('@');
  let ki = 0;    // first key interval not yet known to end before `at`
  let floor = 0; // a match may not start before the previous match's end
  while (at !== -1) {
    while (ki < keyEnds.length && keyEnds[ki] <= at) ki++;
    // Left barrier: end of the nearest key before this '@'.
    let left = floor;
    if (ki > 0 && keyEnds[ki - 1] > left) left = keyEnds[ki - 1];
    // Right barrier: start of the next key after this '@' (a key can
    // never contain '@', so ki's key, if any, starts after it).
    const right = ki < keyStarts.length ? keyStarts[ki] : n;

    let start = at;
    while (start > left) {
      const c = s.charCodeAt(start - 1);
      if (c >= 128 || LOCAL[c] === 0) break;
      start--;
    }
    let matchEnd = -1;
    if (start < at) {
      let runEnd = at + 1;
      const cap = right < n ? right : n;
      while (runEnd < cap) {
        const c = s.charCodeAt(runEnd);
        if (c >= 128 || DOMAIN[c] === 0) break;
        runEnd++;
      }
      // Rightmost usable dot: p > at + 1 keeps >= 1 domain char before.
      for (let p = runEnd - 1; p > at + 1; p--) {
        if (s.charCodeAt(p) !== 46) continue; // '.'
        let q = p + 1;
        while (q < runEnd) {
          const c = s.charCodeAt(q);
          if (c >= 128 || LETTER[c] === 0) break;
          q++;
        }
        if (q - p >= 3) { matchEnd = q; break; } // dot + >= 2 letters
      }
    }
    if (matchEnd === -1) {
      at = s.indexOf('@', at + 1);
      continue;
    }
    starts.push(start);
    ends.push(matchEnd);
    floor = matchEnd;
    at = s.indexOf('@', matchEnd);
  }
}

// Build the key+email-masked string in one merge of the two sorted
// interval lists (they never overlap: emails cannot cross a key).
function buildMasked(s, ks, ke, es, ee) {
  if (ks.length === 0 && es.length === 0) return s;
  const parts = [];
  let copied = 0, i = 0, j = 0;
  while (i < ks.length || j < es.length) {
    if (j >= es.length || (i < ks.length && ks[i] < es[j])) {
      parts.push(s.slice(copied, ks[i]), '[KEY]');
      copied = ke[i++];
    } else {
      parts.push(s.slice(copied, es[j]), '[EMAIL]');
      copied = ee[j++];
    }
  }
  parts.push(s.slice(copied));
  return parts.join('');
}

// Pass 3: 16-digit cards, exact regex on the masked string. Skipped
// entirely when the text holds no digit.
const CARD = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;
const DIGIT = /\d/;

function redact(s) {
  const ks = [], ke = [], es = [], ee = [];
  collectKeys(s, ks, ke);
  collectEmails(s, ks, ke, es, ee);
  const masked = buildMasked(s, ks, ke, es, ee);
  return DIGIT.test(masked) ? masked.replace(CARD, '[CARD]') : masked;
}

// Grader mode: MAKEFUN_INPUT_DIR holds <id>.in files, each sanitized to
// MAKEFUN_OUTPUT_DIR/<id>.out. Otherwise act as a stdin -> stdout filter
// (the public sample: `node main.mjs < sample.txt`).
const inputDir = process.env.MAKEFUN_INPUT_DIR;
if (inputDir) {
  const outputDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
  for (const name of readdirSync(inputDir)) {
    if (!name.endsWith('.in')) continue;
    const raw = readFileSync(inputDir + '/' + name, 'latin1');
    writeFileSync(outputDir + '/' + name.slice(0, -3) + '.out',
      redact(raw), 'latin1');
  }
} else {
  const raw = readFileSync(0, 'latin1');
  process.stdout.write(Buffer.from(redact(raw), 'latin1'));
}
