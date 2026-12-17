// SPDX-License-Identifier: MIT
// Fastest Log Secret Redactor: mask API keys, emails and card numbers.
//
// The three replacements must happen in order (keys, then emails on the
// result, then cards on that result), exactly like
//   text.replace(keys, '[KEY]').replace(emails, '[EMAIL]')
//       .replace(cards, '[CARD]')
// but the email pattern is very slow as a plain regex: it retries a greedy
// local part at almost every word character. So keys and emails are found
// by anchoring on the rare characters they must contain ('k_' and '@'),
// which gives the same leftmost, non-overlapping matches, and only the
// card pattern (fast as a regex) is applied with replace().
//
// The file is read and written as latin1, so one character is one byte.
// Every character the patterns name is ASCII and non-ASCII bytes are never
// word characters, so byte-for-byte this is identical to working on the
// decoded UTF-8 text, and untouched bytes pass through unchanged.

import { mkdirSync, readdirSync, readFileSync, writeFileSync } from 'node:fs';

// Character classes from the three patterns, indexed by byte value.
const KEY_CHAR = new Uint8Array(256); // [A-Za-z0-9_-]
const LOCAL_CHAR = new Uint8Array(256); // [A-Za-z0-9._%+-]
const DOMAIN_CHAR = new Uint8Array(256); // [A-Za-z0-9.-]
const LETTER = new Uint8Array(256); // [A-Za-z]
for (let c = 0; c < 256; c++) {
  const digit = c >= 48 && c <= 57;
  const letter = (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  if (letter) LETTER[c] = 1;
  if (digit || letter || c === 95 || c === 45) KEY_CHAR[c] = 1;
  if (digit || letter || c === 46 || c === 95 || c === 37 || c === 43 || c === 45) {
    LOCAL_CHAR[c] = 1;
  }
  if (digit || letter || c === 46 || c === 45) DOMAIN_CHAR[c] = 1;
}

// Intervals [start, end) of /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/g matches,
// as a flat array [start0, end0, start1, end1, ...].
// Every match contains 'k_', and the prefix is decided by the one or two
// characters before it, so searching for 'k_' finds the candidates in
// order. A candidate whose run after the underscore is shorter than 12
// cannot contain a later match either: any prefix inside that run would
// have an even shorter run after it.
function keyIntervals(text) {
  const n = text.length;
  const intervals = [];
  let pos = 0;
  let lastEnd = 0;
  let k;
  while ((k = text.indexOf('k_', pos)) >= 0) {
    let start = -1;
    const before = text.charCodeAt(k - 1);
    if (before === 115 || before === 112) start = k - 1; // sk_ or pk_
    else if (before === 102 && text.charCodeAt(k - 2) === 109) start = k - 2; // mfk_
    if (start < lastEnd) {
      pos = k + 1;
      continue;
    }
    let end = k + 2;
    while (end < n && KEY_CHAR[text.charCodeAt(end)]) end++;
    if (end - k >= 14) {
      // At least 12 key characters after the underscore.
      intervals.push(start, end);
      lastEnd = end;
      pos = end;
    } else {
      pos = k + 1;
    }
  }
  return intervals;
}

// Intervals of /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/g matches
// on the text after keys have been replaced by '[KEY]', reported in the
// original text's coordinates. An email match can never include part of a
// '[KEY]' replacement ('[' and ']' are in neither character class), so a
// key interval only acts as a barrier: the local part cannot extend left
// past the end of the preceding key, and the domain cannot extend right
// into the start of the next key.
//
// For each '@', the local part is the maximal run of local characters
// ending just before it (the regex's leftmost match starts as early as it
// can), and the domain is decided by the rightmost dot in the maximal
// domain run that is followed by at least two letters (the greedy domain
// gives back characters until a dot and two letters can end the match).
function emailIntervals(text, keys) {
  const n = text.length;
  const intervals = [];
  let pos = 0;
  let lastEnd = 0;
  let ki = 0; // first key interval that ends after the current '@'
  let at;
  while ((at = text.indexOf('@', pos)) >= 0) {
    while (ki * 2 < keys.length && keys[ki * 2 + 1] <= at) ki++;
    const floor = Math.max(lastEnd, ki > 0 ? keys[ki * 2 - 1] : 0);
    const ceil = ki * 2 < keys.length ? keys[ki * 2] : n;

    let start = at;
    while (start > floor && LOCAL_CHAR[text.charCodeAt(start - 1)]) start--;
    if (start === at) {
      pos = at + 1;
      continue;
    }

    let dot = -1;
    let e = at + 1;
    while (e < ceil && DOMAIN_CHAR[text.charCodeAt(e)]) {
      if (
        text.charCodeAt(e) === 46 && // '.'
        e >= at + 2 && // at least one domain character before the dot
        e + 2 < ceil &&
        LETTER[text.charCodeAt(e + 1)] &&
        LETTER[text.charCodeAt(e + 2)]
      ) {
        dot = e;
      }
      e++;
    }
    if (dot < 0) {
      pos = at + 1;
      continue;
    }

    let end = dot + 1;
    while (end < ceil && LETTER[text.charCodeAt(end)]) end++;
    intervals.push(start, end);
    lastEnd = end;
    pos = end;
  }
  return intervals;
}

// The text after the key and email passes: the original with both sets of
// intervals replaced. The two sets are disjoint (an email contains no key
// and a key contains no '@'), so a plain merge in start order builds it.
function afterKeysAndEmails(text, keys, emails) {
  const parts = [];
  let i = 0;
  let j = 0;
  let last = 0;
  while (i < keys.length || j < emails.length) {
    if (j >= emails.length || (i < keys.length && keys[i] < emails[j])) {
      parts.push(text.slice(last, keys[i]), '[KEY]');
      last = keys[i + 1];
      i += 2;
    } else {
      parts.push(text.slice(last, emails[j]), '[EMAIL]');
      last = emails[j + 1];
      j += 2;
    }
  }
  parts.push(text.slice(last));
  return parts.join('');
}

const files = readdirSync('/input');
const name = files.find((f) => f.endsWith('.in')) ?? files[0];
const text = readFileSync('/input/' + name, 'latin1');

const keys = keyIntervals(text);
const emails = emailIntervals(text, keys);
const redacted = afterKeysAndEmails(text, keys, emails).replace(
  /\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b/g,
  '[CARD]',
);

mkdirSync('/output', { recursive: true });
writeFileSync('/output/' + name.replace(/\.in$/, '') + '.out', redacted, 'latin1');
