# Fastest Log Secret Redactor

[![make.fun bounty](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Richkys1/fastest-log-secret-redactor/rank.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/Richkys1/fastest-log-secret-redactor/reward.svg)](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)


Entry for the make.fun bounty
[Fastest Log Secret Redactor: Mask PII & Keys](https://make.fun/c/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
(referral code: `xmc7n7gx`).

`main.ts` reads the log from `/input/<id>.in`, replaces API keys with
`[KEY]`, then email addresses with `[EMAIL]`, then 16-digit card numbers
with `[CARD]` — in that order, each pass seeing the previous pass's
output — and writes the result to `/output/<id>.out`, leaving every other
byte untouched.

## Why it is fast

The obvious implementation is three regex `replace` calls, but the email
pattern is the bottleneck: it retries a greedy local part at almost every
word character in the file. Instead, keys and emails are located by
anchoring on the rare characters they must contain (`k_` and `@`) and
expanding outward only around those anchors, which yields exactly the
same leftmost, non-overlapping matches as the regexes — including the
tricky cases, like a key inside an email address, an email immediately
followed by a card number, or a domain that has to give characters back
so a dot and two letters can end it. The card pattern is fast as a regex,
so it stays one.

The file is handled as latin1 (one character per byte). Every character
the patterns name is ASCII and non-ASCII bytes are never word characters,
so this is byte-for-byte identical to working on the decoded UTF-8 text,
without paying to decode and re-encode a couple of megabytes.

On the public practice log (about 1.8 MB) this runs roughly 8–9× faster
than the three-regex reference in-process, and it matches the reference
output byte for byte on every public example.

## Run it

```sh
node main.ts
```

Node.js 22, standard library only, no network.

## License

MIT — see [LICENSE](LICENSE).
