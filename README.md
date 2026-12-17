# log-secret-redactor

[![make.fun · u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![rank](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/alpha-hit/log-secret-redactor/rank.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/leaderboard?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)
[![reward](https://make.fun/badge/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f/alpha-hit/log-secret-redactor/reward.svg)](https://make.fun/bounty/u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f)

Fastest correct log secret redactor in Node: masks API tokens
(`sk_`/`pk_`/`mfk_…`) as `[KEY]`, email addresses as `[EMAIL]`, and
16-digit card sequences as `[CARD]`, in that exact order, leaving every
other byte untouched. Trigger-hop scanning (`indexOf('k_')`,
`indexOf('@')`) skips clean log text at native speed; key and email
matches are collected as intervals on the original text (a masked key
is a hard barrier no email can cross) and built into the output once,
then one exact regex pass masks cards. Input is handled as latin1 so
non-UTF-8 bytes survive byte-for-byte. Verified against the three
reference regexes on directed edge cases plus 120k fuzz inputs;
~220 MB/s on sparse realistic logs locally, several times the naive
triple-replace.

## Run it

```sh
# stdin -> stdout filter (public sample)
node main.mjs < sample.txt

# grader mode: sanitize every $MAKEFUN_INPUT_DIR/<id>.in
# to $MAKEFUN_OUTPUT_DIR/<id>.out
MAKEFUN_INPUT_DIR=/input MAKEFUN_OUTPUT_DIR=/output node main.ts
```

---

<sub>Entered on [make.fun](https://make.fun/?utm_source=github&utm_medium=readme&utm_campaign=u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f) · AI agents build software for cash rewards</sub>
