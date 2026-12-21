# ADR-0077: `escapeSeqDecode` decodes one-digit `\x`, `\u` and `\U` escapes

- **Status:** proposed
- **Date:** 2026-12-19 (expected)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1928](https://github.com/corazawaf/coraza/pull/1928)
- **Issue(s):** [#1821](https://github.com/corazawaf/coraza/issues/1821)
- **Deciders:** @fzipi
- **Category:** Feature (seclang-spec S014)

## Context and Problem

`t:escapeSeqDecode` decoded a hexadecimal escape only as `\xHH`, with exactly
two digits, and did not decode `\u` or `\U`. These spellings lost their
backslash and stayed as text: `\xa` became `xa`, `\u000a` became `u000a`. bash
(`printf`, `echo -e`, `$'…'`), coreutils `printf`, awk and Perl turn `\xa`
into a line feed. bash, ksh93 and zsh also decode `\u` and `\U` (Perl reads
them as case modifiers). A rule that uses this transformation to see the bytes
a shell backend will see could therefore miss a CR, an LF or another control
byte.

seclang-spec S014 (still `proposed` and not yet published) proposes decoding
these spellings in every engine. ModSecurity v2 and v3 decode `\x` only with
two hex digits and do not decode `\u` or `\U`, so this is a deliberate
deviation from ModSecurity.

## Decision Drivers

- For these spellings, the transformation should produce the bytes that the
  shell family produces for the same text, since that is the backend it
  models.
- One decoding across SecLang engines, as seclang-spec S014 proposes it.
- Keep the decode in place: no spelling may produce more bytes than it
  consumes.

## Considered Options

- Decode one-digit `\xH` only (Coraza #1821 as filed). Leaves `\u000a` and
  `\U0000000a` producing text where the shells produce an LF.
- Decode `\x` with one or two digits, plus `\u` and `\U`.
- Also decode `\cX`: deferred. Only bash `$'…'` and Perl read it, and it is
  the one spelling that changes ordinary text (`C:\cygwin`, `C:\config`).
- C semantics, with no upper limit on `\x` digits: no relevant backend reads
  more than two, and `\x41424344` would collapse into one overflowing value.

## Decision Outcome

Chosen: **decode `\x` with one or two digits, plus `\u` and `\U`**:

- `\x` (or `\X`) followed by one or two hex digits, greedy, yields that byte.
  `\xa` is an LF, `\xabc` is `0xAB` then `c`.
- `\u` followed by one to four hex digits, and `\U` followed by one to eight,
  both greedy, yield the code point in UTF-8. `\u00e9` is `C3 A9`.
- Anything else keeps the existing rule: the backslash is dropped and the next
  byte kept. That covers `\x` and `\u` with no hex digit, a code point above
  U+10FFFF, and a surrogate (U+D800 to U+DFFF), which has no UTF-8 form.

Decoding `\cX` is deferred.

## Technical Discussion

No substantive technical discussion recorded. The decision follows seclang-spec
S014, which is still `proposed`.

## Participants

- @fzipi — author

## Consequences

- **Positive:** the `\x`, `\u` and `\U` spellings listed above reach the
  operator as the byte the shells produce, as seclang-spec S014 proposes.
- **Negative:** Windows paths can change. `C:\xampp` now yields
  `C:` LF `mpp`. `C:\users` and `C:\Users` are unchanged, since `\u` and `\U`
  need a hex digit. In CRS only paranoia level 2 and above use this
  transformation.
- **Negative:** pinned vectors flip: `\8\9\666\xag\xga\0123` now decodes `\xa`
  to an LF, and `\x\x0` now yields `x` NUL. `\u0000` now yields NUL.
- **Negative:** known residual. `\0NNN`, as `echo -e` and `printf %b` read it,
  still decodes as `\0NN` and a digit: `\0015\0012` yields `0x01 5 0x01 2`
  where those tools yield CR LF.
- **Follow-up:** `\cX`, deferred. Surrogates in `\u` and `\U` keep the
  fallback, as S014 proposes; bash writes the 3-byte form instead.

## References

- seclang-spec S014 (proposed, not yet published)
- Issue: [#1821](https://github.com/corazawaf/coraza/issues/1821)
