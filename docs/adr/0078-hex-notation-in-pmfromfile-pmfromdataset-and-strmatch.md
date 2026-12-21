# ADR-0078: Decode the `|hex|` notation in `@pmFromFile`, `@pmFromDataset` and `@strmatch`

- **Status:** proposed
- **Date:** 2026-12-18 (expected; update before merge)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1](https://github.com/corazawaf/coraza-ghsa-fxfj-x3w2-w4rq/pull/1) (private advisory fork; update to the public PR once GHSA-fxfj-x3w2-w4rq is published)
- **Issue(s):** No linked issue
- **Deciders:** @fzipi
- **Category:** Parity (ModSecurity v2)

## Context and Problem

`@pm` reads the Snort-style content notation: between a pair of `|` the text
is hex, so `|3c|script` is the phrase `<script`. `@pmFromFile` (and its alias
`@pmf`) and `@strmatch` did not, so a phrase file line or an `@strmatch`
argument written that way was searched for literally, bars and digits
included, and the rule loaded without a warning. `@pmFromDataset` is
documented as working like `@pmFromFile` but also matched its entries
literally.

ModSecurity v2 runs the same decoder, `parse_pm_content()`
(`apache2/msc_util.c`), for all three operators:
`msre_op_pm_param_init()` on the whole argument,
`msre_op_pmFromFile_param_init()` on each line of a local phrase file, and
`msre_op_strmatch_param_init()` on the argument. Rules and phrase files
carried over from v2 changed meaning in Coraza. `@pmFromDataset` and
`SecDataset` exist only in Coraza, so v2 sets no behaviour for them; the
operator's own documentation does.

## Decision Drivers

- A rule means the same in Coraza as in ModSecurity v2.
- One decoder for the notation, shared with `@pm`.
- Phrase files that use `|` as text, such as CRS's, keep their meaning.
- `@strmatch` macros keep working, and macro values are never decoded.

## Considered Options

- Keep `@pmFromFile` and `@strmatch` literal, as libmodsecurity v3 does, and
  document the difference from v2.
- Decode with `@pm`'s decoder: a malformed hex part leaves the text as written.
- Port v2's `parse_pm_content()` as it is: it drops non-hex characters between
  bars, strips surrounding double quotes and decodes the escapes `\:`, `\;`,
  `\\` and `\"`.

For `@pmFromDataset`:

- Keep its entries literal and document that they are matched as written.
- Decode in the `SecDataset` directive.
- Decode in the `@pmFromDataset` operator.

## Decision Outcome

Chosen: **decode with `@pm`'s decoder**. The loop that `@pm` already used moved
to `decodeHexContent`, with a mode that keeps white space inside the text; `@pm`
splits on white space, a phrase file line and an `@strmatch` argument are one
phrase each.

- `@pmFromFile` / `@pmf`: each line is decoded, then trimmed, then skipped when
  empty or starting with `#`, in v2's order. A line that decodes to white space
  alone adds no phrase, and one that decodes to a leading `#` is a comment, as in
  v2.
- `@strmatch`: an argument without a macro is decoded once, when the rule is
  built, and matched as bytes; decoded bytes are never read as a macro, so
  `|25|{tx.x}` matches the text `%{tx.x}`. An argument with a macro is used as
  written. v2's `@strmatch` has no macros, so there is no v2 behaviour to match
  for that case.
- `@pmFromDataset`: each entry is decoded, then trimmed, then dropped when
  empty, into a new slice; the dataset itself is not changed. As in `@pm` and
  `@pmFromFile`, a non-ASCII phrase also gets its lower-cased form, since the
  matcher folds only ASCII letters. The memoize key, the matcher and its
  minimum length use these phrases, so two WAFs that
  define the same dataset name with different entries still get different
  matchers. Unlike in `@pmFromFile`, the `#` check comes before decoding:
  `SecDataset` drops lines starting with `#` when it parses the block, so an
  entry such as `|23|include` is the phrase `#include`, not a comment.

For `@pmFromDataset`, keeping entries literal was rejected: it contradicts the
operator's documented "like `@pmFromFile`". Decoding in `SecDataset` was
rejected because `@ipMatchFromDataset` reads the same datasets and must see
them as written.

Porting `parse_pm_content()` as it is was rejected. Dropping non-hex characters
would turn CRS lines such as `must be of type string|int|float|bool|null`
(`php-errors.data`) into other phrases; the fallback keeps them literal. The
escapes are not decoded by Coraza's `@pm` either, and adding them would change
`@pm` too, so they are left to a separate decision.

Every line of the 20 `.data` files of CRS v4.30.0, as shipped by
coraza-coreruleset in `crs/v4`, decodes to itself (5961 lines checked), so CRS
matches as before.

## Technical Discussion

No substantive technical discussion recorded. The decision follows the
ModSecurity v2 source and reference manual.

## Participants

- @fzipi — author

## Consequences

- **Positive:** rules and phrase files written for ModSecurity v2 that use the
  notation match the bytes they name in `@pmFromFile`, `@pmf` and `@strmatch`.
- **Positive:** `@pmFromDataset` reads entries the way its documentation says,
  like `@pmFromFile`.
- **Negative:** a phrase file line, a dataset entry used by `@pmFromDataset` or
  an `@strmatch` argument that holds a well-formed hex part meant as text, such
  as `a|41|b`, now matches other bytes.
  Write `|7c|` for a literal bar next to hex digits.
- **Negative:** Coraza still differs from v2 in the cases v2 reads leniently: a
  malformed hex part is kept as written instead of losing its non-hex
  characters, surrounding quotes are kept and escapes are not decoded.
- **Neutral:** a dataset entry that decodes to a leading `#` is a phrase, while
  the same line in a phrase file is a comment.
- **Neutral:** v2 does not decode phrases it downloads from an `https://` phrase
  file; Coraza loads no remote phrase files.

## References

- ModSecurity v2: `apache2/msc_util.c` `parse_pm_content()`,
  `apache2/re_operators.c` `msre_op_pm_param_init()`,
  `msre_op_pmFromFile_param_init()` and `msre_op_strmatch_param_init()`
- Related ADRs: ADR-0026 (`@pmf` alias), ADR-0053 (`@pm` minimum length
  prefilter)
