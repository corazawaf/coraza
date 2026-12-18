# ADR-0076: `@rx` anchors `^` and `$` to the whole value by default

- **Status:** proposed
- **Date:** 2026-12-18 (expected)
- **Version:** unreleased (post-v3.8.2)
- **PR:** No PR yet (update before merge)
- **Issue(s):** No linked issue
- **Deciders:** @fzipi
- **Category:** Parity

## Context and Problem

`@rx` has compiled every pattern as `(?sm)<pattern>` since Coraza v3.0. Dot-all (`s`)
matches ModSecurity, but multiline (`m`) makes `^` and `$` also match at every line break
inside the value. ModSecurity v2 compiles `@rx` with `PCRE_DOTALL | PCRE_DOLLAR_ENDONLY`
and without `PCRE_MULTILINE`, so `^[0-9]+$` describes the whole value there and a single
line of it in Coraza.

PR #876 added the `coraza.rule.no_regex_multiline` build tag and the README announced that
the multiline default would go away in the next major version. v3.8.2 already removed it
for negated `@rx` (`!@rx`), which describes the whole value by intent. A positive and a
negated `@rx` with the same pattern now anchor differently, and values that can carry a
line break (decoded arguments, headers, and `REQUEST_URI` once it is percent-decoded,
ADR-0075) make the difference visible in more rules.

## Decision Drivers

- Rules written for ModSecurity v2 and OWASP CRS assume `^` and `$` describe the whole
  value; CRS writes `(?m)` where it wants per-line anchors.
- One pattern should mean the same thing in `@rx` and `!@rx`.
- The SecLang spec records multiline as non-Core (seclang-spec ADR-0027).
- Operators who rely on the old default need a way to keep it during migration.

## Considered Options

- Keep `(?sm)` until v4, as the README announced.
- Make `(?s)` the default now and keep `(?sm)` behind an opt-in build tag (chosen).
- Remove multiline mode without a build tag.

## Decision Outcome

Chosen: **`(?s)` by default, `coraza.rule.regex_multiline` restores `(?sm)`**. `^` and `$`
match only at the start and end of the value unless the pattern writes `(?m)`. The
`coraza.rule.no_regex_multiline` tag becomes the default and has no effect. A negated
`@rx` keeps anchoring to the whole value under either tag, unless its pattern writes `(?m)`
itself. The OWASP CRS regression suite
passes under both modes, and CI keeps running the full matrix with the opt-in tag.

## Technical Discussion

No substantive technical discussion recorded yet; this ADR is written alongside the change.

## Participants

- @fzipi — author

## Consequences

- **Positive:** `@rx` and `!@rx` agree, and Coraza matches ModSecurity v2 and the CRS
  assumption for `^` and `$`. Fewer false positives on multi-line values, as noted in
  PR #876.
- **Negative / follow-up:** a custom rule that relied on per-line anchors without writing
  `(?m)` stops matching on later lines. It can add `(?m)` to the pattern, or the deployment
  can build with `coraza.rule.regex_multiline`. This needs a release note in v3.9.0.

## References

- PR: https://github.com/corazawaf/coraza/pull/876
- Related ADRs: ADR-0075
- seclang-spec ADR-0027 (`@rx` compile mode)
