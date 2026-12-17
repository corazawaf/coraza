# ADR-0073: Inspect long `@detectSQLi` values in overlapping windows

- **Status:** proposed
- **Date:** 2026-11-25 (expected; update before merge)
- **Version:** unreleased (post-v3.8.1)
- **PR:** No PR yet (update before merge)
- **Issue(s):** No linked issue
- **Deciders:** @fzipi
- **Category:** Perf (security fix)

## Context and Problem

`@detectSQLi` hands the whole value to `libinjection.IsSQLi`. In libinjection-go
v0.3.4, `parseWord` measures a bare word to the end of the value and then cuts it
at the first `.` or backquote after a SQL keyword. For `DIV.DIV.DIV.` or
``int``.int``.`` the tokenizer rescans the rest of the value for every word, so the
time grows with the square of the length: 1 MiB takes minutes of CPU and matches
nothing. CRS rule 942100 runs the operator on headers and arguments, so a single
request is enough.

## Decision Drivers

- Bound the work without editing or forking the dependency.
- Keep the result unchanged for ordinary values.
- Keep inspecting all the bytes of a long value.

## Considered Options

- Truncate the value passed to `IsSQLi`: rejected, the rest of the value would go
  uninspected.
- Vendor the SQLi detector and fix `parseWord`: exact, but copies a large body of
  third-party code that must then be kept in sync. Better done upstream.
- Inspect values longer than 16 KiB in windows of 16 KiB that overlap by 8 KiB:
  chosen.

## Decision Outcome

Chosen: **overlapping windows.** A value of up to 16 KiB is passed whole, exactly
as before. A longer value is passed in windows of 16 KiB starting every 8 KiB, and
the first window that matches decides. The cost is linear in the length, with a
worst case of about 25 ms per window. An expression of up to 8 KiB always lies in
one window; the fingerprint captured is that of the matching window.

## Technical Discussion

No substantive technical discussion recorded; drafted together with the fix.

## Participants

- @fzipi -- author

## Consequences

- **Positive:** 1 MiB of `DIV.` is inspected in about 1.5 s of operator time instead of minutes.
- **Negative / follow-up:** a payload whose own tokens are more than 8 KiB apart,
  or whose meaning depends on text more than 8 KiB before it, can be seen
  differently from whole-value inspection (a miss or a different fingerprint).
  Drop the windows once libinjection-go bounds `parseWord` itself.

## References

- Related ADRs: ADR-0060
