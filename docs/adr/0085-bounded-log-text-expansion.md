# ADR-0085: Stop expanding `msg` and `logdata` at the length that is kept

- **Status:** accepted
- **Date:** 2026-12-22 (expected)
- **Version:** unreleased (post-v3.9.0)
- **PR:** [#1942](https://github.com/corazawaf/coraza/pull/1942)
- **Issue(s):** No linked issue
- **Deciders:** @rforced
- **Category:** Perf (allocation)

## Context and Problem

A rule's `msg` and `logdata` were expanded in full on every match and then cut
to 280 bytes by `BoundLogText`. A CRS `logdata` ends in `%{MATCHED_VAR}`, so
every match copied the whole matched value to keep its start.

## Decision Drivers

- Make the cost of a match independent of the length of the matched value.
- Keep the text that is stored and logged the same, byte for byte.
- Leave the exported `macro.Macro` interface as it is.

## Considered Options

- Stop the expansion at the limit, through an optional method on the macro:
  chosen.
- Add the method to `macro.Macro`: rejected, it breaks other implementations.
- Expand only when the text is read: rejected, the variables may have changed by
  then, and the transaction would have to keep the whole value.

## Decision Outcome

Chosen: **stop at the limit.** The macro has `ExpandBounded(tx, limit)`, which
returns the first `limit` bytes of `Expand(tx)`. `rule.go` finds it with a type
assertion, as `@streq` and others do for `ExpandedLen`, and falls back to
`BoundLogText(m.Expand(tx))`.

`BenchmarkRuleEvalLogData`, one match with a CRS `logdata`:

| Value | Before | After |
| --- | --- | --- |
| 100 B | 2.6 µs, 1.7 KiB | 2.6 µs, 1.7 KiB |
| 10 kB | 5.4 µs, 22 KiB | 2.7 µs, 2.0 KiB |
| 1 MB | 135 µs, 1,972 KiB | 2.6 µs, 2.0 KiB |

## Technical Discussion

No substantive technical discussion recorded; written together with the change.

## Participants

- @rforced -- author

## Consequences

- **Positive:** a match allocates the same for a short and for a long value.
- **Negative / follow-up:** a custom `macro.Macro` without `ExpandBounded` is
  still expanded in full.

## References

- PR: https://github.com/corazawaf/coraza/pull/1942
- Related ADRs: none
