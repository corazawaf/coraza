# ADR-0083: Report a failed audit log write through the error callback

- **Status:** proposed
- **Date:** 2026-12-21 (expected; update before merge)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1](https://github.com/corazawaf/coraza-ghsa-vf74-3w22-p5v9/pull/1) (private advisory fork; update to the public PR once GHSA-vf74-3w22-p5v9 is published)
- **Issue(s):** No linked issue
- **Deciders:** @fzipi
- **Category:** Feature

## Context and Problem

When the audit log writer fails to write the record of a transaction,
`Transaction.ProcessLogging` only tells the debug logger. The debug logger
discards everything unless the integrator configures one (`SecDebugLog`,
`WithDebugLogger`), so by default a transaction can be missing from the audit
log with no trace anywhere. The causes are ordinary (a full disk, a storage
directory that lost its permissions, a file name the filesystem refuses) and an
operator who relies on the audit log has to learn about them.

## Decision Drivers

- A missing audit record is reported somewhere an operator already looks, with
  no configuration.
- No change to the `types.Transaction` API and no new output channel.
- Nothing is added to the per-transaction cost when the write succeeds.

## Considered Options

- Report the failure through the error callback (`WithErrorCallback`).
- Make the default debug logger print errors to standard error.
- Return an error from `ProcessLogging`.
- Leave it to the debug logger.

## Decision Outcome

Chosen: **report the failure through the error callback**, because it is the
channel the integrator already wires to its error log, and its documentation
describes it as the callback "to log errors triggered by the WAF". The entry is
a `types.MatchedRule` whose rule has no id (0), severity `error`, and the
message `Failed to write audit log: <cause>`. It is passed to the callback only:
it is not added to the matched rules of the transaction, which stay the list of
rules that matched.

Printing errors to standard error by default would add output to every
integration, for every kind of debug-level error. Returning an error from
`ProcessLogging` breaks the public interface. Leaving it to the debug logger is
the behaviour that hides the failure.

## Technical Discussion

No substantive technical discussion recorded. The option was chosen while
fixing audit records lost to transaction ids the writers could not handle.

## Participants

- @fzipi — author

## Consequences

- **Positive:** a transaction missing from the audit log leaves a line in the
  error log, as ModSecurity's "Audit log: Failed to ..." messages do.
- **Negative / follow-up:** the error callback now also receives an entry that
  is not a rule match. A callback that indexes its input by rule id sees id 0.
  The cause is part of the message and can name a path that contains the
  transaction id; `ErrorLog()` bounds and escapes it like any other message.

## References

- Related ADRs: ADR-0063 (transaction id validation), ADR-0074 (audit log part K)
