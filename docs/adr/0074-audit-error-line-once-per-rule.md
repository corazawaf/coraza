# ADR-0074: Write a rule's error line once per rule in audit log part K

- **Status:** accepted
- **Date:** 2026-12-11
- **Version:** unreleased (post-v3.8.1)
- **PR:** No PR yet (update before merge)
- **Issue(s):** No linked issue
- **Deciders:** @jptosso
- **Category:** Perf (security fix)

## Context and Problem

When `SecAuditLogParts` contains H (audit log trailer) and K (matched rules),
each part K message carries the rule's error line in `error_message`. A rule
produces one message per matched variable, and Coraza rebuilt the error line
for every one of them. The error line already lists every match of the rule,
so its length grows with the number of matches, and storing it once per match
makes the audit record grow with the square of that number.

## Decision Drivers

- Make the audit record linear in the number of matches.
- Lose no information: every match must still be in the record.
- Keep the change visible to anyone who parses audit records.

## Considered Options

- Keep one full copy per message: rejected, it is the quadratic case.
- Reuse one string for every message: the in-memory copy is shared, but the
  serialised record still holds one full line per message, so the output
  stays quadratic.
- Give the first message the full line and every later message a copy cut to
  a fixed size: linear, but the later messages carry partial data that adds
  nothing to the first message and can mislead a reader, and the record is
  still about 10 MB in the case above.
- Build the line once per rule and put it on the rule's first message only:
  chosen.

## Decision Outcome

Chosen: **once per rule, first message only.** The error line is built once
for each matched rule and stored in the `error_message` of that rule's first
part K message. The rule's later messages have an empty `error_message`. The
line on the first message lists all of the rule's matches, so the record
loses no information.

When part K is not set and part H is, the behaviour is unchanged: one message
per rule with its error line.

## Technical Discussion

No substantive technical discussion recorded; drafted together with the fix.

## Participants

- @jptosso -- author

## Consequences

- **Positive:** the audit record is linear in the number of matches.
- **Negative (breaking for audit log consumers):** in JSON and OCSF audit
  records, only the first part K message of each rule has `error_message`. A
  consumer that reads `error_message` from every message must take it from
  the rule's first message instead, for example by grouping messages by rule
  id.

## References

- Related ADRs: none
