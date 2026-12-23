# ADR-0072: sanitize* actions for log redaction

- **Status:** proposed
- **Date:** 2026-11-21 (expected)
- **Version:** unreleased (post-v3.8.1)
- **PR:** [#1878](https://github.com/corazawaf/coraza/pull/1878)
- **Issue(s):** [#765](https://github.com/corazawaf/coraza/issues/765)
- **Deciders:** @ayushsinha322
- **Category:** Parity (SecLang ADR-0033)

## Context and Problem

Logs can carry secrets: passwords in query strings and form bodies, bearer tokens
in `Authorization`, session cookies in `Set-Cookie`. ModSecurity v2 lets rule
writers keep them out of the audit log with its `sanitise*`/`sanitize*` actions.
Coraza rejected these actions at parse time, and had no other way to redact.

Issue #765 first proposed a new `SecAuditRedact` directive, then settled on
ModSecurity's actions, with redaction applied before any formatter sees the data.
[SecLang ADR-0033](https://seclang.org/adr/0033-sanitize-actions-extended/) then
specified the actions for all engines, and differs from ModSecurity v2: one
spelling, a fixed mask, and error log lines are masked too. This record is how
Coraza implements it.

## Decision Drivers

- Conformance with SecLang ADR-0033.
- Redaction must hold for every formatter (native, JSON, legacy JSON, OCSF) and
  for writer or formatter plugins, without each one reimplementing it.
- Rules must keep inspecting the original values.
- A client must not be able to use redaction to hide its attack.
- No cost for transactions that do not use the actions.

## Considered Options

- A new `SecAuditRedact` directive with static selectors, as first proposed in the
  issue.
- The `sanitize*` actions, with collection elements marked as redacted, so the
  collections carry the information.
- The `sanitize*` actions, with the names to mask recorded on the transaction, and
  copies of the data masked when a log entry is built.

## Decision Outcome

Chosen: **the `sanitize*` actions, masking copies when a log entry is built**. It
is the design agreed in the issue, it keeps collections and inspection untouched,
it covers every formatter at once since they all read the same record, and it adds
no masking work when no action ran.

`sanitizeArg`, `sanitizeRequestHeader`, `sanitizeResponseHeader` and
`sanitizeMatched` record lowercased names on the transaction. `sanitizeMatched`
reads the variable and key of the last match, which `Transaction.matchVariable`
now keeps. Following SecLang ADR-0033, the `sanitise*` spellings of ModSecurity v2
are not aliases, and a value is written as `**sanitized**` whatever its length.

Each thing is masked by where it comes from:

- the query string of the request URI, by position, keeping every other pair as it
  was. Pairs are split on `&`, the separator the argument parsers use;
- the path of the URI, for sanitized `ARGS_PATH` arguments. Only the integration
  knows where a path argument sits, so its value is looked for: a segment that
  decodes to the value is masked whole, and elsewhere a value of four bytes or
  more is masked where it appears literally;
- a copy of `ARGS`, which the OCSF formatter serializes. The copy looks keys up
  the way `ARGS` does in the same build;
- request and response headers, in the copies returned by `Data()`;
- an `application/x-www-form-urlencoded` request body, by position;
- a JSON request body, by position on its raw text
  (`bodyprocessors.MaskJSONValues`), so a value is masked however it is escaped.
  The masked body is still valid JSON. The body processor flattens arrays and
  objects, so a sanitized name covers what is below it: `json.password` covers
  `json.password.0`, and the array is masked whole. The walk works under the depth
  limit and byte budget of the parser;
- any other request body that gave a sanitized argument, such as a multipart body,
  is masked whole, and so is a JSON body that cannot be walked to its end;
- the response body has no positions, so the sanitized values are looked for in it:
  arguments, headers, and the cookies of a sanitized `Cookie` or `Set-Cookie`. Up
  to 16 values (`maskSearchPasses`) are always looked for. More work under a budget
  of 32 MiB compared (`maskSearchBudget`), past which the body is masked whole.
  Values shorter than four bytes (`maskSearchMinLength`) are not looked for;
- the entry of a matched rule, by the variables its text comes from. The matched
  value is masked when the rule matched a sanitized argument or header, a cookie
  of a sanitized `Cookie` header, or a part of the request or response that holds a
  sanitized value, such as `REQUEST_URI` or `REQUEST_BODY`. The message and the log
  data of that match are then masked whole if they expand any macro, since the rule
  can log any part of the value through a capture or a transformation. They are
  also masked when a macro names a variable that holds a sanitized value, whatever
  the rule matched. Text without macros is the rule's own and stays. Each match has
  its own entry, except in a chain, which is one entry.

The error log uses the same masked copy of the matched rule. `ErrorLogCb` receives
that copy, and `MatchedRule.ErrorLog()` is built from it. `Transaction.MatchedRules()`
still gives the original values, for callers that inspect matches. A line written
before the action ran is not taken back, and the debug log is not sanitized, both
as SecLang ADR-0033 says.

An earlier revision looked for the sanitized values in every rule message and
request body, and masked all of them when it could not know every value. Review
showed that this lets a client hide its attack: the values are the client's, so a
request that repeated its payload in a sanitized argument had the entries of other
rules masked. Masking by origin gives the client nothing beyond the field the
operator chose to hide.

Choices beyond the specification:

- Argument names are compared case-insensitively also when Coraza is built with
  `coraza.rule.case_sensitive_args_keys`; redacting more is the safe direction.
- `sanitizeMatched` also accepts `ARGS_PATH`, `ARGS_GET_NAMES` and
  `ARGS_POST_NAMES`, which always refer to an argument.

## Technical Discussion

Representative quotes from the issue thread:

> "Maybe instead of implementing a new directive, the same actions provided in ModSecurity could be reused: […]"
> — @funkluk ([comment](https://github.com/corazawaf/coraza/issues/765#issuecomment-3106368685))

> "I vote for reusing existing directives."
> — @jcchavezs ([comment](https://github.com/corazawaf/coraza/issues/765#issuecomment-3151978904))

> "Triage: keep, retitled to the agreed design: reuse ModSecurity's `sanitise*` actions rather than a new directive. Redaction must happen before data reaches any formatter. This needs an ADR (new actions); help wanted."
> — @fzipi ([comment](https://github.com/corazawaf/coraza/issues/765#issuecomment-6090475474))

> "After agreeing in the CRS developer summit, this is what should be implemented: https://seclang.org/adr/0033-sanitize-actions-extended/"
> — @fzipi ([comment](https://github.com/corazawaf/coraza/issues/765#issuecomment-7100357762))

## Participants

- @ayushsinha322 — author
- @funkluk — issue thread
- @jcchavezs — issue thread
- @fzipi — issue triage, review
- @segflaunt — review against SecLang ADR-0033

## Consequences

- **Positive:** redaction happens once, before any formatter, so every built-in
  format, every formatter plugin and the error log get the same masked data.
- **Negative / follow-up:** `sanitizeMatchedBytes`, the fifth action of SecLang
  ADR-0033, is not implemented here. Rules written with `sanitise*` have to be
  renamed.
- **Known limits.** A sanitized value still reaches a log when:
  - another argument or header holds the same value. SecLang ADR-0033 does not mark
    it, and its name can be sanitized as well;
  - a rule logs it from a `TX` variable that holds a copy or an earlier capture of
    it, without having matched a variable that holds it. SecLang ADR-0033 asks for
    text derived from the value to be masked, and this case is not covered;
  - it is a path argument that is only part of a path segment and is
    percent-encoded there, such as `/files/report-p%40ss.pdf`, or is shorter than
    four bytes, or is past `SecArgumentsLimit`;
  - the response body has it in another spelling than the parsed value, or it is
    shorter than four bytes, or the parser dropped it at `SecArgumentsLimit`;
  - no body processor parsed the body, so it has no arguments;
  - an integration writes its own log from `MatchedRules()` fields instead of
    `ErrorLog()`.
- **Over-masking.** With a sanitized argument in the query string, the matched value
  of every entry on `REQUEST_URI` is masked, also where the rule matched something
  else in it; the URI is in the record itself, masked by position. A client can keep
  the body of its own request, or the response to it, out of the record, but not the
  entries of rules that matched other variables.
- The engine harness gained `AuditLogContains` and `NoAuditLogContains`
  assertions, which test the record across formatters, and a `PathArgs` input.

## References

- Issue: https://github.com/corazawaf/coraza/issues/765
- SecLang ADR-0033: https://seclang.org/adr/0033-sanitize-actions-extended/
- ModSecurity v2 reference manual, actions: https://github.com/owasp-modsecurity/ModSecurity/wiki/Reference-Manual-(v2.x)-Actions
- Related ADRs: ADR-0005, ADR-0016, ADR-0018, ADR-0051
