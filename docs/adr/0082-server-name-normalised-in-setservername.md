# ADR-0082: `SetServerName` normalises `SERVER_NAME`

- **Status:** proposed
- **Date:** 2026-12-21 (expected)
- **Version:** v3.9.0
- **PR:** [#3](https://github.com/corazawaf/coraza-ghsa-xw42-fxgp-mrxq/pull/3)
- **Issue(s):** GHSA-xw42-fxgp-mrxq
- **Deciders:** @fzipi, @M4tteoP
- **Category:** Parity (ModSecurity parity)

## Context and Problem

`SetServerName` stored its argument as passed, and the HTTP middleware passed
`req.Host`. A rule scoped to a host, such as `SecRule SERVER_NAME "@streq
admin.example.com" "id:1,deny"`, was skipped when the client wrote the same host as
`ADMIN.example.com`, `admin.example.com:80` or `admin.example.com.`; the server still
routed all three to that host. Other integrations that pass the `Host` value to
`SetServerName` had the same gap.

The seclang-spec decision S006 (decision 3) defines `SERVER_NAME` as the host name in
lower case, without port or trailing dot, with an IP literal keeping its brackets and
losing only a port after `]`. It says the engine normalises whatever the integration
passes. ModSecurity v2 already gives that value (httpd lowercases the host), and
libmodsecurity v3 adopts it for the same release.

## Decision Drivers

- A host-scoped rule must not be skipped by spelling the host differently.
- Every integration must get the fix, not only `http.WrapHandler`.
- Same `SERVER_NAME` as ModSecurity, so the same rules work on both.
- No change to the `types.Transaction` interface.

## Considered Options

- A. Normalise in `http.WrapHandler` only, keep the case, tell rule authors to apply
  `t:lowercase`. This was the first version of this PR.
- B. Normalise in `SetServerName`: lower case, no port, no trailing dot, IP literal
  keeps its brackets.

## Decision Outcome

Chosen: **B**, because it covers every integration that calls `SetServerName`,
including ones that pass the raw `Host` value, and it matches S006 and ModSecurity.
Under A, `ADMIN.example.com` still skipped a rule without `t:lowercase`, and other
integrations stayed unfixed.

Details:

- The port is removed with `net.SplitHostPort`, as net/http's `ServeMux` does when it
  routes by host. A value it cannot split (`::1`, `a:b:c`, `[admin.example.com]`) is
  routed as that literal text, so it is kept apart from the trailing dot and never
  becomes another host's name.
- An IP literal keeps its brackets: `[::1]:8080` gives `[::1]`. A bracketed name that
  is not an IP address loses them with the port, because `ServeMux` routes
  `[admin.example.com]:80` to `admin.example.com`.
- Only ASCII letters are lowered. Unicode case mapping would turn some non-ASCII names
  into ASCII ones (`K`, KELVIN SIGN, lowers to `k`).
- One trailing dot is removed: `admin.example.com.` is the absolute form of the same
  name (RFC 1034 section 3.1).
- Normalising a normal value returns it unchanged, so an integration that already
  passes a clean host name sees no difference.

## Technical Discussion

No substantive technical discussion recorded on the advisory fork PR beyond the review
of the first version (option A); the change to B follows S006 decision 3 and the
ModSecurity maintainers' fix for the same issue, which lowercases.

## Participants

- @fzipi — author
- @M4tteoP — review

## Consequences

- **Positive:** host-scoped rules and exclusions on `SERVER_NAME` hold for every
  spelling of the host and for every integration; `SERVER_NAME` matches ModSecurity's.
- **Negative / follow-up:**
  - A rule comparing `SERVER_NAME` with upper-case letters (without `t:lowercase`) or
    with a port stops matching. CHANGES says so.
  - The audit log's server name carries the normalised value.
  - `ServeMux` matches hosts with case and trailing dot, so a rule that relaxes checks
    for `admin.example.com` now also applies to `ADMIN.example.com` and
    `admin.example.com.`, which `ServeMux` routes elsewhere. S006 accepts this:
    name-based virtual hosts (httpd, nginx) match host names without case, and a
    host-scoped deny rule that a spelling can skip is the worse failure.
  - Not covered (S006 decision 3, later): taking `SERVER_NAME` from the `Host` header
    when the integration supplies nothing, and leaving it unset for an empty or
    port-only `Host` instead of empty.

## References

- PR: https://github.com/corazawaf/coraza-ghsa-xw42-fxgp-mrxq/pull/3
- Advisory: GHSA-xw42-fxgp-mrxq
- seclang-spec: S006 decision 3 (`SERVER_NAME`)
