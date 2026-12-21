# ADR-0075: `REQUEST_URI` is percent-decoded once, like `REQUEST_FILENAME`

- **Status:** proposed
- **Date:** 2026-12-23 (expected; update before merge)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1915](https://github.com/corazawaf/coraza/pull/1915)
- **Issue(s):** No linked issue
- **Deciders:** @M4tteoP
- **Category:** Parity (SecLang specification)

## Context and Problem

The URI variables are filled in `Transaction.ProcessURI`
(`internal/corazawaf/transaction.go`). Up to v3.8.2 they did not agree on
decoding:

| Variable | Value for `/a%2Fb/f%41.php?q=%41` |
|---|---|
| `REQUEST_URI` | `/a%2Fb/f%41.php?q=%41` (as sent) |
| `REQUEST_FILENAME` | `/a/b/fA.php` (decoded by Go's `url.URL.Path`) |
| `REQUEST_BASENAME` | `fA.php` (decoded) |
| `REQUEST_URI_RAW`, `QUERY_STRING` | as sent |

Before [#1903](https://github.com/corazawaf/coraza/pull/1903), `REQUEST_URI` came
from `url.URL.String()`. That returned the target as sent in the common case, but
re-encoded the whole path when one byte in it needed escaping (`/a%2Fb/^` became
`/a/b/%5E`), so the encoding of one byte changed how the rest of the path read.
#1903 kept the target as sent. Since e3a1ee58, scheme and host of an absolute-form
target are also removed. After both, `REQUEST_URI` and `REQUEST_URI_RAW` differ
only by scheme, host and a raw `#`.

The engines Coraza follows differ:

- ModSecurity v2 (`apache2/re_variables.c`, `var_request_uri_generate`) builds
  `REQUEST_URI` from Apache's `r->parsed_uri.path` and `.query`. In phase 1 the
  path is as sent. httpd later normalizes and decodes `r->parsed_uri.path` in place
  (`server/request.c`, `ap_process_request_internal`), and v2 builds the variable
  again on every read, so from phase 2 on the path part is decoded and the query
  is not.
- libmodsecurity v3 (`src/transaction.cc`, `Transaction::processURI`) decodes the
  target with `utils::uri_decode` (`src/utils/decode.cc`) before phase 1 and builds
  `REQUEST_URI`, `REQUEST_FILENAME` and `REQUEST_BASENAME` from the result.
  `uri_decode` replaces `%` and two hexadecimal digits by that byte, keeps every
  other byte, `+` included, and runs once.
- The SecLang specification
  ([seclang-spec ADR-0038](https://github.com/seclang-org/seclang-spec/blob/main/adr/0038-uri-variables-percent-decoded.md),
  `spec/05-variables.md#request_uri`, ADR-0038 still `proposed`) adopts v3's behaviour, following the
  decision of the SecLang round table (ModSecurity, Coraza, CRS and CloudLinux
  maintainers) in April 2024: `REQUEST_URI` is decoded implicitly from phase 1,
  and ModSecurity v2 takes the breaking change. Its `compat/known-gaps.md` lists
  Coraza's `REQUEST_URI` as a gap.

## Decision Drivers

- **One meaning per variable.** `REQUEST_URI` is the decoded target, what the
  backend resolves. `REQUEST_URI_RAW` is the target as sent. Today they are nearly
  the same value, and neither has a purpose the other lacks.
- **Consistency between the URI variables.** `REQUEST_FILENAME` and
  `REQUEST_BASENAME` are already decoded. A rule author should not have to know
  that `/a%2Fb` reads `/a/b` in one variable and `/a%2Fb` in the other.
- **Independence from the encoding.** A path sent as `\` or as `%5C`, as `..` or as
  `%2e%2e`, reaches the rule as the same value. Encoding a byte once can no longer
  move a request past a rule written for the decoded text, and one odd byte no
  longer changes how the rest of the target reads. Double encoding still reaches the
  rule encoded once, by design: it stays visible in `REQUEST_URI_RAW`.
- **Correct decoding without a transformation.** The alternative, `t:urlDecode` or
  `t:urlDecodeUni` on every rule, also turns `+` into a space, which is wrong for a
  path, and lets each rule pick its own decoding.
- **Parity with libmodsecurity v3 and the SecLang specification**, as the round
  table decided. The decoded value is set before phase 1 and is the same in every
  phase.
- **Low impact.** Three OWASP CRS rules read `REQUEST_URI` (920260, 920460,
  920540); only 920460 loses a match, for a path such as `/a/%5C\q` (see
  Consequences), and the CRS regression suite passes. `REQUEST_FILENAME` and
  `REQUEST_BASENAME`, which CRS uses far more, keep their value for every target Go
  can parse.

## Considered Options

- **Keep `REQUEST_URI` as sent** (v2 in phase 1, #1903). Lossless, and a rule can
  add a transformation. Leaves the URI variables inconsistent and every rule
  responsible for decoding, against the SecLang specification.
- **Decode once, `%XX` only, from the target as sent (chosen).**
- **Decode `+` as a space as well**, as form decoding does. Rejected: `+` is a space
  only in `application/x-www-form-urlencoded` data, which is how `ARGS` are already
  decoded; in a path it is a literal `+`.
- **Decode until nothing changes.** Rejected: double encoding is itself a signal,
  and decoding it away would hide it from rules on `REQUEST_URI`.
- **Add `REQUEST_FILENAME_RAW` and `REQUEST_BASENAME_RAW` in the same change**
  (seclang-spec ADR-0038, decision 4). Left for a separate change: they are new
  variables, and `REQUEST_URI_RAW` already holds the path as sent.

## Decision Outcome

Chosen: **decode once, `%XX` only**.

1. `urlutil.PercentDecode` (`internal/url/url.go`) replaces every `%` followed by
   two hexadecimal digits with the byte they encode (RFC 3986, section 2.1), in one
   pass. `+`, a `%` not followed by two hexadecimal digits and `%u` sequences are
   kept. It shares its loop with the query decoder, which differs only in `+`.
2. `REQUEST_URI` is the target without scheme and authority, with a raw `#` removed
   from the path, then decoded. Removing scheme and host first means an encoded
   `%2F%2F` is never read as the `//` that starts a host. The scheme is removed from
   every target that starts with one, so `REQUEST_URI` is always `REQUEST_FILENAME`
   followed by the query: `http:/admin`, which Go's `net/http` accepts and routes by
   its path, gives `/admin`; `http:?q` gives `/?q`; a `scheme:rest` gives the decoded
   `rest`. Until now only `scheme://` was cut. A CONNECT target that does not start
   with `/` but has a path or query is read as Go's `net/http` reads it, as
   `http://` followed by the target (`urlutil.ConnectTarget`), so `host:443/p` gives
   `/p` in both variables. A bare authority-form CONNECT target (`host:port`) is
   kept as sent: it has no path or query, and `URI_PARSE_ERROR` is set when Go's
   `net/http` would reject it or it names no host (`""`, `:`, `@`), which Go accepts.
   The authority ends at `/` or `?` (RFC 3986).

   A raw `#` is not valid in a request target, and the specification does not
   define it. Coraza removes it and the rest of the path but keeps the whole query
   (`/a#b?c=1` gives `/a?c=1`, `/a?b#c` gives `/a?b#c`) and sets
   `URI_PARSE_ERROR`; libmodsecurity v3 cuts at the first `#` (`/a`, `/a?b`). This
   predates this change and is kept on purpose: nothing in the query is hidden from
   rules.
3. `REQUEST_FILENAME` is the path before the first raw `?`, decoded the same way.
   For an origin- or absolute-form target Go parses, this is the value
   `url.URL.Path` already gave. Two branches of `ProcessURI` change: a target Go
   rejects (an invalid escape, a control byte) used to keep its path as sent, and a
   `scheme:rest` target with an invalid escape used `url.PathUnescape`, which
   decodes nothing when one escape is invalid. Both now use the same decoder.
4. `REQUEST_URI_RAW` and `QUERY_STRING` stay as sent.
5. `@restpath` on `REQUEST_URI` or `REQUEST_FILENAME` takes the segments from the
   target as sent when the rule sees the variable untransformed, as it already did
   for `REQUEST_FILENAME`. Otherwise an encoded `/` or `?` in a placeholder, which a
   router keeps whole, would end it, and `@restpath` would decode `REQUEST_URI` a
   second time. `OriginFormTarget` moved from `internal/corazawaf` to
   `internal/url` (and changed as decision 2 says), and `StripRawFragment` was extracted there from
   `ProcessURI`, so `ProcessURI` and the operator cut the target the same way.
   `t:lowercase`, the usual transformation, is applied to the target as sent too.
   When another transformation changes the value, the operator cannot map it back
   to the target as sent: it matches the decoded value, where an encoded `/` or `?`
   ends the placeholder. The operator's documentation says so and points such rules
   at `REQUEST_URI_RAW`, which `@restpath` decodes itself (a CONNECT target there
   still starts with its `host:port`). A transformation there that decodes, such as
   `t:urlDecode`, turns `%2F` into `/` before the operator runs, so the placeholder
   ends there too.
6. The audit log records the target as sent (`REQUEST_URI_RAW`), as libmodsecurity
   v3 records its raw `m_uri` (`Transaction::toOldAuditLogFormat`,
   `Transaction::toJSON`). A decoded space or control byte would make the request
   line of the native format ambiguous and loses what was sent. The error log's
   `[uri ...]` and `MatchedRule.URI()` keep `REQUEST_URI`, now decoded.

`PercentDecode` returns its input without allocating when it has no `%`, so a
target without escapes costs one byte scan.

## Technical Discussion

On `@restpath` with a transformation on `REQUEST_URI`, which shaped decision 5:

> Important: with a transformation that changes the value, `@restpath` on `REQUEST_URI` now cuts a placeholder at an encoded `/` or `?`. Before this PR the same rule kept the whole segment.
>
> The trigger is common. With `t:lowercase`, one upper-case letter anywhere in the target makes `PercentDecode(raw) != value`. The rule then falls through to this line and matches the already-decoded value with `o.re` (`[^?/]+`). For `/users/X%3Fsuffix` the placeholder is `x`, while a router gets the id `X?suffix`. Before this change the transformed raw value went through `canonicalPath`, which keeps `%3F`/`%2F`, so `ARGS_PATH:id` held the whole segment.
>
> […] For other transformations, consider warning at rule load when `@restpath` on `REQUEST_URI` has transformations, rather than relying on the doc comment alone.
> — @fzipi ([comment](https://github.com/corazawaf/coraza/pull/1915#discussion_r4971183979))

> Good catch, confirmed. On main `REQUEST_URI` was the raw target, so `t:lowercase` + `@restpath` still went through `canonicalPath`. Fixed in 4bbe1960: when the value is the decoded target lowercased as `t:lowercase` does it, `@restpath` matches the raw target lowercased the same way, leaving the kept `%2F`/`%3F`/`%25` alone. `/users/X%3Fsuffix` now gives `x?suffix`; the new profile case fails without the fix. […]
>
> Other transformations still fall back to the decoded value, as the doc comment and ADR say. I'd keep a load-time warning for a follow-up if you want it.
> — @M4tteoP ([comment](https://github.com/corazawaf/coraza/pull/1915#discussion_r4978867218))

The load-time warning for other transformations is tracked in [#1926](https://github.com/corazawaf/coraza/issues/1926).

## Participants

- @M4tteoP — author
- @fzipi — review

## Consequences

- **Positive:** the three URI variables agree; `REQUEST_URI_RAW` shows the target
  as sent, apart from the `REQUEST_LINE` that contains it; a rule on `REQUEST_URI` sees encoded and literal spellings
  alike; Coraza matches libmodsecurity v3 and the Core behaviour of the SecLang
  specification for these variables.
- **Negative / follow-up:**
  - A rule that matches encoded text in `REQUEST_URI`, for example
    `@contains %2e%2e`, no longer matches. Move it to `REQUEST_URI_RAW`.
  - A rule that applies `t:urlDecode` or `t:urlDecodeUni` to `REQUEST_URI` now
    decodes twice: `%2527` reaches the operator as `'`. Drop the transformation,
    or apply it to `REQUEST_URI_RAW` when the rule needs what `REQUEST_URI` does not
    decode: `%uXXXX` escapes (`t:urlDecodeUni`) or `+` as a space. `REQUEST_URI_RAW`
    keeps the scheme and host of an absolute-form target, so a rule anchored at `/`
    does not match that target there.
  - Decoding can produce any byte, including NUL, `/`, `?` and `#`. A rule that
    relies on the request's own delimiters in `REQUEST_URI`, for example
    `^/admin(?:\?|$)`, sees `/admin%3Fx` as `/admin?x`. Such rules read
    `REQUEST_URI_RAW` or `QUERY_STRING`. The same holds for `@validateUrlEncoding`
    on `REQUEST_URI`, which now sees a valid `%25zz` as `%zz`.
  - OWASP CRS sees encoded spellings it missed: 920260 now also matches `%25uff41`,
    and 920540 matches a backslash escape sent as `%5Cu0041` in the path. 920460
    stops matching a path such as `/a/%5C\q`, which now reads `\\q`, an escaped
    backslash. A request whose escape now matches in both `REQUEST_URI` and `ARGS`
    scores the rule once per variable.
  - `@restpath` with a transformation other than `t:lowercase` on `REQUEST_URI`
    ends a placeholder at an encoded `/` or `?` (decision 5), where it kept the
    escape before.
  - A CONNECT target with a path (`host:443/p`) gives `/p` in `REQUEST_URI` and
    `REQUEST_FILENAME`, where it gave the target as sent and an empty filename. A
    bare `host:port` is checked as Go checks it, so `127.0.0.1:443` no longer sets
    `URI_PARSE_ERROR`; a target that names no host still sets it. The HTTP middleware passes a CONNECT target to `ProcessURI` as
    received, not as `//host:443`, which changes `REQUEST_URI_RAW` and `REQUEST_LINE`
    too; CRS 920100 now flags a CONNECT without a port, as on Apache.
  - The audit log shows scheme and host for an absolute-form target, which
    `REQUEST_URI` no longer holds.
  - `REQUEST_URI` of a target with a scheme but no `//` and host (`http:/admin`,
    `http:?q`, `x:rest`) no longer starts with the scheme. A rule anchored at `/` now matches `http:/admin`, as it already did on
    `REQUEST_FILENAME`.
  - A rule that uses the query part of `REQUEST_URI` to decide an exclusion or an
    allow, for example `ctl:ruleRemoveTargetById` when `REQUEST_URI` contains
    `&action=heartbeat`, can be satisfied by an encoded `%26action%3Dheartbeat`
    inside another parameter. Key such decisions on `ARGS_GET`, `QUERY_STRING` or
    `REQUEST_FILENAME`.
  - Still to do for the specification: the Extended `REQUEST_FILENAME_RAW` and
    `REQUEST_BASENAME_RAW` (seclang-spec ADR-0038), `ENGINE_FLAGS:uri_decoding`
    (seclang-spec ADR-0039, proposed), and `REQUEST_BASENAME` of a path ending in `/`,
    which is the whole path instead of empty (a gap that predates this change).
  - In seclang-spec, the Coraza row for `request-uri-decoded.yaml` in
    `compat/known-gaps.md` and the Coraza divergence notes under `REQUEST_URI` and
    `REQUEST_FILENAME` become obsolete.

## References

- PR: https://github.com/corazawaf/coraza/pull/1915
- [#1903](https://github.com/corazawaf/coraza/pull/1903): `REQUEST_URI` kept as received
- seclang-spec ADR-0038: https://github.com/seclang-org/seclang-spec/blob/main/adr/0038-uri-variables-percent-decoded.md
- seclang-spec `spec/05-variables.md#request_uri`
- ModSecurity v2 `apache2/re_variables.c`, libmodsecurity v3 `src/transaction.cc` and `src/utils/decode.cc`
- RFC 3986, section 2.1: https://www.rfc-editor.org/rfc/rfc3986#section-2.1
