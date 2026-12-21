# ADR-0080: A multipart part named only by `filename*` is a field and a strict error

- **Status:** proposed
- **Date:** 2026-12-18 (expected; update before merge)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1](https://github.com/corazawaf/coraza-ghsa-q5vr-wvcf-w8cg/pull/1) (private advisory fork; update to the public PR once GHSA-q5vr-wvcf-w8cg is published)
- **Issue(s):** No linked issue (security advisory GHSA-q5vr-wvcf-w8cg)
- **Deciders:** @fzipi
- **Category:** Parity (ModSecurity parity + security fix)

## Context and Problem

ADR-0057 made a part that carries `filename*` and no plain `filename` a file
upload, so its content went to `FILES` and never to `ARGS_POST`. PHP and
python-multipart ignore `filename*` and hand that part to the application as a
form field, so the content reached the application without passing any `ARGS`
rule. Coraza already copied the content into `ARGS_POST` when Go's reader would
also see a field (a charset other than `utf-8` or `us-ascii`, or a bad escape),
but not for a well-formed `utf-8` or `us-ascii` value, which is the advisory's
proof of concept.

The seclang-spec working group decided the same question for every engine
(seclang-spec S001, decisions 1 and 3): a part is a file if and only if its
`Content-Disposition` has a non-empty `filename` parameter, and a `filename*`
without one MUST set `MULTIPART_STRICT_ERROR`. libmodsecurity v3's fix for the
same bug follows that decision.

## Decision Drivers

- The content of a part that some backends read as a field must reach `ARGS`
  rules.
- One reading per part: the engine should not file the same body twice.
- Parity with ModSecurity and with the seclang-spec multipart decision.
- No extra memory: copying an upload body into `ARGS_POST` holds it in memory
  next to the temporary file.

## Considered Options

- Keep the part a file and also copy its content into `ARGS_POST`, for every
  charset (the advisory's additive option, and how Coraza already handled the
  charsets Go does not decode).
- Make the part a field and set `MULTIPART_STRICT_ERROR` (seclang-spec S001).
- Keep the part a file and only set `MULTIPART_STRICT_ERROR`: the recommended
  configuration denies it, but a deployment running rule 200003 in
  detection-only mode would still let the content through uninspected.
- Make the part a field and also add its `filename*` name to `FILES` and
  `FILES_NAMES`, for backends that read a file. Rejected: S001 decision 1 allows
  no other signal than a non-empty `filename` to make a file, and with no
  temporary file `FILES_SIZES`, `FILES_TMPNAMES` and `@inspectFile` would still
  miss it.

## Decision Outcome

Chosen: **the part is a field and sets `MULTIPART_STRICT_ERROR`**. A part with
`filename*`, or an RFC 2231 continuation of it, and no non-empty plain
`filename` is no longer a file: its content goes to `ARGS_POST` like any field,
counted toward `SecArgumentsLimit`, and it is not in `FILES`, `FILES_NAMES`,
`FILES_SIZES` or `FILES_TMPNAMES`. Its `filename*` value is still in
`MULTIPART_FILENAME`, with its charset and language. The part sets `malformed`,
so `MULTIPART_STRICT_ERROR` is raised and rule 200003 of the recommended
configuration denies the request. The additive option was rejected for the same
reason S001 rejects it: once the part is not a file, the second copy only holds
an upload body in memory.

This supersedes the ADR-0057 decision driver that "a part carrying only
`filename*` must still be routed and counted as a file upload". The rest of
ADR-0057 stands.

The copy into `ARGS_POST` that stays, for an empty decoded `filename*` next to a
plain `filename`, now counts toward `SecArgumentsLimit` like a field.

## Technical Discussion

No substantive technical discussion recorded. The decision follows seclang-spec
S001, decided by the seclang-spec working group on 2026-11-27.

## Participants

- @fzipi — author

## Consequences

- **Positive:** the content of a `filename*`-only part is inspected by `ARGS`
  rules for every charset, and a request carrying such a part is denied by the
  recommended configuration. Coraza, libmodsecurity v3 and the seclang-spec agree
  on what a file part is.
- **Negative:** a client that names an upload only through `filename*` is now
  denied under the recommended configuration. Browsers always send a plain
  `filename`; .NET and urllib3 send both. A part with `filename=""` and a
  `filename*` (empty plain value) is a field too. `FILES` rules no longer see
  such a part's name; `MULTIPART_FILENAME` still has it.
- **Negative:** Go `mime/multipart` and Werkzeug honour `filename*` and store
  such a part as an upload. In front of those backends, `FILES` rules (CRS
  933110, for example) and `@inspectFile` no longer see it, and only rule 200003
  denying on `MULTIPART_STRICT_ERROR` stops it. A deployment that runs 200003 in
  detection-only mode, or loads CRS without the recommended configuration, loses
  that upload's `FILES` inspection.
- **Positive:** an empty decoded `filename*` next to a non-empty plain
  `filename` raises the strict error too, whatever the charset (S001 decision
  3); the part stays a file. So does a decoded `filename*` byte that its
  charset label does not allow (0x80 and above under `us-ascii`, 0x80-0x9F
  under `iso-8859-1`).
- **Follow-up:** S001 also asks for the strict error on control bytes in either
  file name, and for a `filename` / `filename*` mismatch flag. Those are
  separate changes.

## References

- Advisory: GHSA-q5vr-wvcf-w8cg
- seclang-spec S001, "A multipart body has one parse; ambiguity is flagged"
  (decisions 1 and 3)
- Related ADRs: ADR-0017 (`MULTIPART_STRICT_ERROR`), ADR-0057 (`filename*`
  precedence)
