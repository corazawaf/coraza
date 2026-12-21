# ADR-0081: Enforce `SecUploadFileLimit` by not storing files past the limit

- **Status:** proposed
- **Date:** 2026-12-21 (expected)
- **Version:** v3.9.0
- **PR:** [#1](https://github.com/corazawaf/coraza-ghsa-jgq8-436j-7rvc/pull/1)
- **Issue(s):** GHSA-jgq8-436j-7rvc, [#1687](https://github.com/corazawaf/coraza/issues/1687)
- **Deciders:** @fzipi, @M4tteoP
- **Category:** Parity (deliberate deviation)

## Context and Problem

GHSA-jgq8-436j-7rvc reported that the multipart body processor ignored
`SecArgumentsLimit`. The fix released in v3.8.2 drops fields past the limit
and sets `ARGUMENTS_LIMIT_REACHED`, but keeps parsing so that `FILES` and the
`MULTIPART_*` variables stay complete. Review showed that only form fields were counted: the same
flood sent with a `filename` on every part got past it. 150,000 one-byte file
parts in a 10.7 MB body took 17.8 s, created 150,000 temp files and set no flag.

`SecUploadFileLimit` existed but was parsed and never enforced, and
`MULTIPART_FILE_LIMIT_EXCEEDED` was declared but never populated (#1687).

## Decision Drivers

- Bound the temp files a single multipart body can cause.
- Keep inspecting the parts after the limit: unlike `SecArgumentsLimit` (rule
  200005), there is no dedicated deny rule for the file limit, so a deployment
  without rule 200003 would otherwise forward them uninspected.
- Behave like the field limit in the same processor, which since v3.8.2 drops
  values past the limit and keeps parsing.
- Raise a flag that the recommended rules already act on.
- Keep the change usable in builds without filesystem access (TinyGo,
  `no_fs_access`), where file parts create no temp files but still cost
  parsing and collection growth.

## Considered Options

- **Stop parsing at the limit.** Count every file part; at the limit set
  `MULTIPART_FILE_LIMIT_EXCEEDED` and `MULTIPART_STRICT_ERROR` and break before
  the next part is read or a temp file created.
- **Stop storing, keep parsing (ModSecurity).** ModSecurity v2
  ([`msc_multipart.c`](https://github.com/owasp-modsecurity/ModSecurity/blob/99b228c87490da6b4ffd7a15e93bfa326b025079/apache2/msc_multipart.c#L580-L588))
  and libmodsecurity
  ([`multipart.cc`](https://github.com/owasp-modsecurity/ModSecurity/blob/84b599623ebea596c72ddda9809298fc601d6f4f/src/request_body_processor/multipart.cc#L602-L616))
  stop writing parts to disk past the limit but keep parsing, and only count
  files they extract. Coraza sends the excess file's bytes to `io.Discard`,
  still lists the file in `FILES`, `FILES_NAMES` and `FILES_SIZES`, and keeps
  going.
- **Leave `SecUploadFileLimit` unenforced** and rely on `SecRequestBodyLimit`.

## Decision Outcome

Chosen: **stop storing, keep parsing**. Fields and file names after the limit
are still inspected, which matters because no recommended rule denies on the file
limit alone, and the field limit already keeps parsing since v3.8.2. The cost of
parsing on is the cost of the field flood v3.8.2 already accepts: 150,000
one-byte file parts in a 9.9 MB body take about 0.4 s and 384 MB of allocations,
and write 100 temp files. Every file part counts, with or without filesystem
access; this differs from ModSecurity, which counts only files it extracts. The
flag also sets `MULTIPART_STRICT_ERROR`, as it does in libmodsecurity
([`multipart.cc`](https://github.com/owasp-modsecurity/ModSecurity/blob/84b599623ebea596c72ddda9809298fc601d6f4f/src/request_body_processor/multipart.cc#L1196-L1204)),
so rule 200003 in `coraza.conf-recommended` rejects the request.

The default is 100 and 0 disables the limit. Negative values are a parse error.

## Technical Discussion

@M4tteoP asked for `SecUploadFileLimit` to be enforced, stopping parsing before
`os.CreateTemp` "as the fields check does", with a default of 100, in a
[review](https://github.com/corazawaf/coraza-ghsa-jgq8-436j-7rvc/pull/1#pullrequestreview-5558021535)
of the field-limit fix. At the time of that review the field check stopped, following an earlier
review comment; the field-limit fix as released in v3.8.2 keeps parsing instead:

> What about breaking out of the loop at the limit instead of parsing on? urlencoded (`ParseQuery`) and JSON (`readJSON`) both stop there and rely on the flag and 200005. Parsing on keeps `FILES`/`MULTIPART_*` complete, but the dropped fields are uninspected anyway. On a 200k-field body (11.5 MB, limit 1000) it also keeps most of the cost:
>
> | | Time | Allocated | `MULTIPART_PART_HEADERS` |
> |---|---|---|---|
> | This PR | 448 ms | 436 MB | 200,000 |
> | `break` | 2.4 ms | 2 MB | 1,001 |
> — @M4tteoP ([comment](https://github.com/corazawaf/coraza-ghsa-jgq8-436j-7rvc/pull/1#discussion_r4302201646))

A first version of this record stopped parsing at the limit. In a later
[review](https://github.com/corazawaf/coraza-ghsa-jgq8-436j-7rvc/pull/1#pullrequestreview-6413488732),
@M4tteoP recommended discarding and continuing instead: with a stop, fields after
the limit go uninspected unless rule 200003 blocks, no dedicated rule denies on
the file limit, and continuing costs what the v3.8.2 field flood already costs.
The decision above follows that review.

## Participants

- @fzipi — author
- @M4tteoP — review

## Consequences

- **Positive:** a multipart body causes at most `SecUploadFileLimit` temp files,
  or twice that when every file part is quoted-printable (the decoded copy is a
  second temp file). Parts past the limit are still inspected.
  `MULTIPART_FILE_LIMIT_EXCEEDED` is populated.
- **Negative / follow-up:** the per-part collections (`MULTIPART_PART_HEADERS`,
  `MULTIPART_NAME`, `FILES`) still grow with every part, for files as for fields;
  bounding them is a separate decision.
- **Negative / follow-up:** with the recommended config, uploads of more than
  100 files are rejected, and configurations that already set
  `SecUploadFileLimit` are enforced for the first time.
- **Negative / follow-up:** `plugintypes.TransactionVariables` gains
  `MultipartFileLimitExceeded()`, which breaks external implementations of that
  interface.

## References

- PR: https://github.com/corazawaf/coraza-ghsa-jgq8-436j-7rvc/pull/1
- Issue: https://github.com/corazawaf/coraza/issues/1687
- Related ADRs: ADR-0002, ADR-0017
