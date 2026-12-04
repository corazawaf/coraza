# ADR-0072: `SecTmpSaveUploadedFiles` directive

- **Status:** proposed
- **Date:** 2026-12-04
- **Version:** unreleased
- **PR:** [#1891](https://github.com/corazawaf/coraza/pull/1891)
- **Issue(s):** [#1439](https://github.com/corazawaf/coraza/issues/1439)
- **Deciders:** @jcchavezs, @fzipi, @jha-pravin
- **Category:** Parity (ModSecurity parity)

## Context and Problem

Previously, Coraza had no `SecTmpSaveUploadedFiles` directive. Whenever
filesystem access was available (`environment.HasAccessToFS`), the multipart
body processor unconditionally created a temporary file via `os.CreateTemp`
for every uploaded file part and recorded its path in `FILES_TMPNAMES`.

This caused two issues:

1. **Performance and unnecessary disk I/O:** Applications that handle
   `multipart/form-data` file uploads without needing `@inspectFile` or
   forensic file retention still paid the disk write cost for every file part.
2. **ModSecurity parity:** In ModSecurity, `SecTmpSaveUploadedFiles` controls
   whether uploaded multipart files are saved to temporary files on disk, and
   its default is `Off`. `FILES_TMPNAMES` is only populated when
   `SecTmpSaveUploadedFiles On` or `SecUploadKeepFiles` (`On` or `RelevantOnly`)
   is configured.

## Decision Drivers

- ModSecurity parity (`SecTmpSaveUploadedFiles On|Off`, defaulting to `Off`).
- Avoid separate temp-file disk writes for extracted multipart file parts
  unless temp file storage or file retention is explicitly enabled. (Note: the
  request-body buffer itself may still spill to disk when exceeding
  `SecRequestBodyInMemoryLimit`, which is 131072 bytes in
  `coraza.conf-recommended`.)
- Respect the interplay with `SecUploadKeepFiles` (ADR-0046): keeping files
  (`On` or `RelevantOnly`) requires writing temporary files even if
  `SecTmpSaveUploadedFiles` is `Off`, whereas `SecTmpSaveUploadedFiles On`
  allows inspecting `FILES_TMPNAMES` via `@inspectFile` while still deleting
  temporary files on `Transaction.Close()` when `SecUploadKeepFiles` is `Off`.
- Preserve TinyGo / `no_fs_access` safety using `environment.HasAccessToFS`.

## Considered Options

- Gate multipart temp file creation solely on `SecTmpSaveUploadedFiles On`.
- Gate multipart temp file creation on
  `SecTmpSaveUploadedFiles On || SecUploadKeepFiles != Off`, matching ModSecurity
  and ADR-0046 semantics.

## Decision Outcome

Chosen: **implement `SecTmpSaveUploadedFiles On|Off` defaulting to `Off`, and
write multipart temporary files when `environment.HasAccessToFS` is true and
either `SecTmpSaveUploadedFiles On` or `SecUploadKeepFiles != Off`**.

Specifically:

- `corazawaf.WAF` exposes `TmpSaveUploadedFiles bool` (default `false` / `Off`).
- `plugintypes.BodyProcessorOptions` adds `SaveUploadedFiles bool`.
- `Transaction.ProcessRequestBody` sets `SaveUploadedFiles` to
  `tx.WAF.TmpSaveUploadedFiles || tx.WAF.UploadKeepFiles != types.UploadKeepFilesOff`,
  and uses `tx.WAF.UploadDir` (falling back to `tx.WAF.TmpDir` if empty) as
  `StoragePath`.
- `multipartBodyProcessor.ProcessRequest` only writes temp files and appends to
  `FILES_TMPNAMES` when `environment.HasAccessToFS && options.SaveUploadedFiles`;
  otherwise it streams the part to `io.Discard` while still tracking file sizes,
  names, combined size, and `MULTIPART_*` metadata.
- On builds without filesystem access (`!environment.HasAccessToFS`), enabling
  `SecTmpSaveUploadedFiles On` returns an error at directive parse time and in
  `WAF.Validate()`.

## Technical Discussion

> "Triage: confirmed. There is no `SecTmpSaveUploadedFiles` directive and the multipart processor writes every file part to a temp file whenever filesystem access is available, regardless of configuration. ModSecurity's default is Off. The implementation needs to respect the interplay with `SecUploadKeepFiles` (ADR-0046) and `@inspectFile` / `FILES_TMPNAMES`, and being a new directive it needs an ADR."
> — @fzipi ([issue #1439 triage](https://github.com/corazawaf/coraza/issues/1439#issuecomment-6099699590))

> "Nice catch. Do you wanna take a stab on the implementation?"
> — @jcchavezs ([issue #1439 comment](https://github.com/corazawaf/coraza/issues/1439#issuecomment-3686898540))

## Participants

- @arminabf — issue reporter
- @jcchavezs — maintainer review
- @fzipi — triage and design constraints
- @jha-pravin — author

## Consequences

- **Positive:** Eliminates unnecessary per-part temp-file disk writes for
  extracted multipart file parts in default configurations, matches ModSecurity's
  documented behavior, and enables `@inspectFile` workflows without requiring
  `SecUploadKeepFiles On|RelevantOnly` or `SecUploadDir`. Note that
  `SecTmpSaveUploadedFiles Off` does not prevent the request-body buffer from
  spilling to disk if the request body exceeds `SecRequestBodyInMemoryLimit`.
- **Negative / Breaking consideration:** Existing Coraza users who relied on
  `FILES_TMPNAMES` being populated without setting `SecTmpSaveUploadedFiles On`
  or `SecUploadKeepFiles On|RelevantOnly` will need to enable
  `SecTmpSaveUploadedFiles On` in their configuration, matching ModSecurity 2.9+.

## References

- PR: https://github.com/corazawaf/coraza/pull/1891
- Issue: https://github.com/corazawaf/coraza/issues/1439
- ADR-0046 (`SecUploadKeepFiles`): [0046-secuploadkeepfiles-directive.md](0046-secuploadkeepfiles-directive.md)
