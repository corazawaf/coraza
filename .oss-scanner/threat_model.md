# Threat model (scanner notes)

This file is read by Anthropic's OSS Scanner before it analyses Coraza. It holds only
what is specific to the scanner image: where to look and how to run things.

The threat model itself is [`THREAT_MODEL.md`](../THREAT_MODEL.md): what is trusted,
what the attacker controls, which findings are vulnerabilities, bugs or out of scope, and
how CVSS is scored (rules 1 to 6, metric rules M1 to M9). Reporting, credit and release
are in [`SECURITY.md`](../SECURITY.md). Testing rules are in [`AGENTS.md`](../AGENTS.md).
Read those first. Where this file and `THREAT_MODEL.md` disagree, `THREAT_MODEL.md` wins.

## Components that matter most / least

Most, in this order:

1. `internal/corazawaf/`: `Transaction`, `Rule.Evaluate`/`doEvaluate`, `RuleGroup.Eval`,
   variable extraction, the transformation cache, interruption handling, the body
   buffers and their limits. One `WAF` is shared by many concurrent transactions; anything
   written into shared rule or WAF state from a transaction is a bug.
2. `internal/bodyprocessors/`: urlencoded, JSON, XML, multipart, raw. Parser disagreements
   with real backends (PHP, Go `net/http`, Python, Java servlet containers) are the classic
   WAF bypass. Every processor must honour `SecArgumentsLimit`, `SecRequestBodyLimit`,
   `SecRequestBodyJsonDepthLimit` and the in-memory/temp-file limits.
3. `internal/transformations/` and `internal/operators/`: each transformation must be a
   total function of its input; each operator must be bounded in time and memory for any
   input (watch regexes we compile from rule arguments: `@rx` uses Go's RE2 so ReDoS from
   the pattern itself is not a concern, but custom scanning loops are).
4. `internal/collections/` and `internal/variables/`: key lookup semantics (case folding,
   regex keys, exceptions `!ARGS:foo`), counts, concat views over several maps.
5. `internal/seclang/`: the parser. Config is trusted, but silent misparses are in scope.
6. `internal/auditlog/`: attacker bytes reach log files and remote sinks; CR/LF and
   format injection are in scope (we have fixed several).
7. `internal/url/`, `internal/cookies/`, `internal/strings/`, `internal/io/`,
   `internal/memoize/`: small, hot, and full of edge cases.
8. `http/`: middleware, interceptor, body streaming, websocket handling.

Less: `debuglog/`, `experimental/` (plugin registries; the plugin *interfaces* matter, the
registration code does not), `internal/sync/` (TinyGo shims), `examples/`, `testing/` (the
harness itself), `magefile.go`, `docs/`.

Out of scope: the OWASP CRS's own detection logic (report to
github.com/coreruleset/coreruleset), libinjection's own false negatives in
`@detectSQLi`/`@detectXSS` (we vendor `libinjection-go`), `testing/modsecurity/` (a
comparison suite against the C library, not built in this image), TinyGo-only code paths
(TinyGo is not installed in this image).

## How to exercise it

- `go test ./...` runs the engine's own tests and `examples/http-server`; in this image it
  does not cover `testing/modsecurity` (needs the libmodsecurity C library, not built) or
  the TinyGo build (`internal/sync/pool_tinygo.go` and friends; TinyGo is not installed).
  `go run mage.go test` runs CI's build-tag matrix (`coraza.no_memoize`,
  `coraza.rule.multiphase_evaluation`, `coraza.rule.no_regex_multiline`,
  `coraza.rule.case_sensitive_args_keys`, ...). Test binaries for every tag are already
  compiled into the build cache, so the matrix runs offline.
- The clearest way to state "these rules + this request should/should not match" is a
  declarative profile: see `testing/engine/*.go` and the `Testing` section of `AGENTS.md`.
  A reproducer in that form, or a small `_test.go` using `coraza.NewWAF(...)` and
  `tx.Process*`, is what we need in a report; `SECURITY.md` says reports without a
  reproducer are closed.
- `testing/coreruleset/` runs the full OWASP CRS v4 regression corpus through Coraza with
  go-ftw (`cd testing/coreruleset && go test ./...`, ~15 s). It is the ground truth for
  "does this change break detection": a proposed patch that touches body processors,
  transformations, collections or rule evaluation must pass it, under the default tags and
  under `-tags=coraza.rule.multiphase_evaluation`.
- Running as root, two tests fail by construction: `TestConcurrentWriterFailsOnInit` and
  `TestSerialWriterFailsOnInitForUnexistingFile` expect opening `/unexisting.log` to be
  denied. That is the container, not a bug; everything else passes.
- `build/http-server` is `examples/http-server` built against the engine; it loads
  `coraza.conf-recommended` and serves a WAF-protected endpoint for end-to-end probing.
- `coraza.conf-recommended` is the configuration we expect in production, including the
  limits and the backstop rules (`200002`-`200005`). Score against it, not against a bare
  `SecRuleEngine On`.

## What a good report and patch look like

- A reproducer we can run: a `_test.go` or a profile in `testing/engine/`, with the rules,
  the request, what happened and what should have happened. Include the output of the
  unpatched code. A reproducer that uses the OWASP CRS is rerun as `THREAT_MODEL.md`
  describes.
- The classification (rule of `THREAT_MODEL.md` that decides it) and the CVSS vector,
  scored with its metric rules, with the preconditions spelled out.
- A patch that follows `AGENTS.md`: the fix in the shared function all callers route
  through, one regression case in the test home that owns the behaviour (a profile for
  rule semantics, a table row for a pure function), no new test files, no new `unsafe`, no
  CGO, TinyGo-compatible, passing `go run mage.go check` and the CRS suite.
- We fix on private advisory forks and publish through GitHub Security Advisories.
  Credit and AI disclosure follow `SECURITY.md`.
