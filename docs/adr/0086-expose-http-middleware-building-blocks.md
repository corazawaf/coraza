# ADR-0086: Expose HTTP middleware building blocks

- **Status:** proposed
- **Date:** 2027-01-02
- **Version:** unreleased (post-v3.9.0)
- **PR:** pending submission
- **Issue(s):** [#886](https://github.com/corazawaf/coraza/issues/886)
- **Deciders:** @fzipi, @zkldwxz
- **Category:** Feature

## Context and Problem

The `http` package previously exported only `WrapHandler(waf, http.Handler)`. Frameworks that do not compose middleware directly around `http.Handler` (such as Gin and Echo) could not reuse Coraza's request processing, interruption status mapping, and response interception without duplicating body replay and interruption handling.

## Decision Drivers

- Allow thin framework adapters for Gin, Echo, and similar frameworks without duplicating `rwInterceptor` or request-body replay logic.
- Avoid adding third-party web framework dependencies (Gin, Echo, Fiber, fasthttp) to the core module.
- Preserve existing `WrapHandler` and `rwInterceptor` behavior with no breaking API changes.
- Prevent callers from passing mismatched transactions or requests to the response finalizer.

## Considered Options

- Export the existing `http` helpers directly: `ProcessRequest`, `ObtainStatusCodeFromInterruptionOrDefault`, and a thin `WrapResponseWriter` wrapper returning a bound `func() error` finalizer.
- Introduce a new framework-neutral `Request` interface or framework-specific adapter subpackages.
- Place the exports under `experimental/http`, which would require duplicating private `rwInterceptor` logic to avoid circular/unexported access.

## Decision Outcome

Chosen: **Export `ProcessRequest`, `ObtainStatusCodeFromInterruptionOrDefault`, and `WrapResponseWriter` in the `http` package**, because Gin and Echo already expose `*http.Request` and `http.ResponseWriter`, `types.Transaction` is already framework-neutral for Fiber/fasthttp callers, and delegating `WrapResponseWriter` to the private `wrap` helper avoids duplicating interceptor logic while binding the finalizer to the captured transaction and request.

## Technical Discussion

> "Triage: keep, retitled. The `http` package still exports only `WrapHandler(waf, http.Handler)`. The proposal from this thread stands: export the request/response plumbing (something like `Handle(waf, w, r, next)` plus the response interceptor) so Gin, Echo and Fiber middlewares can be thin adapters instead of reimplementing body streaming and interruption handling. Help wanted."
> — @fzipi ([comment](https://github.com/corazawaf/coraza/issues/886#issuecomment-6098878867))

> "[…] It could be reasonable to expose that for processing a request, however the bigger challenge is processing a response, in that middleware we also wrap the response writer to be able to process it, which is significantly more complex […]"
> — @anuraaga ([comment](https://github.com/corazawaf/coraza/issues/886#issuecomment-1760568547))

## Participants

- @Lexterl33t — issue reporter
- @anuraaga — initial design discussion
- @fzipi — triage and proposal summary
- @zkldwxz — implementation

## Consequences

- **Positive:** Non-`net/http` Go frameworks can reuse Coraza's exact request parsing, body replay, interruption status mapping (with nil-safe fallback to `defaultStatusCode`), and response interception logic with zero new dependencies.
- **Negative / follow-up:** Callers using the building blocks directly must manage `types.Transaction` lifecycle (`IsRuleEngineOff`, `ProcessLogging`, `Close`), close the original `req.Body`, and adapt `http.ResponseWriter` for non-standard writer interfaces such as `gin.ResponseWriter`.

## References

- Issue: https://github.com/corazawaf/coraza/issues/886
- Related ADRs: ADR-0036
