# ADR-0085: Custom SecLang directive registration API

- **Status:** proposed
- **Date:** 2027-01-02
- **Version:** unreleased (post-v3.9.0)
- **PR:** pending (PR not opened yet)
- **Issue(s):** [#864](https://github.com/corazawaf/coraza/issues/864)
- **Deciders:** @fzipi
- **Category:** Feature

## Context and Problem

Plugins can register operators, transformations, actions, body processors and
audit log writers/formatters through `experimental/plugins`, but they cannot
register a SecLang directive. A plugin such as the rate-limit plugin in issue
#864 has to repeat a configuration action on every rule instead of declaring
defaults once in the configuration. Coraza v2 exposed
`seclang.RegisterDirective`, but v3 moved `seclang` under `internal/` and its
`DirectiveOptions` carries the WAF and parser configuration.

Issue triage kept the request for v3 under `experimental/plugins` with one
constraint: a custom directive may only feed configuration into the plugin's
own operators and actions, not touch rule parsing.

## Decision Drivers

- Expose the extension point through `experimental/plugins`, like the other
  plugin registration APIs.
- Do not leak internal WAF, parser or rule types into a public signature, and
  do not let a plugin alter rule compilation.
- Do not let a plugin replace built-in directives or `Include`.
- Return errors instead of panicking, stay TinyGo-compatible, and make the
  registry safe for concurrent lookups and registration.
- Keep per-WAF plugin state out of scope until a separate contract exists.

## Considered Options

- Expose the internal `seclang.DirectiveOptions` and `RegisterDirective`, as v2
  did. This hands plugins the WAF and parser internals and contradicts the
  triage constraint.
- Pass only the raw argument string: `func(arguments string) error`. Minimal,
  but adding fields later would break the callback signature.
- Add `plugintypes.DirectiveOptions` with `Name` and `Arguments` and a
  `plugintypes.Directive` callback, backed by a mutex-guarded registry in
  `internal/seclang` and a public `plugins.RegisterDirective` wrapper. Reject
  invalid names, nil handlers, built-in names and `Include`; overwrite existing
  custom registrations.

## Decision Outcome

Chosen: **the public `DirectiveOptions{Name, Arguments}` callback and
`plugins.RegisterDirective(name, handler) error` wrapper**, because it gives
plugins the configuration hook they need without exposing rule parsing, and
the options struct can grow without breaking callers. `Name` is the normalized
lower-case directive name; `Arguments` is the argument string built-in
directives receive (a single enclosing quote pair removed when present).

The parser keeps `Include` interception and built-in lookup first, then falls
back to the custom registry and wraps handler errors with the existing
`failed to compile the directive %q: %w` format. `RegisterDirective` returns an
error for empty or invalid names, nil handlers, built-in names and `Include`;
registering the same custom name again overwrites the previous handler. The
registry is guarded by a `sync.RWMutex`, and handlers run outside the lock.

The registry and handler state are process-global and shared by every WAF
instance. A directive runs during configuration parsing in file order, so it
must appear before rules whose actions read the state it sets; plugins must
synchronize their own state. This is not a drop-in replacement for the v2
`(*seclang.Parser, *seclang.Directive)` callback.

Follow-up work: parser capabilities (`FromString`, `FromFile`), source-location
fields, and WAF-scoped plugin state readable from `Action.Init`.

## Technical Discussion

> Triage: keep, dropping the `v4` label since this fits under `experimental/plugins` in v3. Constraints from the thread still apply: a custom directive should only feed configuration into the plugin's own operators/actions, not touch rule parsing. Related to the persistent-collections work (#1227), where the rate-limit plugin is one of the consumers.
> — @fzipi ([comment](https://github.com/corazawaf/coraza/issues/864#issuecomment-6090775692))

## Participants

- @fzipi — issue triage and constraints
- @jptosso — issue discussion
- @jcchavezs — issue discussion
- @VermaShivansh — issue discussion

## Consequences

- **Positive:** plugins can declare configuration once with a directive and
  consume it in their own operators or actions; built-in directives and
  `Include` cannot be silently replaced; no internal types enter the public API.
- **Negative / follow-up:** handler state is process-global rather than scoped
  to a WAF, and directives cannot load included files or report source locations
  until the follow-up contracts exist.

## References

- Issue: https://github.com/corazawaf/coraza/issues/864
- Related ADRs: ADR-0011
