# ADR-0073: `SecJsonArgumentsLimit` directive

- **Status:** proposed
- **Date:** 2026-12-14 (expected)
- **Version:** unreleased (post-v3.8.1)
- **PR:** [#NNNN](https://github.com/corazawaf/coraza/pull/NNNN)
- **Issue(s):** [#1895](https://github.com/corazawaf/coraza/issues/1895)
- **Deciders:** @GeunYeongii
- **Category:** Feature

## Context and Problem

The JSON body processor flattens every leaf of a body into `ARGS_POST` (or
`RESPONSE_ARGS`) and counts each leaf against `SecArgumentsLimit` (ADR-0002).
A single valid JSON document with many leaves, such as a Matrix sliding-sync
request covering every joined room, therefore sets `ARGUMENTS_LIMIT_REACHED`
the same way a flood of query or form arguments does, and the integration
rejects it. The only remedy was to raise `SecArgumentsLimit` for every source,
which also raises the bound on query and form arguments.

## Decision Drivers

- Let deployments accept large legitimate JSON documents without loosening the
  limit on query and form arguments.
- Keep the existing semantics of `SecArgumentsLimit` and the behaviour of every
  existing configuration.
- Keep JSON flattening bounded (GHSA-3ww9-vw83-9w5x): a separate limit must
  still drop values and set `ARGUMENTS_LIMIT_REACHED`.

## Considered Options

- Count only the top-level members of a JSON body against `SecArgumentsLimit`.
- Stop setting `ARGUMENTS_LIMIT_REACHED` when JSON leaves are truncated.
- A separate directive for the values flattened from a JSON body, falling back to
  `SecArgumentsLimit` when unset.

## Decision Outcome

Chosen: **a separate `SecJsonArgumentsLimit` directive**. When it is set, the
JSON body processor uses it instead of `SecArgumentsLimit` for both request and
response bodies; when it is not, JSON bodies keep following `SecArgumentsLimit`,
so existing configurations behave exactly as before. Values beyond the limit are
dropped and `ARGUMENTS_LIMIT_REACHED` is set, as with `SecArgumentsLimit`, so
rules 200004 and 200005 of `coraza.conf-recommended` keep enforcing it. The value
reaches body processors as `BodyProcessorOptions.JsonArgumentLimit`, and the
built-in JSON processor resolves the fallback itself, so a caller that only sets
`ArgumentLimit` keeps the previous behaviour.

The name follows `SecArgumentsLimit` rather than `SecJsonLeafLimit`, suggested on
the issue, because it replaces that limit for JSON bodies and bounds the same
entries: leaves and array-length entries each get their own cap of this value,
exactly as `SecArgumentsLimit` does for JSON today (#1729), so it bounds more than
leaves.

## Technical Discussion

> "Changing the current behavior to count only top-level JSON members would silently change the established semantics of `SecArgumentsLimit` and could weaken existing protections. A separate directive preserves backward compatibility and allows deployments with legitimate large JSON documents to raise only the JSON-specific limit.
> […]
> The exact directive name can be decided separately; something explicit such as `SecJsonLeafLimit` would make the semantics clear."
> — @Tealk ([comment](https://github.com/corazawaf/coraza/issues/1895#issuecomment-7675932268))

## Participants

- @GeunYeongii — author
- @Tealk — issue thread

## Consequences

- **Positive:** a deployment can raise the bound on JSON documents alone; query,
  path and form arguments keep their own limit. Configurations that do not use
  the directive are unchanged.
- **Negative / follow-up:** a high `SecJsonArgumentsLimit` keeps more flattened
  values in memory per request. The byte budget on the flattened form
  (`flattenBytesFactor`) still bounds it, independent of either limit.

## References

- Issue: https://github.com/corazawaf/coraza/issues/1895
- Related ADRs: ADR-0002 (`SecArgumentsLimit` directive), ADR-0030 (`SecRequestBodyJsonDepthLimit` directive)
