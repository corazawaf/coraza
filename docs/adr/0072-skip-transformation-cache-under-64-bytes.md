# ADR-0072: Skip the transformation cache for values under 64 bytes

- **Status:** proposed
- **Date:** 2026-12-01 (expected)
- **Version:** unreleased (post-v3.8.1)
- **PR:** [#1890](https://github.com/corazawaf/coraza/pull/1890)
- **Issue(s):** [#1887](https://github.com/corazawaf/coraza/issues/1887)
- **Deciders:** @hakarrr
- **Category:** Perf

## Context and Problem

The per-phase transformation cache (ADR-0044, keyed by value identity since
ADR-0061) holds every value a phase transforms, however short. Short values —
most JSON fields, IDs and cookie values — make up nearly all of a phase's
entries on a body with many fields. ADR-0071 replaces the map once it passes
8192 entries, so every such request regrows it: in the benchmark reported on
the issue, `main` + ADR-0071 allocated 25% more than `main` and lost 10% of
throughput on the 10 KB bodies in Envoy.

## Decision Drivers

- Short values are cheap to transform, so recomputing them costs little.
- The cache must stay small enough that ADR-0071's bound rarely triggers.
- No new configuration.

## Considered Options

- **A. Cache every value** (status quo).
- **B. Skip the cache for values shorter than 16 bytes.** In the isolated
  length benchmarks on the issue, 16 changes neither time nor allocated bytes
  on the many-values body.
- **C. Skip the cache for values shorter than 64 bytes.** On the same
  benchmarks, 64 gives −3.2% time and −2.3% allocated there.
- **D. Skip the cache for values shorter than 256 bytes.** Matches 64 on that
  body but allocates more on two other shapes (+2.5%, +0.8%).
- **E. Never cache.** Allocates more bytes on two shapes (+5.7%, +1.8%).

## Decision Outcome

Chosen: **C**. The isolated length benchmarks show no measurable difference
below 64 bytes; from 64 bytes onwards some rows became 2–6% slower without
caching, particularly from 768 bytes up. The existing CRS benchmarks send no
values between 256 B and 1 KB, so any threshold in that range decides the same
for all of them.

## Technical Discussion

No substantive technical discussion recorded on the PR thread beyond the
benchmark data in the issue.

## Participants

- @hakarrr — author
- @ppomes — issue thread

## Consequences

- **Positive:** the cache stays small on bodies with many short values, so the
  memory bound from ADR-0071 stops regrowing the map; on the issue's
  benchmarks, time and total allocated bytes go down.
- **Negative / follow-up:** a value under 64 bytes is transformed again for
  every rule that reads it; the number of allocations rises by 0.3–4.6%
  depending on the request shape. The PR adds benchmarks covering more value
  lengths.

## References

- PR: https://github.com/corazawaf/coraza/pull/1890
- Issue: https://github.com/corazawaf/coraza/issues/1887
- Related ADRs: ADR-0044, ADR-0061, ADR-0071
