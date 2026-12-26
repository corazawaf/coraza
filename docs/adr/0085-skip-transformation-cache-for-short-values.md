# ADR-0085: Transform short values without the transformation cache

- **Status:** proposed
- **Date:** 2026-12-26
- **Version:** unreleased (post-v3.9.0)
- **PR:** [#1946](https://github.com/corazawaf/coraza/pull/1946)
- **Issue(s):** [#1887](https://github.com/corazawaf/coraza/issues/1887)
- **Deciders:** Pending review
- **Category:** Perf

## Context and Problem

The per-phase transformation cache (ADR-0044, ADR-0061) caches every value
regardless of length. Bodies with many short fields (JSON arrays, XML elements,
multi-field forms) push the cache past `maxRetainedTransformationCacheEntries`
(8,192, ADR-0071), forcing the map table to be replaced and regrown every phase
when hashing costs more than re-running the transformations directly.

## Decision Drivers

- Keep many-short-field bodies below `maxRetainedTransformationCacheEntries`.
- Keep values of 64 bytes and above cached, with no config or semantic change.
- Avoid allocating on unchanged inputs when short values bypass the cache.

## Considered Options

- **A. Cache all values** (status quo).
- **B. Disable the cache altogether.** Regresses long values.
- **C. Skip the cache below 64 bytes (`minCachedTransformationLen = 64`),
  with zero-allocation no-op fast paths in `replaceComments`, `removeComments`,
  `removeCommentsChar`, `cmdLine`, and `compressWhitespace`.**

## Decision Outcome

Chosen: **C**. `Rule.transformArgBudget` bypasses the cache for values shorter
than 64 bytes and calls `Rule.executeTransformations` directly. Adding
zero-allocation scan fast paths to the five transformations prevents the
10–14% `allocs/op` regression seen when bypassing the cache alone.

`BenchmarkCRSTransformationCache` (OWASP CRS PL4, `-count=5` median, Go 1.27.4):

| Case | time/op | B/op | allocs/op |
|---|---|---|---|
| `SmallGET_2params` | 2.26 ms → 2.24 ms (-0.7%) | 297.4 KB → 295.7 KB (-0.6%) | 5,007 → 4,992 (-0.3%) |
| `MediumPOST_10params` | 6.46 ms → 6.33 ms (-2.0%) | 896.8 KB → 897.6 KB (+0.1%) | 7,937 → 7,926 (-0.1%) |
| `LargePOST_30params` | 57.3 ms → 57.0 ms (-0.5%) | 2.04 MB → 2.08 MB (+2.2%) | 10,672 → 10,369 (-2.8%) |
| `JSON_10KB_manyValues` | 270.5 ms → 254.5 ms (-5.9%) | 47.43 MB → 37.27 MB (-21.4%) | 95,018 → 90,160 (-5.1%) |
| `Form_900_shortValues` | 215.7 ms → 188.7 ms (-12.5%) | 67.57 MB → 48.12 MB (-28.8%) | 97,952 → 90,095 (-8.0%) |

## Technical Discussion

No substantive technical discussion recorded; drafted together with the change.

## Participants

- Contributors to issue #1887

## Consequences

- **Positive:** Cuts allocated bytes by 21–29%, latency by 6–13%, and
  `allocs/op` by 5–8% on CRS many-short-value bodies while keeping >=64-byte
  values cached.
- **Negative / follow-up:** Short values modified across multiple rules are
  recomputed per rule instead of cached once.

## References

- Issue: https://github.com/corazawaf/coraza/issues/1887
- Related ADRs: ADR-0044, ADR-0061, ADR-0071
