# ADR-0085: Transform short values without the transformation cache

- **Status:** proposed
- **Date:** 2026-12-26 (expected; update before merge)
- **Version:** unreleased (post-v3.9.0)
- **PR:** No PR yet (update before merge)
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
| `SmallGET_2params` | 1.60 ms → 1.61 ms (+0.8%) | 232.5 KB → 233.5 KB (+0.4%) | 4,021 → 4,028 (+0.2%) |
| `MediumPOST_10params` | 6.10 ms → 6.01 ms (-1.5%) | 833.9 KB → 837.9 KB (+0.5%) | 6,715 → 6,719 (+0.1%) |
| `LargePOST_30params` | 58.4 ms → 57.4 ms (-1.7%) | 2.01 MB → 1.97 MB (-2.2%) | 9,422 → 9,097 (-3.4%) |
| `JSON_10KB_manyValues` | 279.1 ms → 261.3 ms (-6.4%) | 47.14 MB → 37.29 MB (-20.9%) | 94,977 → 90,176 (-5.1%) |
| `Form_900_shortValues` | 221.1 ms → 192.3 ms (-13.0%) | 67.38 MB → 48.12 MB (-28.6%) | 97,919 → 90,081 (-8.0%) |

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
