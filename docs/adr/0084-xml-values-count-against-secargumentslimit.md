# ADR-0084: Count XML request body values against `SecArgumentsLimit`

- **Status:** proposed
- **Date:** 2026-12-21 (expected)
- **Version:** unreleased (post-v3.8.2)
- **PR:** [#1](https://github.com/corazawaf/coraza-ghsa-3v33-7v5w-rmcf/pull/1)
- **Issue(s):** GHSA-3v33-7v5w-rmcf
- **Deciders:** @fzipi
- **Category:** Perf (resource bounds)

## Context and Problem

GHSA-3v33-7v5w-rmcf reported that the XML body processor keeps every attribute
value and every text value of a request body. The body size does not bound their
number: a 12.5 MiB body under the recommended `SecRequestBodyLimit` holds up to
2.6 million of them, and every rule on `XML:/*` then reads them one by one.
`SecArgumentsLimit`, which bounds the same growth for urlencoded, multipart and
JSON bodies, was not applied to XML.

Measured on `main` (`b33ede10`) with one 12.5 MiB body:

| Body | Values kept | Time | Allocated | Peak heap |
| --- | --- | --- | --- | --- |
| `x<b/>` repeated | 2,621,426 | 1,152 ms | 931 MiB | +147 MiB |
| `<a>1</a>` repeated | 1,638,391 | 760 ms | 601 MiB | +97 MiB |
| one tag, `<r a a a .../>` | 6,553,566 | 581 ms | 2,077 MiB | +1,076 MiB |

Each rule on `XML:/*` added about 120 ms and 190 MiB of allocations to the
`<a>1</a>` request.

The last row is a separate problem, raised in review. Go's `encoding/xml`
decoder builds the whole attribute list of a start tag before it returns the
tag, so a limit applied to the returned values comes too late for one tag of
millions of attributes.

The nesting depth of an XML body is bounded since #1905 and is not part of this
record.

## Decision Drivers

- Keep the cost of a request proportional to limits the operator already sets.
- Reuse the flags the recommended rules already act on
  (`ARGUMENTS_LIMIT_REACHED` with rule 200005, `REQBODY_ERROR` with rule 200002).
- Bound the decoder's own allocations, not only the values kept after it.
- Do not change what is read from a body that stays under the limit.

## Considered Options

- **Count attribute values and text values together against
  `SecArgumentsLimit`, stop reading at the limit, and end the input inside a
  start tag that holds more attributes than can still be kept.**
- **Keep reading past the limit without storing**, so that a syntax error later
  in the body is still reported.
- **Count the values but leave the wide tag as a documented residual**, as the
  first version of the fix did.
- **A byte budget on the kept values**, as the JSON processor has for its
  flattened keys.
- **ModSecurity's behaviour.** libmodsecurity applies `SecArgumentsLimit` only
  to the separate parse that feeds `ARGS`, which runs only when
  `SecParseXmlIntoArgs` is enabled
  ([`xml.cc` L91-L93](https://github.com/owasp-modsecurity/ModSecurity/blob/84b599623ebea596c72ddda9809298fc601d6f4f/src/request_body_processor/xml.cc#L91-L93),
  [L186-L189](https://github.com/owasp-modsecurity/ModSecurity/blob/84b599623ebea596c72ddda9809298fc601d6f4f/src/request_body_processor/xml.cc#L186-L189)).
  The `XML` collection itself is never truncated.

## Decision Outcome

Chosen: **count the values against `SecArgumentsLimit`, stop reading at the
limit, and end the input inside a start tag that holds too many attributes**.

The processor keeps at most `SecArgumentsLimit` values. Every value it would
store counts: attribute values, text values, the joined form of a text cut by
markup, and the normalized form of an attribute value that holds a tab or a line
break. When one more value would pass the limit it stops, sets
`ARGUMENTS_LIMIT_REACHED`, and the transaction sets `REQBODY_ERROR` with
`XML: SecArgumentsLimit exceeded`, as it does for the other body processors.

For the wide tag, the decoder reads its input through a small reader that
follows the start tag the decoder is reading and counts the attributes it
begins. Past the number the processor can still keep plus one, it hands the
decoder `>` in place of the next attribute and then ends the input. The decoder
returns the tag with the attributes read so far, and the value count reports the
truncation. The reader follows the decoder's own non-strict reading (attributes
without a value, values without quotes), and it is told by the decoder's input
offset where each token starts, so text, comments, CDATA sections, processing
instructions and directives are never counted. It is used only when a limit is
set.

With `SecArgumentsLimit 1000` on the same bodies:

| Body | Time | Allocated | Peak heap |
| --- | --- | --- | --- |
| `x<b/>` repeated | 0.30 ms | 0.31 MiB | +0.03 MiB |
| `<a>1</a>` repeated | 0.33 ms | 0.32 MiB | +0.05 MiB |
| one tag, `<r a a a .../>` | 0.09 ms | 0.16 MiB | +0.13 MiB |

Reading on past the limit was rejected: the decoder still pays for every token,
which is most of the cost in the first table. The price is that an error after
the limit is not reported; the request is flagged through
`ARGUMENTS_LIMIT_REACHED` and `REQBODY_ERROR` instead.

A byte budget was not taken. The XML processor builds no names, so the bytes of
the kept values cannot exceed a small multiple of the body. What grows without
bound is the number of values and the per-value work of every rule, which the
count bounds. A body of one large text value still costs about eight times its
size in transient copies (12.5 MiB: 102 MiB allocated), linear in the body.

## Technical Discussion

The wide tag was raised in review of the first version of the fix, which left it
as a residual:

> The limit applies only after `encoding/xml` has built the whole `[]Attr`, so a single wide tag still blows up memory. `<r a a a …/>` in a 12 MiB body peaks at 712 MiB (1236 MiB on main).
>
> One possible approach: wrap the reader passed to `xml.NewDecoder` in a `ReadByte` that counts the attribute names of the current start tag. The tag starts at `dec.InputOffset()`; only `<` not followed by `/?!` counts, and quoted values are skipped. At `limit - n` it closes the tag and ends the input, so readXML truncates and sets `ARGUMENTS_LIMIT_REACHED`, as the value limit already does. A `TestReadXML` row with a very wide tag could cover it.
> — @M4tteoP ([comment](https://github.com/corazawaf/coraza-ghsa-3v33-7v5w-rmcf/pull/1#discussion_r4324959072))

The decision follows that approach.

## Participants

- @fzipi — author
- @M4tteoP — review

## Consequences

- **Positive:** a body of many small elements, or one tag of many attributes,
  stops at the limit and is rejected by rules 200005 and 200002 of
  `coraza.conf-recommended`. The values read before the limit stay in `XML` for
  deployments without those rules.
- **Negative / follow-up:** an XML body with more than `SecArgumentsLimit`
  values (1000 by default) is now truncated and, with the recommended rules,
  rejected with 400. Deployments with larger legitimate documents raise
  `SecArgumentsLimit`, as for JSON and urlencoded bodies.
- **Negative / follow-up:** values past the limit are not inspected. A
  deployment without rule 200005 or 200002 forwards them uninspected, the
  trade-off `SecArgumentsLimit` already makes for the other body processors.
- **Negative / follow-up:** an error after the limit is not reported, because
  the rest of the body is not read.
- **Negative / follow-up:** this deviates from ModSecurity, where the `XML`
  collection is never truncated.
- **Negative / follow-up:** a body cut by `SecRequestBodyLimit` under
  `ProcessPartial` that ends inside a start tag with more attributes than the
  limit is reported as truncated, although the unfinished tag would otherwise be
  dropped.

## References

- PR: https://github.com/corazawaf/coraza-ghsa-3v33-7v5w-rmcf/pull/1
- Related ADRs: ADR-0002, ADR-0054
