# Threat Model

This file defines what Coraza trusts, which defects are vulnerabilities, and how a vulnerability is scored. [SECURITY.md](SECURITY.md) covers the process: reporting, invalid reports, duplicates, precedent, CVE assignment, release and credit.

## Assets

- The verdict of every rule on a request or response, and its enforcement.
- The variables and collections that rules read and write.
- The logs of matches.
- The isolation of one transaction, and of one `WAF` instance, from another.
- The availability of the process that runs Coraza.

## Attacker and trust boundaries

The attacker is a remote HTTP client with no account. It controls everything that arrives with a request or a response: URI, headers, cookies, bodies, uploaded files and their metadata, trailers, and the connection facts (peer address and port, protocol version, TLS). All of this is **request data** or **response data**. A vulnerability is a way for that data to cross the boundary below.

- **Trusted:** the configuration (directives, rules, operators, macros, scripts, plugins) the administrator writes; the operator who deploys Coraza; the Go application that hosts it. A bypass the administrator creates on purpose is not a vulnerability. A bypass that request data causes under a configuration written as the documentation instructs is one, even when an involuntary error of the administrator took part. A value the administrator writes into the configuration is never request data.
- **Untrusted:** request and response data. Under rule 5(a) and 5(b), request data is what a Go `net/http` server delivers to the middleware. A byte that Go `net/http` rejects or rewrites before the handler runs is not request data there, also behind a proxy.
- **Managed service (declared case).** Several tenants may each write the configuration of their own `WAF` instance inside one shared process. A tenant's configuration is trusted for that tenant's instance only. The **tenant boundary** is crossed when a tenant's configuration, or request data sent to a tenant's instance, acts through state shared between `WAF` instances and changes the result of another instance (a rule, a variable, a verdict, a log entry), reads data that belongs to another instance, or makes that shared state crash or cost the process. That is judged under rule 4(i). A crash or cost of the shared process that involves no state shared between instances is judged under rule 4(e) and M9, as in any process. Coraza provides no per-tenant resource limit. What a directive, action or operator does by its documented purpose (running a program, reading a named file) is the provider's to restrict and crosses nothing. A tenant's configuration that harms only its own instance stays under rule 2.

**Malformed input.** Coraza parses body data that breaks its standard on a best-effort basis, so that rules see what can be recovered, and is required to set a flag from the Flags list; a missing flag is judged under 4(b) or 4(c). The engine does not reject the request itself; blocking belongs to the rules.

Out of scope in every case: tests, documentation, and the code under `examples/` as targets.

## Terms

- **Default engine:** `coraza.NewWAF` with no directive other than a generic ruleset, built by `go build` with the toolchain's defaults on Linux with glibc (`CGO_ENABLED=0` is a non-default option), used through the bundled `http/` middleware on a Go `net/http` server with its defaults (HTTP/1.1 cleartext). The handler uses `http.ResponseWriter` without its optional interfaces. It reads the request only through the request parsers of `net/http`, `mime` and `mime/multipart`, or not at all.
- **Reference configuration:** the default engine with `coraza.conf-recommended` as shipped and `SecRuleEngine On`, loaded before the generic ruleset. A commented-out line is not set. Everything the file contains as shipped is part of the reference configuration and is no precondition.
- **Generic ruleset:** any number of `SecRule`, `SecAction`, `SecMarker` and `SecDataset` lines and a `SecDefaultAction`, using only documented variables, operators, transformations, actions and macros, each as documented and with any argument. Chains, flow actions (actions that change which rule is evaluated next), `ctl`, `setvar`, `setenv`, captures, macros and operators that load a file or dataset are generic. Everything else is **non-generic** and is a precondition of its own: a build tag; a directive the default engine and the reference configuration do not set that changes what the engine reads or how it evaluates; a Go configuration option; a construct that needs an element outside Coraza (`@rbl`, `@geoLookup`, `exec`, `SecRuleScript`). A `ctl` action that sets what a non-generic directive sets is non-generic. Whether the OWASP CRS uses a construct decides nothing.
- **Documentation:** `README.md`; the doc comment of each directive, action, operator, transformation and exported identifier outside `internal/`; the comments on the variable constants in `internal/variables/variables.go` and `types/variables/variables.go`; the ModSecurity v2 reference manual at the wiki revision current on the date of the latest release in which the reproducer shows the defect. Nothing else is documentation. A sentence is read in ordinary English; the reader adds no qualifier it lacks and drops none it has. Silence is not disagreement: the sentence that speaks governs. When two sentences disagree, the form's own doc comment wins, then any other Coraza document, then the manual. When two sentences of the same rank disagree, both results are allowed, and the disagreement is a documentation bug. A list of cases is complete unless it is introduced by *including*, *such as*, *for example*, *e.g.* or *among others*. A disclaimer (*recommended*, *should*, *unreliable*, *best effort*, *deprecated*, *use with care*) requires and allows nothing. A statement that a form is unsupported counts only if it says unsupported, not supported, not implemented, ignored, has no effect, or removed. A sentence with two readings is corrected by the maintainers, and the finding is classified under the corrected sentence. Where the documentation is silent, the standard it cites decides: the whole standard, in its latest edition on the date of the latest release in which the reproducer shows the defect. A form that parses or decodes a format defined by a published standard (IETF, WHATWG, W3C, ECMA) is judged against that standard where its documentation cites none. The letter case of a hex digit is not part of any result.
- **Reference result:** the result the documentation, or the standard under Documentation, gives for a form and input.
- **Bypass:** under rule 4, sub-tests (a) to (d), its false-positive clause or its build-tag paragraph: a generic rule that matches on the Reference result does not match, or is not evaluated; or, under (d), a generic rule that matches on the bytes the listed parser delivers does not match.
- **Hidden content:** under rule 4(c), response bytes a listed client reads that no response variable held.
- **Form:** text the administrator writes: a directive, action, operator, transformation or variable name, its argument or key, a letter case, or any other text of the configuration. Bytes that arrive with a request or response are never a form.
- **Unit:** a form unit under rules 2 and 3; a root cause, as SECURITY.md Duplicates defines it, under rule 4.
- **Citation:** a source file at a named release with its line number or function, or a published document with its section number. Nothing less is a citation.
- **Deployment list:** the stable release, current on the day the report was filed, of each item below. A precondition taken from this list needs a citation; a README entry or doc comment of this repository is one.
  - Servers and proxies: Go `net/http` (including HTTP/2 and TLS), nginx, Apache httpd, Envoy, HAProxy, Caddy, Traefik.
  - Application request parsers: the Go parsers named in Default engine; PHP; Python `urllib.parse`, `http.cookies`, `email.parser`, Django, Werkzeug/Flask; Node.js `url`, `querystring`, Express with `qs`, `busboy`; Java Servlet API on Tomcat or Jetty; ASP.NET Core; Ruby Rack.
  - Clients, for response-side findings: Chromium, Firefox, WebKit.
  - Go `net/http` handlers of the standard library behind the middleware. They are not the default engine's handler: a finding that needs one is reached under 5(c) and scored under M3.
  - Not on the list: other handler code, a module removed from a listed product, a non-default option of a listed product, a file system. Coraza integrations (coraza-proxy-wasm, coraza-caddy and others) are independent projects under their own policies and are no reachability condition.
- **Flags:** `REQBODY_ERROR`, `MULTIPART_STRICT_ERROR`, `INBOUND_DATA_ERROR`, `OUTBOUND_DATA_ERROR`.
- **Logs:** the audit log in every part and format, `MatchedRule.ErrorLog()`, `MatchedRule.AuditLog()`, the debug log.

## Classification Rules

Apply the Invalid report test of SECURITY.md, then rules 1 to 6 in order. The first rule that matches decides. A finding on the tenant boundary skips rules 2 and 3.

A reproducer that uses the OWASP CRS, or more than a generic ruleset, shows nothing by itself. The maintainers rerun it under the default engine or the reference configuration with a generic ruleset that shows a defect on the same unit, and classify and score what that run shows. The reporter may propose up to three rulesets and inputs; a ruleset and input written in the report text are a proposal, and the maintainers' run of it is its reproducer. Any sub-test of rule 4 that the rerun shows on that unit counts, whichever the reporter named. The same form on the same bytes is the same unit, unless SECURITY.md Duplicates finds two root causes. A report whose named sub-test fails is not closed before the rerun: when the reproducer's own bytes cost, M9 measures them before rule 6 applies. A non-generic item is kept in the rerun only when it is the finding's precondition; M3 then gives AC:H. The reporter's proposed patch, and the result the reporter called correct, bind nothing. Figures measured under the CRS are not used.

1. **Experimental label.** A feature is experimental if the word "experimental" appears in `experimental/README.md` (which labels every package under `experimental/`) or in the README entry for its build tag. The word anywhere else is not the label. The label applies when the administrator's own text or code opts in (a directive, a build tag, a Go option, an import or call). It does not apply when only Coraza's code imports the package. If the label exists in the release that carries the bug, the report is a bug. A label added later does not apply to earlier releases.
2. **Configuration-side failure.** Apply this rule per **form unit**: the smallest form (one name with its argument, key, regex key, `&` or `!`) whose handling the correcting fix changes, as the reproducer's configuration writes it. Two texts are two form units, even when one code path serves both. A report that shows several form units is classified once per form unit. A form the report only names, with no ruleset and input that use it, is not classified. (b) and (c) do not apply to a form unit written as its documentation describes when the configuration loads without an error: what Coraza then does on requests is judged under rule 4 (a rule that can never match is a bypass for every request it should match). (b) and (c) then cover only a form unit written otherwise than its documentation describes, or one its documentation calls unsupported. The report is a bug if any of these holds:
   - (a) **Visible at load.** After loading and before any request, a value the `WAF` holds (a list, a limit, a flag, a default, a rule's phase, chain, target list or action list as the parser and the update directives produced it) differs from what the directives, read as documented, set.
   - (b) **Dead form unit.** The code path reads none of the inputs the form unit's documentation names, so no request produces its documented positive result (a match, a selection, a written value, a count, or the control-flow effect its doc comment names). A form unit whose code path reads the documented input and gives a wrong result on some requests is live, and rule 4 applies. Under the default engine the bundled `http/` middleware is part of the code path.
   - (c) **Parser delivery.** The Seclang parser delivers to a directive, variable, operator or action a different text or structure from the one written, or stops reading without returning an error.
   - (d) **Not rejected.** The configuration should have been rejected at load time and was not: a rule id or marker name that an action or directive targets and that no rule or marker of the loaded configuration carries; a reference to a file or resource that does not exist when the configuration loads; an argument the documentation calls invalid. Whether an existing target is reached is evaluation under rule 4.
   - (e) **Harm by design.** The configuration has no purpose other than causing the harm.

   How an operator or action handles its own argument string (compiling, splitting, folding, wrapping) is not (a); it is (b), (d) or rule 4. What a build tag changes in evaluation is judged under rule 4, and (b) is tested under the default build. The fix for (a) to (d) is to parse correctly, to wire the form, to apply the documented default, or to reject the form at load time.
3. **Undocumented form.** Apply this rule per form unit: a form unit of the reproducer's configuration that no documentation describes is a bug. A form the manual documents and Coraza does not is documented. The keyed, regex-keyed, counted (`&`) and excluded (`!`) forms of every collection are documented.
4. **Documented form, wrong result.** The unit is a root cause. A report that shows several units is classified once per unit; a unit is a candidate when any one input or form unit of that root cause meets a sub-test, including an input the maintainers' rerun sends. Rule 5 and the Metric rules apply once per unit. The data must change the result: a result that is the same for every request is a bug under rule 6, unless it crosses the tenant boundary or comes from a correctly written form unit that rule 2 sends here. A false positive is a bug under rule 6, unless its action (`allow`, a flow action, or a `ctl` that removes a rule or target or turns the engine off) keeps a second generic rule that would match from being evaluated: that second rule is then bypassed. The report is a vulnerability candidate if, for some request or response data, one of these holds:
   - (a) **Contradiction.** Coraza's result, written as a sentence, cannot be true together with a documentation sentence. A sentence about what happens when a rule matches, an action runs or a variable is read speaks for every such event in the transaction. A transformation is judged alone, step by step; the order of a chain is a separate unit. A transformation defect is a vulnerability only in one of three classes: (1) *corrupts or hides*: the output lacks a byte of the Reference result or holds a byte it lacks; (2) *fails to apply*: the sentence or the standard names a change for the bytes and Coraza does not make it, or makes another; (3) *latency or memory*, scored by M9. The sentence's own operation applied to bytes the sentence or standard excludes is a bug under rule 6, unless a witness shows class (1). For (1) and (2) a **witness** is required: a generic rule using that transformation whose operator matches the Reference result of some payload and not Coraza's output, shown by both runs.
   - (b) **Standard.** The form parses or decodes a format, and Coraza's result differs from what the standard gives for those bytes. A standard rejects an input its ABNF (with the rules it imports, obsolete rules excluded) does not derive, or one that violates a MUST or MUST NOT sentence; a SHOULD rejects nothing. A body processor that meets rejected input sets a Flag; a Flag counts as set when any Flag is set for that input. Which variable holds a parsed item, and under which key, is what that variable's documentation says. The reporter cites the production or the sentence.
   - (c) **Loss.** Bytes that the documentation places in a variable are absent from it, cut, or left in an encoding the standard decodes, and no Flag is set; or such bytes reach the application or the client without having been in that variable when the phase that reads it ran. (c) applies only to bytes the documentation places in the variable; other sub-tests are unaffected.
   - (d) **Differential.** A parser on the Deployment list, with its default settings, derives from the same bytes a name, value, filename, header, cookie, part, media type or address and delivers it to the application, and no variable a generic rule can target holds the delivered bytes as a contiguous substring under the same name. A variable that holds the raw bytes under another name does not defeat the test. The parser's behaviour is shown by a citation or by a run of the parser itself on the reproducer's bytes, recorded in the advisory thread; a model of the parser is not a run. A differential arises only in bytes the server delivered to the parser intact.
   - (e) **Crash or cost.** A crash, or a cost that M9 scores as A:L or A:H, whatever the documentation says.
   - (f) **Log forgery.** A reader of a Log, in any format and at any sink, parses bytes the attacker chose as the start of an item Coraza did not write.
   - (g) **Unenforced verdict.** A phase returns an interruption (`deny`, `drop`, `redirect`, or `block` resolved to one of them) and bytes it covers still reach the application or the client. An interruption in phase 1 or 2 covers the request body not yet forwarded and the whole response; in phase 3 or 4, the response bytes not yet sent; in phase 5, nothing. Whether covered bytes reached the client is shown by the bytes sent, or, where a client must act on them, by a run of a listed client or its source.
   - (h) **Cross-transaction write.** Data of one transaction changes a variable, a collection entry or the verdict of another transaction.
   - (i) **Tenant boundary.** As defined under Managed service. Any configuration a tenant can write counts, except a construct used for its documented purpose. A tenant's configuration is not a non-generic item for M3.
   - (j) **Lost log entry.** Data makes a rule match, or makes Coraza skip a rule that would match, under a configuration that logs that match, and no Log holds the entry.
   - (k) **Returned data.** Coraza composes and returns data the attacker should not read (an error page, a debug message, a log it serves).

   Under a build tag the Reference result is the default build's, except where the tag's README entry or doc comment states a different result.

   Under (a) and (b) the finding must also be a Bypass, hidden content or a cost that M9 scores, or meet another sub-test; otherwise it is a bug under rule 6.
5. **Reachability floor.** A candidate is a vulnerability if one of these holds. Otherwise it is a bug.
   - (a) The default engine reaches it.
   - (b) The reference configuration reaches it.
   - (c) Every precondition beyond (a) or (b) is a Deployment list entry with its citation. A build tag the README documents, or a directive, option or non-generic item with a doc comment, is such an entry. Application or handler code other than a Deployment list handler never is.
   - (d) Its base score, from the maintainers' rerun, is 5.0 or more, and its preconditions are not application or handler code other than a Deployment list handler.
   - (e) It meets 4(i).

   Coraza does not assume the OWASP CRS is deployed. When a finding also affects a CRS rule, the advisory names it; that changes no verdict and no metric.
6. Anything else is a bug.

## Severity

Severity is CVSS 3.1. Coraza scores are comparable with each other, not with other projects' scores for the same kind of bypass. A published advisory whose vector differs from this text, or whose CWE differs from the SECURITY.md mapping, is corrected under CVE Assignment in SECURITY.md.

Deliberate departures: a bypass is Low integrity with a changed scope, because it removes a defence in depth and does not by itself compromise the application; other projects often score it 7.5. A non-default configuration (directive, option, build tag, log format, element beyond the default engine) gives AC:H under M3, where CVSS 3.1 scores the component as configured. An independent integration sets no metric here; its impact may be stated in the advisory text.

### Metric rules

If the table and a metric rule disagree, the metric rule wins and the table is fixed.

- **M1. AV:N, PR:N, UI:N** always, except under 4(i): PR:H when the finding needs a tenant's configuration, PR:N when request data alone crosses.
- **M2. AC:L** when the defect is shown inside Coraza or as a 4(d) differential with a Go parser named in Default engine; under the default engine or the reference configuration with a generic ruleset and the shipped log format; and some input within the Limits obtains it in at least 9 of 10 runs. The maintainers may substitute better inputs of the same class.
- **M3. AC:H** otherwise: a differential with another parser; an element beyond the default engine (another server, a proxy, TLS or HTTP/2, an upstream, or a handler outside the Default engine definition); a non-generic item; a non-default directive, option, build tag or log format; or an outcome that no input within the Limits obtains in 9 of 10 runs. Retrying does not lower AC.
- **M4. Logs.** Where a log is written is a sink and never a precondition. `SecAuditLogFormat Native`, every `SecAuditLogType`, and the `SecAuditLogParts` of the configuration under test are not preconditions; any other value is a non-default option.
- **M5. Component selection.** A component is attacker-selected if the request or response alone decides whether it runs. The operator, transformations and actions of a generic rule are never a selection condition: a bypass that one generic rule shows is scored as if every rule used the form. An attacker-selected component is not a precondition.
- **M6. Scope.** S:C for a bypass, hidden content, unenforced verdict or log forgery, and for every finding under 4(i). S:U for a crash, a cost, returned data, a cross-transaction write or a lost log entry. A finding that is both takes S:C.
- **M7. Confidentiality.** C:N for every bypass and log forgery, and for data written only to logs. For data Coraza composes and returns: C:L if it is the attacker's own or non-sensitive, C:H if it belongs to other users or the server. Under 4(i), another instance's data read is C:L, or C:H for request data of that instance's users.
- **M8. Integrity.** I:L for a bypass, hidden content, unenforced verdict, log forgery, cross-transaction write, or lost log entry, and under 4(i) when another instance's result changes. I:N otherwise. I:H is never used.
- **M9. Availability.** Measure under the reference configuration, or under the default engine when the finding reproduces only there, plus the report's precondition items, with a generic ruleset, on one machine, each figure the mean of ten runs. The reporter chooses up to three inputs within the Limits; the maintainers measure each and may add inputs of the same class. When the cost grows faster than linearly, the maintainers also measure at the largest input the Limits allow. The highest measured figure scores; an extrapolation is not a measurement. An effect seen once in 1000 runs counts in full.
  - **M9.1 CPU ratio:** the CPU time of the Go process for the request, over the CPU time of a benign input of the same byte size under the same configuration and ruleset. The benign input keeps the format and replaces every value with the letter `a`; a body of fields uses 500 fields; a header block uses header lines of the input's mean line length; a tenant's configuration uses `SecAction` lines with `pass,nolog`.
  - **M9.2 Memory ratio:** the peak heap in use during the request (`runtime.MemStats.HeapInuse`, on a process serving only that request), over the peak of the M9.1 benign input.
  - **M9.3 Limits:** the body, argument, JSON depth and response body limits of the reference configuration, or the engine default where it sets none, and the Go `net/http` defaults. A precondition item never raises a Limit.
  - **M9.4** Wall-clock time, and a resource held only during the request, are not a cost.
  - **M9.5 A:H** if a reproducer with at most ten requests in flight, each within the Limits, ends the process in at least 1 of 1000 runs (fatal error other than memory exhaustion, stack overflow, exit by library code, or a panic outside a `net/http` handler); or either ratio is at least 1000; or a resource (memory, a file descriptor, a goroutine, a connection, a temporary file) is never released after the response ends, and 1000 requests retain at least 1 MiB or at least 100 such resources. Memory that awaits garbage collection counts as released.
  - **M9.6 A:L** if either ratio is at least 10 and the ratio at an input half the size is at most three quarters of it (a constant-factor slowdown below 1000 is A:N); or a resource is released only by a later event other than garbage collection, or is never released but stays below the M9.5 floor; or a panic is recovered by `net/http`.
  - **M9.7 A:N** otherwise. A process end by memory exhaustion under any cap is scored by the memory ratio of one request alone, never as a process end.

| Case | Vector | Score |
|---|---|---|
| M9.5 (crash, cost of 1000 times the baseline or unreleased leak), AC:L | AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | 7.5 High |
| M9.5, AC:H | AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:H | 5.9 |
| M9.6, AC:L | AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L | 5.3 |
| M9.6, AC:H | AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L | 3.7 |
| Bypass, hidden content, unenforced verdict or log forgery, AC:L | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N | 5.8 |
| Bypass that also meets M9.6, AC:L | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:L | 7.2 High |
| Bypass, hidden content, unenforced verdict or log forgery, AC:H | AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:N | 4.0 |
| Bypass that also meets M9.6, AC:H | AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:L | 5.4 |
| Bypass that also meets M9.5, AC:L | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:H | 9.3 Critical |
| Bypass that also meets M9.5, AC:H | AV:N/AC:H/PR:N/UI:N/S:C/C:N/I:L/A:H | 7.5 High |
| Cross-transaction write or lost log entry, AC:L | AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N | 5.3 |
| Cross-transaction write or lost log entry, AC:H | AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:L/A:N | 3.7 |
| Returned data, C:L, AC:L | AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | 5.3 |
| Returned data, C:H, AC:L | AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | 7.5 High |
| Tenant boundary: another instance's result changed, PR:H | AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:L/A:N | 4.1 |
| Tenant boundary: cost through shared state, M9.6, PR:H | AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:L | 4.1 |
| Tenant boundary: process ended or M9.5 through shared state, PR:H | AV:N/AC:L/PR:H/UI:N/S:C/C:N/I:N/A:H | 6.8 |
| Tenant boundary: another instance's data read, C:L (M7), PR:H | AV:N/AC:L/PR:H/UI:N/S:C/C:L/I:N/A:N | 4.1 |
| Tenant boundary: another instance's users' request data read, C:H (M7), PR:H | AV:N/AC:L/PR:H/UI:N/S:C/C:H/I:N/A:N | 6.8 |
| Tenant boundary by request data alone: another instance's result changed, PR:N | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:L/A:N | 5.8 |
| Tenant boundary by request data alone: cost through shared state, M9.6, PR:N | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:L | 5.8 |
| Tenant boundary by request data alone: process ended or M9.5 through shared state, PR:N | AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H | 8.6 High |
| Tenant boundary by request data alone: another instance's data read, C:L (M7), PR:N | AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N | 5.8 |
| Tenant boundary by request data alone: another instance's users' request data read, C:H (M7), PR:N | AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:N/A:N | 8.6 High |

The table is not complete: a finding with no row is scored by the metric rules. Other scorers, the GitHub Advisory Database and NVD included, may publish a different score.
