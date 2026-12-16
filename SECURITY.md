# Security Policy

## Supported Versions

Versions currently being supported with security updates.

Only v3.x is supported. Older major versions are end of life.

Security fixes are released as a patch release of the latest v3 minor release only (for example v3.8.2 after v3.8.1). Older minor releases get no backport. A report against an older v3 minor is rerun on the latest release and classified there: a defect the latest release no longer shows gets no advisory. A defect that is only on the main branch and in no release is a bug: it is fixed in public, subject to the hold in Batches step 1.

## Reporting a Vulnerability

To report a security issue, please follow [this link](https://github.com/corazawaf/coraza/security/advisories/new) and add a description of the issue, the steps you took to create the issue, affected versions, and, if known, mitigations for the issue. A report sent through that link opens a private Security Advisory in triage state.

Our vulnerability management team will respond within 3 business days (CET) of your report. This project follows a 90 day disclosure timeline.

We follow the [Guide to coordinated vulnerability disclosure for open source software projects](https://github.com/ossf/oss-vulnerability-guide) where possible.

## Classification and Severity

Reports are classified and scored under [THREAT_MODEL.md](THREAT_MODEL.md): its trust boundaries, Terms, Classification Rules and Severity. A reference in this file to Classification Rules, Severity, a rule such as 4(d), or a metric rule such as M9 means that part of THREAT_MODEL.md. Invalid reports, duplicates, precedent and CVEs are handled under the sections below.

### Invalid report

This is the only list of grounds on which a report is invalid. A report is invalid when the reproducer does not run; when its output does not match a run; or when its output shows only behaviour the documentation describes and meets none of the sub-tests 4(d) to 4(k). A report that breaks the Report Format is returned once to the reporter for completion. It is invalid only if it then still has neither a reproducer nor a ruleset and input written in its text that the maintainers can run. A wrong answer in the Classification check never makes a report invalid: the maintainers correct it and classify under the corrected answer. An invalid report is closed with a comment: no issue, no advisory, no credit. A report that shows a defect is never invalid: the Classification Rules decide.

### Duplicates

A **root cause** is the one correction that removes the defect: one missing check, one wrong statement, one parser state. Two findings have one root cause when the correction the maintainers merge removes both. They have two only when no single correction the maintainers would merge removes both. An edit that only special-cases an input is not a correction. The reporter or the maintainers show two root causes by naming that correction and rerunning the other reproducer; the maintainers decide whether the edit is a correction and record why in the advisory thread. The same function with two different corrections is two root causes. Two functions fixed by one correction in a shared helper is one root cause. A commit, a hunk, a line or a switch statement is not the unit. A finding that reproduces on the release that carries a published fix has a root cause that fix did not remove, a new one, whatever function the fix named. The number of triggers, reports or commits changes nothing. Two reports are duplicates when their findings have one root cause.

- **Duplicate of a published advisory, or of a report that the current text closes as a bug.** Close the report with a comment that links the original and states the reason. No credit. Exception: a report received before the original was published, and independent of it, is credited on the original.
- **Duplicate of an unpublished draft.** Keep one canonical advisory: among the reports with a reproducer the maintainers can run, the one whose GitHub report or draft was created first by creation timestamp, whatever its state (open, triage, closed); on a tie, the one whose advisory ID is lower in byte order. A report found before it was filed counts from the date of a record made at the time of the finding, when the maintainers write that record's date in the advisory thread. Close the others with a comment that links the canonical one. Credit every independent reporter on the canonical advisory.
- **Different root cause, same component or same commit.** Not a duplicate: a separate advisory with its own credit, also when both land in one change.

A report is **independent** of another when it was filed without access to the other report, its draft or its fix. Two runs of the same tool by different people are independent only if both were filed before either was published.

When a new report shows the root cause of a report the maintainers closed earlier, whether or not it cites it, or when a maintainer asks, both are classified under the text that Changes to the policy selects for them. If the closed report passes, it is reopened and the canonical advisory is chosen as above, by the closed report's creation date. Never close a report without a comment, and tell the reporter.

### Precedent

The Classification Rules and the metric rules decide first. Precedent applies only when they leave a fact undecided: a rate between two measured values, a parser whose behaviour has no public reference, an input nobody has run. Two readings of a sentence of this policy are not such a case: the sentence is defective, and the maintainers fix it under Changes to the policy before the next report is classified. Resolve the undecided fact in this order, and stop at the first step that gives an answer.

1. **Coraza precedent.** The closest decided case in Coraza that the current text, applied today, decides the same way: a published advisory, a closed report, or a public issue labelled `security-precedent`. Closest means the same root cause class and the same preconditions. Use the same classification and metric values. Binding. A decided case that the current text decides differently is not precedent: a published one is corrected under CVE Assignment, a closed one is reopened under Duplicates.
2. **Peer precedent.** Decided cases in other open-source WAFs or HTTP parsers, with the same class and preconditions. Advisory only: it can settle a fact that decides a classification, never a score.
3. **No precedent.** The maintainers decide, and write the decision with its reason in the advisory thread before the next report is classified. A public `security-precedent` issue is opened at publication. When a fact that decides between vulnerability and bug, or between two metric values, cannot be measured or cited, choose the lower one. This step never resolves a doubt about what a sentence of this policy means.

A precedent that a maintainer now thinks was wrong is changed in a new labelled entry that names the one it replaces, and applied under Changes to the policy.

### CVE Assignment

Every report that passes the Classification Rules is a vulnerability, except a main-only defect under Supported Versions. Every vulnerability gets an advisory, and a CVE is requested for it. There is no filter by score beyond rule 5(d). A report that does not pass is a bug and is fixed in public, subject to the hold in Batches step 1, without an advisory or a CVE.

CVEs are counted by root cause. Findings with one root cause share one advisory and one CVE, and their reporters share the credit. Findings with different root causes get one advisory and one CVE each, even when one change fixes them. Drafts are regrouped under this rule before publication.

A published advisory is re-examined under the current text when a maintainer asks or when a new report names it. If the current text classifies it as a bug, it keeps its CVE, its fix and its credits, and the maintainers add this note at the top of the advisory text: "Reclassified under the current THREAT_MODEL.md as a bug: <reason in one line>. Published under earlier criteria." If only its vector or CWE changes, the advisory is updated and keeps its CVE. The CVE of a published advisory is rejected only when the defect does not exist: the maintainers then ask GitHub, as the CNA, to reject the CVE and withdraw the advisory. A draft closed unpublished has its CVE rejected under Batches step 4.

### Changes to the policy

This section covers this file and THREAT_MODEL.md. The first published version of the text applies to every report open on the date it is published. A later change applies to reports filed after it. A report filed before it and not yet published is classified under both texts and takes the higher classification, then the higher score. A sentence corrected because it had two readings applies as corrected to every unpublished report; the both-texts rule covers every other change. The text is frozen for a batch from the batch's cut-off date until the release. During a freeze, a fix to a sentence is recorded in the advisory thread and written into the file at the release. A published advisory is re-examined only under CVE Assignment.

## Fix and Release

Fixes are prepared in private advisory forks, merged in one fixed order and published together in one patch release. GitHub is the CNA: the CVE is requested on the draft, before the release, and becomes public with the advisory. At day 90 every report classified as a vulnerability is published as an advisory, with or without a fix, together with the known mitigation. A report not yet classified at day 90 is classified first.

### Early release

The maintainers reserve the right to publish the release and the advisories earlier than planned if details of any finding become public or exploitation is reported. When it happens, the release and the advisories are published together as in Batches.

### Batches

A batch is every report open on the cut-off date that the maintainers announce in the advisory threads. There is no limit on the size of a batch and no report is refused because of it. The batch is processed in this order:

1. Classify every report under the Classification Rules. Invalid reports are closed. Duplicates are closed under Duplicates. Reports that are bugs become public issues; a bug in a component (a Go package) that an open advisory also affects becomes a public issue only after the release. Only the remaining vulnerabilities continue.
2. Group the vulnerabilities by root cause. One root cause gets one correction, one advisory and one fork. Two corrections that touch the same lines go in two forks, the later stacked on the earlier.
3. Prepare each fix in the private fork of its advisory. The merge order is fixed here. The forks are stacked in that order: each fork starts from the one before it, so it already contains the earlier fixes. Access to a fork is given only to the maintainers and to the advisory collaborators the maintainers add. Each stacked fork shows the earlier fixes of the stack to everyone with access to it. A commit that belongs to no advisory of the batch is carried in the stack at its place in the merge order. The references of each advisory list only its own fix commits. CI does not run in private forks: the whole stack is built and tested locally under the full build-tag matrix before any fork is merged.
4. If an advisory is reclassified as a bug after its fork is stacked, its fork stays in the stack and its fix ships with no advisory. The draft is closed unpublished after its fork is merged; if a CVE was assigned to it, the maintainers ask GitHub to reject that CVE. The release notes list the fix as a bug fix.
5. All fixes of a batch ship in one patch release. The release notes list every advisory. Every advisory of the batch that has a fix names that release as `patched_versions`.
6. Before the release, every advisory is in draft with its vector, CWE, patched version and credits complete and its CVE ID assigned, or GitHub's refusal recorded.
7. Release and advisories are published within minutes of each other. The merge window is accepted and kept short: the merges, the tag, the release and the advisories are done in one session. From the first fork merge to the tag, nothing else is merged into the main branch. The maintainers allow merge commits and relax branch protection for the merge, and restore both after the tag. They merge the forks into the main branch in the merge order, with merge commits and never squash, so each fork merges cleanly on top of the one before. Then they create the tag and the release, and publish every advisory.

The 90-day period counts from the first valid report of the root cause. When the first report of a root cause was closed and is reopened, the period for every report of that root cause counts from the reopening. A batch does not extend it. The maintainers track the day-90 date of each report in its advisory thread.

## Advisory Format

Every advisory uses the same fields and sections, in this order, so that all advisories read the same way.

**Fields**

- **Title:** one plain line that describes the defect. No words such as "critical" or "bypass!".
- **Severity:** the CVSS 3.1 vector, scored under Severity in THREAT_MODEL.md. The rating follows the score: 0.1 to 3.9 low, 4.0 to 6.9 medium, 7.0 to 8.9 high, 9.0 to 10.0 critical.
- **CWE:** the weakness that fits the root cause, by the rule 4 sub-test of THREAT_MODEL.md: (a) to (c), the most specific CWE of the cause (for example CWE-172, CWE-115, CWE-1286, CWE-178); CWE-20 only when no more specific CWE fits; (d), CWE-436, which is used for no other sub-test; (e), CWE-248 for an uncaught panic, CWE-674 for a stack overflow, CWE-407 for an algorithmic cost, CWE-401 for unreleased memory, CWE-772 for any other unreleased resource, CWE-770 for other costs; (f), CWE-117; (g), the specific cause; (h), CWE-362 for a race, CWE-488 otherwise; (i), CWE-668; (j), CWE-778; (k), CWE-209 for an error message, the specific cause otherwise. When several sub-tests hold, use the first in letter order other than (e); (e) only when it holds alone. CWE-693 and CWE-400 are not used.
- **Package:** `github.com/corazawaf/coraza/v3`, with the affected and patched versions.

**Sections**

1. **Summary:** what is wrong and where (package, file, function), in two to five sentences. It names the input construct in words. It gives no payload, reproducer, exploit steps or attack strings.
2. **Impact:** who can trigger it, the precondition in plain words (default engine, kind of rule, build tag) and the effect (a rule does not match, CPU cost, memory held, a lost log entry). It names the Classification Rule that makes it a vulnerability. When rules of the OWASP CRS use the affected form, it lists them. When the classification relies on a protected application's parser, it cites that parser as Citation in THREAT_MODEL.md defines it.
3. **Affected versions:** the version range, from the first affected release to the last one before the fix.
4. **Patches:** "Fixed in vX.Y.Z." and one sentence on what changed and in which package. Without a fix: "No fix is included in this release."
5. **Workarounds:** a mitigation that needs no code change (a directive, a rule form, a build option), or "None known."
6. **References:** the advisory's own fix commits, then related advisories (for example duplicates or advisories with a similar but different root cause), or "None."
7. **Credits:** one line per person as described in Credit. When no person can be credited, the line names the tool alone, for example "Found with ExampleScanner 2.1."

The text is plain, neutral English in short sentences. It contains no alarmist words, no measured exploit timings presented as an attack recipe, and no internal tracking or scan identifiers. A cost ratio such as "more than 1000 times the CPU" is allowed.

## Credit

Every report states whether an AI tool or scanner was used and, if so, its name and version. Credit follows the work done:

- `finder`: the person reproduced the issue (the first Attestation line), can explain it and answers questions from the maintainers.
- `reporter`: the person forwarded the report without reproducing it (the second Attestation line).
- `co-reporter`: the person reported the same root cause independently, in a report that Duplicates closed in favour of the canonical one.
- `tool`: the scanner or AI tool, by name, and by version when it has one, on the same advisory.

The GitHub credit field holds the person; the line in the Credits section holds person and tool.

When a person is credited, the line holds the person and the tool together, in the advisory text and the release notes. The tool is never dropped, moved to another line or left to a footnote:

- `Jane Doe (finder), using ExampleScanner 2.1`
- `Jane Doe (reporter), using ExampleLLM 4`
- `Jane Doe (finder), no AI or scanner used`
- `Jane Doe (co-reporter), using AI`

If the same advisory has several reporters, each one gets their own line with their own tool. When the tool is not known, the line says `using AI` until the reporter names it. When a disclosure turns out to be wrong, before or after publication, a maintainer corrects the line; undisclosed AI use found is written as `using AI`.

A report with neither a runnable reproducer nor a ruleset and input the maintainers ran successfully gets no credit and does not start the disclosure period. When one report or one reporter covers several findings, `finder` is given per finding the person reproduced; the other findings get `reporter`.

## Reporting Policy

AI tools and scanners find real bugs, and they also produce reports that sound professional but have no working exploit. We judge a report by what a maintainer can run, not by who or what wrote it.

### Core Principles

1. **Verification over verbiage.** A report with neither a reproducer nor a ruleset and input written in its text is returned once for completion; if it still lacks both, it is invalid and gets no credit.
2. **AI disclosure.** State which AI tool or scanner produced or helped with the report, with name and version. AI-assisted reports are accepted. Undisclosed AI use found is written into the credit line. Claims that the reproducer does not support are ignored: the maintainers score what the reproducer shows. The grounds for closing a report as invalid are listed only under Invalid report.
3. **Impact over theory.** Show how the bug affects confidentiality, integrity or availability in a real scenario. Speculative impact is not enough. A reproducer that uses the reference configuration and one generic rule is a real scenario.
4. **No "paper CVEs".** A CVE needs a vulnerability that passes the Classification Rules. Reports that are hallucinations or that cannot be reproduced get none.

5. **Automated reports.** Reports from automated scanners are accepted through GitHub private vulnerability reporting and follow the same Report Format. The scanner's own severity is not used: the Classification Rules and the Severity table decide. A report that shows a defect and fails the Classification Rules is a bug. It is closed there and moved to a public issue, subject to the hold in Batches step 1.

### Report Format

Every report uses these headings, in this order, with these names. A report that skips a heading, renames it or leaves it empty is returned once for completion; Invalid report decides what happens next. The format lets a maintainer check a report in minutes, and lets anyone, human or agent, show that they followed this policy.

```
## Summary
One or two sentences: what breaks and where (file and function).

## Affected versions
Exact versions tested (for example v3.8.1 and main at commit abc1234), and whether older ones were tested.

## Configuration
The exact directives and rules, as text that can be pasted into a file. Write "default engine" if none are needed, or "default engine plus the generic ruleset below" followed by the rules.

## Reproducer
A self-contained script or Go test that runs against a released version, with the exact command and the exact output that shows the bug. The output must be real, copied from a run.

## Impact
What an attacker who sends only request or response data (or, under rule 4(i), a tenant's configuration) achieves. Name the kind: bypass, hidden content, unenforced verdict, log forgery, lost log entry, cross-transaction write, tenant boundary, returned data, crash, or CPU or memory cost. For a cost, give the figures of Classification check item 6.

## Classification check
Answer each item in order, with one line of evidence:
1. Rule 1: is the feature labelled experimental in the repository text of the latest release in which the reproducer shows the defect? Yes or no.
2. Rule 2: name the clause that applies, (a) to (e), or state "none".
3. Rule 3: is every form in the reproducer's configuration documented? Name the document for each form.
4. Rule 4: which sub-test holds, (a) to (k)? Give its evidence: (a) the documentation sentence; (b) the standard's section; (c) the variable and the Flag that is not set; (d) the parser and its citation; (e) the figures of item 6; (f) the delimiter and the reader that parses it; (g) the interruption and the bytes that still reached; (h) the two transactions; (i) the two instances; (j) the rule and the missing entry; (k) the data returned.
5. Rule 5: which reachability condition holds: (a) default engine, (b) reference configuration, (c) Deployment list or a documented option, (d) score of 5.0 or more, (e) tenant boundary? List every non-generic item in the configuration, every element beyond the default engine, and every log format; a log type is a sink and needs no listing.
6. Figures. For a cost finding: the input size, the CPU cost and its baseline, the peak heap, and both ratios, each the mean of ten runs. For a race: the number of successful runs out of ten, and out of 1000 when fewer than nine of ten succeed. Otherwise "none".

## Proposed severity
The CVSS 3.1 vector, and the row of the Severity table that it matches, or "no row".

## Disclosure
- Reporter: name and contact.
- Tool: the AI tool or scanner, with name and version, or "none".
- Reproduced by: the name of the person who ran the reproducer, or "nobody".
- Public: whether any part of the issue is already public (issue, PR, post), with links.
- Other reporters: whether the issue was found by someone else or sent to other projects.

## Attestation
One of these two lines, copied exactly, signed with the reporter's name:
"I ran the reproducer above myself, the output is real, and I wrote or checked every statement in this report."
"I did not run the reproducer myself. The person named in Reproduced by ran it, or nobody did."
```

An agent that files a report on behalf of a person must leave `Reproduced by` and `Attestation` for the person to complete. A report with an `Attestation` that the person did not write is credited to the tool alone; the disclosure period starts when the maintainers' run succeeds.

The maintainers check the `Classification check` answers against the repository. A wrong answer is corrected by the maintainers and the report is classified under the corrected answer. A wrong answer never closes a report.
