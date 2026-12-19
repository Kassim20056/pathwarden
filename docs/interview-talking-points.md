# Interview talking points

Notes for explaining Pathwarden in an interview. Each point is a short answer followed by what to
show if there is a screen.

## The one-minute pitch

"Pathwarden is a toolkit for authorised penetration tests. It enforces the signed scope before any
packet leaves, correlates Nmap, Nessus and Nuclei with its own checks, turns findings into attack
paths towards the systems the client cares about, and tells them the smallest set of fixes that
breaks every path. Every claim in the report cites hashed evidence and a tamper-evident audit log,
which comes from my digital forensics background."

Show: `python -m pathwarden demo demo-out`, then section 1 and 3 of `docs/sample-report.md`.

## Likely questions

**Why build scope enforcement into the tool instead of trusting the tester?**
Most scope incidents are mistakes, not malice: a typo in a range, a DNS record that moved to a
third party, a scanner config reused from another job. Making the signed scope the only route to the
network turns those mistakes into refusals. Show `test_out_of_scope_target_gets_no_packets`, where a
listener on 127.0.0.2 receives zero connections.

**How do you stop DNS from moving the scan?**
Resolve once, require every answer to be in scope, refuse the whole name otherwise, and connect to
the pinned addresses. Show `test_hostname_resolving_outside_scope_is_refused`.

**How is the attack-path likelihood calculated, and is it accurate?**
CVSS exploitability over its maximum, scaled by preconditions and confidence, multiplied along the
path, so the best path is a shortest path on −log p. It is a ranking, not a prediction, and the report
says that. The value is in comparing paths and fixes, not in the absolute number.

**What is the fix-first plan?**
For each finding, remove its edges and recompute the best path to every crown jewel. The greedy fix
set keeps removing the finding that cuts off the most crown jewels. In the demo, two of 22 findings
(Redis authentication, SMB signing on the workstation) close every path, which is what a CISO wants
on page one.

**How do you avoid false positives from version checks?**
Distribution packages backport fixes without changing the version string, so a match on an Ubuntu or
RHEL build is marked tentative and lowers the path likelihood. A Nuclei template that actively
confirms the CVE upgrades it to confirmed. Show PW-005 (tentative regreSSHion) and PW-006 (confirmed
by Nuclei) in the sample report.

**Why is the audit log hash-chained, and what are its limits?**
Each record includes the previous record's hash, so editing, deleting or reordering breaks
verification, even if the edited record's own hash is recomputed. Someone who rewrites the whole tail
can rebuild a valid chain, so the head hash goes into the report and should be sent to the client
daily to anchor it externally.

**How did you test a network scanner without scanning anyone?**
Throwaway servers on the loopback interface: HTTP, SSH and FTP banners, a silent port and a self-signed
TLS server built with openssl in the test. CI also scans a disposable nginx container that the
workflow starts itself.

**What security did you apply to the tool itself?**
XML importers refuse DTDs and entities (XXE, billion laughs), all network and file input has size
limits, report text is escaped so a malicious banner cannot inject HTML, evidence files are stored
read-only and re-hashed, and the scope is re-verified every time a workspace opens.

**What would you do next?**
Asymmetric scope signatures so the client signs and the tester only verifies, credential and trust
edges in the graph (shared local admin, delegation), and a live vulnerability feed with CISA KEV
raising likelihood.

## Numbers to remember

- About 3,400 lines of Python, standard library only, Python 3.11+.
- 91 tests, including live loopback scans and tamper tests.
- Demo: 5 in-scope hosts, 13 services, 22 findings, 2 out-of-scope hosts discarded, 2 fixes cut every path.
