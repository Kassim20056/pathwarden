# Pathwarden

[![tests](https://github.com/Kassim20056/pathwarden/actions/workflows/tests.yml/badge.svg)](https://github.com/Kassim20056/pathwarden/actions/workflows/tests.yml)

**A scope-enforced engagement toolkit for authorised penetration testers.** Pathwarden takes a pentest
from signed rules of engagement to a client-ready report: it refuses to touch anything outside the
signed scope, correlates findings from Nmap, Nessus, Nuclei and its own polite scanner, chains them
into attack paths towards the client's crown-jewel systems, works out which few fixes break every
path, and writes a report in which every claim cites hashed evidence and a tamper-evident audit log.

Built by Kassim Galeb Mahamound, BSc Computer Science (Digital Forensics), Asia Pacific University.
Python 3.11+, standard library only, 91 tests, runs offline.

```text
$ python -m pathwarden demo demo-out
imported lab-nmap.xml: 5 host(s) kept, 1 dropped as out of scope
imported lab-nessus.nessus: 2 host(s) kept, 1 dropped as out of scope
imported lab-nuclei.jsonl: 1 host(s) kept, 1 dropped as out of scope
22 findings; fix first: PW-004, PW-014
wrote demo-out/reports/PW-DEMO-2026-001-report.md
...
```

Read the generated report: **[docs/sample-report.md](docs/sample-report.md)** (it renders on GitHub,
attack-path diagram included).

## Why it exists

Three things go wrong on real engagements, and most tooling ignores all three.

1. **Scope drift.** A typo in a CIDR, a DNS name that now points at someone else's cloud server, a
   scanner given a /24 too many. Testing an unauthorised system is a legal problem, not a technical
   one. Pathwarden makes the signed scope the only gate to the network: refused targets never
   receive a packet, and out-of-scope data in imported scanner files is discarded and listed.
2. **Finding lists without context.** A scanner says "Redis without authentication, Critical" and
   "vsftpd 2.3.4, Critical" on different hosts. A client needs to know that together they put the
   patient database one pivot away from the DMZ, and that fixing one of them is enough. Pathwarden
   builds the attack graph and answers that question directly.
3. **Reports nobody can check.** Pathwarden keeps every raw artefact in an evidence locker with
   SHA-256 hashes, cites evidence IDs on every finding, and records every decision in a hash-chained
   audit log. The report states that the log and the evidence verified when it was generated.

## What it does

| Stage | What happens | Module |
|---|---|---|
| Rules of engagement | TOML scope file: networks, domains, exclusions, ports, time window, allowed activities, rate limits, crown jewels and network segments. HMAC-SHA256 signed; any edit after signing stops all work. Refuses ranges broader than /16 unless explicitly allowed. | `scope.py` |
| Scope guard | Every target is checked before contact. Hostnames are resolved once and *every* address must be in scope; the scanner then connects to the pinned addresses, so DNS changes cannot redirect it. Live activity is also bound to the engagement window. | `guard.py` |
| Audit log | Append-only JSON Lines where each record carries the hash of the previous one. Edits, deletions and reordering are detected, even if the attacker recomputes the edited record's own hash. | `audit.py` |
| Discovery | Polite TCP connect scanner: reads banners, sends at most one `HEAD` probe and one TLS hello to a silent port, checks HTTP security headers and certificate trust. Never probes datastores, never SYN scans, no evasion. Rate and concurrency come from the scope. | `recon.py` |
| Import | Nmap XML, Nessus v2, Nuclei JSONL and Pathwarden's own scans. XML with entity declarations (XXE, billion laughs) is refused. Out-of-scope hosts are dropped and recorded. | `ingest/` |
| Findings | 20 checks (known-vulnerable versions, cleartext protocols, unauthenticated datastores, SMB signing and SMBv1, exposed remote admin, HTTP headers, directory listing, TLS trust and legacy protocols). Each finding gets a CVSS v3.1 score from a calculator implemented from the FIRST specification, CWE, MITRE ATT&CK, remediation and the exact observation. | `rules.py`, `cvss.py` |
| Correlation | One finding per issue, host and port across all tools. A Nessus plugin and Pathwarden's own check merge; a Nuclei template that actively confirms a CVE upgrades a banner-based match from *tentative* to *confirmed*. | `rules.merge` |
| Attack paths | Graph of reachable services, footholds and data. Network segments from the scope decide who can reach whom. Edge likelihood comes from CVSS exploitability, preconditions and confidence; best paths via Dijkstra on `-log(p)`. | `graph.py` |
| Fix-first plan | Removes each finding in turn to measure how much exposure of each crown jewel it removes, then greedily builds the smallest fix set that cuts every path. | `graph.chokepoints`, `graph.minimal_fix_set` |
| Evidence | Read-only copies of every artefact with SHA-256, size and time, re-verified at report time. | `evidence.py` |
| Reporting | Markdown (with a Mermaid attack-path diagram), single-file HTML (works offline; only the diagram loads Mermaid from a CDN), JSON, CSV for ticketing, and a MITRE ATT&CK Navigator layer. | `report.py` |
| Retest | `pathwarden diff` lists fixed, persisting and new findings between two workspaces. | `diff.py` |

## Architecture

```mermaid
flowchart LR
    S[/"scope.toml + .sig<br/>(signed rules of engagement)"/] --> G{{"Scope guard"}}
    subgraph Collect
        R["Polite scanner"]
        N["Nmap XML"]
        E["Nessus v2"]
        U["Nuclei JSONL"]
    end
    R -- "every target asked first" --> G
    N & E & U -- "every host checked on import" --> G
    G -- "refusals + decisions" --> A[("Hash-chained<br/>audit log")]
    G -- "in-scope data" --> V[("Evidence locker<br/>SHA-256 manifest")]
    V --> M["Normalised hosts<br/>and services"]
    M --> F["Rule engine<br/>CVSS 3.1 · CWE · ATT&CK"]
    F --> C["Cross-tool correlation<br/>and confidence"]
    C --> P["Attack graph<br/>paths · chokepoints · fix set"]
    P --> O["Reports: MD · HTML · JSON<br/>CSV · ATT&CK layer"]
    A -. "verified at report time" .-> O
    V -. "re-hashed at report time" .-> O
```

The workspace keeps everything for one engagement in one folder:

```text
<workspace>/
  scope.toml, scope.toml.sig   copied at init, re-verified every time the workspace opens
  audit.jsonl                  every decision and action, hash-chained
  evidence/                    read-only artefacts + manifest.json
  state.json                   hosts, findings, attack paths, fix plan
  attack-graph.dot             full graph for Graphviz
  reports/                     generated outputs
```

## How attack-path likelihood works

Each finding that grants a capability becomes an edge. Its probability is

```text
p = (CVSS exploitability sub-score / 3.887) × path_factor × confidence weight
```

where 3.887 is the highest exploitability CVSS v3.1 allows (AV:N/AC:L/PR:N/UI:N),
`path_factor` encodes known preconditions (CVE-2021-42013 needs mod_cgi for code execution: 0.6;
SMB relay needs a relayable privileged authentication: 0.25; regreSSHion is a slow race: 0.5) and the
confidence weight is 1.0 for confirmed, 0.9 for firm and 0.6 for tentative findings. A path's
likelihood is the product of its edges, so the most likely path is the shortest path on `-log(p)`.
Paths whose findings are a strict superset of a likelier path's are dropped as adding nothing.

These numbers rank paths against each other. They are not predictions, and the report says so.

In the demo the patient database is reachable at 81% (vsftpd backdoor in the DMZ, then
unauthenticated Redis), and the workstation at 20% (any DMZ foothold, then SMB relay). Fixing Redis
authentication and requiring SMB signing on the workstation cuts every path, which is the
first thing the client reads.

## Quick start

```bash
git clone https://github.com/Kassim20056/pathwarden.git
cd pathwarden
python -m pathwarden demo demo-out                    # full pipeline on the synthetic lab
pip install pytest && pytest -q                       # 91 tests, including live loopback scans
```

A real engagement:

```bash
python -m pathwarden keygen engagement.key                       # keep this off shared folders
python -m pathwarden scope sign scope.toml --key-file engagement.key --signer "Client CISO, email 2026-12-01"
python -m pathwarden scope check scope.toml 10.20.0.5 vpn.client.example --key-file engagement.key
python -m pathwarden init ws --scope scope.toml --key-file engagement.key
python -m pathwarden scan ws 10.20.0.5 web.client.example --ports 1-1024 --key-file engagement.key
python -m pathwarden import ws nmap.xml scan.nessus nuclei.jsonl --key-file engagement.key
python -m pathwarden analyze ws --key-file engagement.key
python -m pathwarden report ws --key-file engagement.key
python -m pathwarden verify ws --key-file engagement.key        # audit chain + evidence hashes
python -m pathwarden diff ws-initial ws-retest                   # after remediation
```

The key can also come from the `PATHWARDEN_SCOPE_KEY` environment variable. Exit codes: `0` success,
`1` error, `2` something was refused by the scope, `3` the audit log or evidence failed verification.

### Scope file

```toml
[engagement]
id = "PW-DEMO-2026-001"
client = "Harbor Diagnostics Lab (fictional)"
tester = "Kassim Galeb Mahamound"
authorised_by = "Lab owner (synthetic engagement)"
start = "2026-12-01T00:00:00Z"
end = "2027-03-31T23:59:59Z"

[targets]
include = ["192.0.2.0/24", "*.harbor.example"]
exclude = ["192.0.2.254"]
ports = "1-1024,3306,3389,5432,6379,8080,8443"

[rules]
allowed_activities = ["discovery", "service-detection", "http-checks"]
max_rate = 20            # connections per second
max_concurrency = 32

[[crown_jewels]]
host = "192.0.2.20"
label = "Patient results database"

[[segments]]              # optional; without segments the network is treated as flat
name = "dmz"
networks = ["192.0.2.0/28"]
exposed = true            # reachable from the tester's starting position
can_reach = ["internal"]
```

## Testing

91 tests in `tests/`:

- **Unit:** CVSS scores checked against the FIRST calculator, scope parsing and signature tampering,
  guard decisions (pinning, rebinding, window, ports, activities), audit-chain tamper cases, importers
  (including XXE and entity-expansion payloads), every rule, graph maths and the fix-set algorithm.
- **Live lab (`test_lab.py`):** throwaway servers on `127.0.0.1` (HTTP with directory listing, SSH
  and FTP banners, a silent port, a self-signed TLS server built with `openssl`). The tests check
  what the scanner identifies, that a silent service receives exactly one HTTP probe and one TLS
  hello, that a tripwire listener on `127.0.0.2` (out of scope) receives **zero** connections, that a
  closed window blocks scanning, that unlisted ports are never touched and that the rate limit holds.
- **End to end:** the demo pipeline, report contents, HTML escaping of hostile text, evidence and
  scope tampering, the CLI and retest diffs.

CI runs lint, the tests on Python 3.11 to 3.13, a reproducibility check on the sample data, the
demo, and a live scan of a disposable nginx container the workflow itself starts
(`scripts/lab-scan.sh`).

## Responsible use

Pathwarden is for **authorised** security testing: engagements with written permission from the
system owner, your own lab, or training ranges that invite testing. It deliberately contains no
exploits, no payloads, no credential attacks and no evasion. It identifies and explains; it does not
break in.

- Get written authorisation that names the targets and the window before you run a scan, and put
  exactly that in the scope file. The signature records who approved it.
- The scope guard is a safety net, not permission. A target being "in scope" in a file you wrote
  yourself proves nothing to anyone else.
- Keep the signing key away from the machine and folders the scans run from, so the scope cannot be
  quietly widened during testing.
- Treat workspaces as confidential client data. `.gitignore` excludes workspaces and keys; never
  commit real evidence.

All bundled data is synthetic. The client is fictional and the addresses come from the RFC 5737
documentation ranges.

## Design decisions

- **Standard library only.** A pentester's laptop on a client network may have no internet access;
  `pip install` should never be a blocker. TOML (`tomllib`), XML, HMAC, asyncio and SSL are all in
  Python's standard library.
- **HMAC rather than public-key signatures.** It needs no third-party crypto. The trade-off is that
  the verifier holds the signing key; asymmetric signatures (Ed25519 via `minisign` or Sigstore) are
  listed under future work.
- **Honest confidence.** Version-based matches on distribution builds (Ubuntu, Debian, RHEL) are
  marked *tentative*, because distributions backport fixes without changing version numbers. An
  active check (Nuclei) upgrades them to *confirmed*. The likelihood model uses that confidence.
- **Refuse whole names, not addresses.** If any address a hostname resolves to is out of scope, the
  whole name is refused. Scanning "the in-scope half" of a name is how scope incidents happen.
- **Out-of-scope data is listed, not silently ignored.** It tells the client their scanner
  configuration or DNS needs attention, and shows the tester behaved.

## Future work

- Ed25519 scope signatures and a client-side approval flow.
- Credential and trust-relationship edges (shared local admin, Kerberos delegation) in the graph.
- A versioned vulnerability feed (OSV, NVD, CISA KEV) in place of the small built-in table, with KEV
  status raising edge likelihood.
- Burp Suite and OpenVAS importers.
- An interactive HTML graph view.

## Repository layout

```text
pathwarden/          the package (scope, guard, audit, recon, ingest, rules, cvss, graph, evidence, report, cli)
samples/             synthetic lab: signed scope, Nmap, Nessus and Nuclei files, and their generator
docs/                sample report (MD and HTML), findings JSON, ATT&CK layer, Graphviz graph,
                     architecture notes and interview talking points
scripts/lab-scan.sh  live end-to-end run against a local service you own
tests/               91 tests
```

## License

MIT, see [LICENSE](LICENSE).
