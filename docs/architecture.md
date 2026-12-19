# Architecture notes

This page goes one level deeper than the README: how data moves, what each module trusts, and how
the tool protects itself.

## Data flow

1. `scope.load_signed` reads the TOML bytes and the `.sig` file, checks the HMAC over the exact bytes,
   then parses. Parsing happens only after the signature passes, so a tampered file is never even
   interpreted.
2. `Workspace.init` copies the signed pair into the workspace and logs `workspace.init` with the
   scope's SHA-256. `Workspace.open` repeats the signature check every time.
3. Collection runs through `ScopeGuard`:
   - `recon.scan` asks the guard once per target (`discovery`, live). The guard returns the pinned
     addresses; the scanner connects only to those, and drops ports the scope does not list.
   - `Workspace.import_file` asks the guard about every host in a file (`import`, offline, so the
     clock is not checked, but a warning is raised if the data was collected outside the window).
4. Raw input goes into `EvidenceLocker` before anything is parsed into state. Every host and service
   carries a source tag such as `nmap:E-0001`, which is how findings later cite evidence.
5. `rules.evaluate` produces findings per service; `rules.merge` correlates them with imported
   findings by `(issue_key, host, port)`, keeps the highest CVSS, unions sources, evidence and
   references, and raises confidence when a stronger source agrees.
6. `graph.build` turns hosts, scope segments and capability-bearing findings into the attack graph;
   `chokepoints` and `minimal_fix_set` re-run the shortest-path search with findings removed.
7. `report.write_reports` renders everything, re-verifies the audit chain and evidence hashes, and
   logs the SHA-256 of every file it wrote.

## Trust boundaries

| Input | Treated as | Protections |
|---|---|---|
| Scope file | Authoritative only if signed | HMAC over exact bytes, re-checked on every open; broad ranges refused; crown jewels must be in scope |
| DNS answers | Untrusted | All answers must be in scope; addresses pinned; out-of-scope names never resolved |
| Network responses (banners, HTTP) | Untrusted | Size limits, timeouts, no parsing beyond regexes and `HTMLParser`; HTML-escaped in reports |
| Scanner files | Untrusted | DTD/entity refusal, size cap, out-of-scope hosts dropped, malformed lines skipped with warnings |
| Report viewers | Must be protected from the above | Markdown table cells escaped; HTML renderer escapes all text before adding its own markup; links limited to Markdown syntax we emit |

## The audit chain

Each record is `{seq, ts, event, data, prev, hash}` where `hash = SHA-256(canonical JSON of the record
without hash)` and `prev` is the previous record's hash (64 zeros for the first). Verification walks
the file and checks sequence, linkage and each hash. Recomputing a modified record's hash does not
help an attacker, because the next record still points at the old hash. An attacker who rewrites
the entire tail can produce a valid chain, which is why the report prints the head hash: copy it into
the engagement's ticket or e-mail at the end of each day and the log becomes externally anchored.

## Graph model

```text
attacker ──reachable──▶ svc:<ip>:<port> ──finding (code-execution)──▶ foothold:<ip> ──▶ data:<ip>
foothold:<a> ──pivot (segment rules)──▶ svc:<b>:<port> ──finding (data-access)──▶ data:<b>
```

- Segment reachability: the attacker reaches services on `exposed` segments; a foothold reaches its
  own segment and the segments in `can_reach`. Hosts outside every segment are treated as reachable,
  which over-states risk rather than hiding it.
- Path enumeration is a bounded depth-first search (depth 12, 20 000 steps), de-duplicated by the set
  of findings used, with dominated paths removed. The best path uses Dijkstra and is exact.
- The fix set is greedy: each round picks the finding whose removal cuts off the most crown jewels,
  then removes the most exposure. Greedy set cover is not always optimal, but it is explainable,
  which matters more in a client report, and it matches the optimum on the demo and test graphs.

## What the scanner will and will not do

| Will | Will not |
|---|---|
| Full TCP connect, read what the service sends first | SYN, FIN, Xmas or fragmented scans |
| One `HEAD /` to a silent port, one TLS hello if still silent | Probe Redis, Memcached, Elasticsearch, MongoDB or Docker ports with anything |
| One `GET /` to identified web services | Crawl, fuzz, brute force or send payloads |
| Identify itself in the User-Agent | Spoof, decoy, randomise or evade |
