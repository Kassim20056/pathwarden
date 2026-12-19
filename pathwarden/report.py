"""Report generation: Markdown (renders on GitHub), self-contained HTML, JSON and CSV.

The report is written for two readers. The executive summary and the fix-first
plan answer "how bad is it and what do we do on Monday"; the detailed findings,
attack paths, evidence manifest and audit appendix let a technical reader check
every claim.
"""

from __future__ import annotations

import csv
import html
import io
import json
import re
from collections import Counter
from datetime import UTC, datetime
from pathlib import Path

from pathwarden import __version__, audit
from pathwarden.models import SEVERITY_ORDER

SEVERITIES = ("Critical", "High", "Medium", "Low", "Info")


def _cell(text) -> str:
    return str(text).replace("|", "\\|").replace("\n", " ")


def _attack_link(tid: str) -> str:
    return f"[{tid}](https://attack.mitre.org/techniques/{tid.replace('.', '/')}/)"


def _cwe_link(cwe: str) -> str:
    num = cwe.split("-")[-1]
    return f"[{cwe}](https://cwe.mitre.org/data/definitions/{num}.html)"


def build_markdown(ws) -> str:
    scope = ws.scope
    a = ws.state.get("analysis") or {}
    findings = a.get("findings", [])
    by_id = {f["id"]: f for f in findings}
    hosts = ws.state.get("hosts", [])
    counts = Counter(f["severity"] for f in findings)
    ok, n, msg = audit.verify(ws.root / "audit.jsonl")
    evidence_problems = ws.evidence.verify()
    now = datetime.now(UTC).strftime("%Y-%m-%d %H:%M UTC")
    out: list[str] = []
    w = out.append

    w(f"# Penetration test report: {scope.client}")
    w("")
    w(f"| Engagement | {_cell(scope.engagement_id)} |")
    w("|---|---|")
    w(f"| Client | {_cell(scope.client)} |")
    w(f"| Tester | {_cell(scope.tester)} |")
    w(f"| Authorised by | {_cell(scope.authorised_by)} |")
    w(f"| Testing window | {scope.start:%Y-%m-%d} to {scope.end:%Y-%m-%d} |")
    w(f"| Scope file SHA-256 | `{scope.sha256}` |")
    w(f"| Report generated | {now} by Pathwarden {__version__} |")
    w("")

    # ---------------------------------------------------------------- summary
    w("## 1. Executive summary")
    w("")
    worst = next((s for s in SEVERITIES if counts.get(s)), None)
    services = sum(len(h["services"]) for h in hosts)
    w(
        f"We assessed {len(hosts)} in-scope hosts exposing {services} network services and recorded "
        f"{len(findings)} findings"
        + (f", the most serious rated **{worst}**." if worst else ".")
    )
    w("")
    w("| Severity | " + " | ".join(SEVERITIES) + " |")
    w("|---|" + "---|" * len(SEVERITIES))
    w("| Findings | " + " | ".join(str(counts.get(s, 0)) for s in SEVERITIES) + " |")
    w("")
    targets = a.get("targets", {})
    jewels = [(t, v) for t, v in targets.items()]
    reachable = [(t, v) for t, v in jewels if v["best_probability"] > 0]
    if scope.crown_jewels:
        if reachable:
            w(
                f"**{len(reachable)} of {len(jewels)} crown-jewel assets can be reached by chaining the findings "
                "below.** The most likely route to each:"
            )
            w("")
            for _t, v in reachable:
                best = v["paths"][0] if v["paths"] else None
                if best:
                    chain = ", then ".join(best["steps"])
                    w(f"- **{v['label']}** (likelihood {v['best_probability']:.0%}): {chain}.")
            w("")
        else:
            w("No chain of findings reaches the crown-jewel assets named in the scope.")
            w("")
    plan = a.get("fix_plan", [])
    if plan and scope.crown_jewels:
        ids = [p["finding"] for p in plan]
        names = ", ".join(f"{i} ({by_id[i]['title']})" for i in ids if i in by_id)
        w(
            f"Fixing **{len(ids)} finding{'s' if len(ids) != 1 else ''}** cuts every attack path we found to the "
            f"crown jewels: {names}. Section 3 explains the order."
        )
        w("")
    if ws.state.get("out_of_scope"):
        distinct = len({d["host"] for d in ws.state["out_of_scope"]})
        w(
            f"Scanner output contained data on {distinct} host{'s' if distinct != 1 else ''} outside the authorised "
            f"scope ({len(ws.state['out_of_scope'])} record(s) across all sources). That data was discarded on import "
            "and is listed in Appendix B."
        )
        w("")

    # ---------------------------------------------------------------- paths
    w("## 2. Attack paths to crown jewels")
    w("")
    if a.get("mermaid"):
        w("Thick arrows are findings an attacker exploits, labelled with the finding and its estimated success "
          "probability. Thin arrows are network reachability. Red nodes are crown-jewel assets.")
        w("")
        w("```mermaid")
        w(a["mermaid"])
        w("```")
        w("")
        for _t, v in jewels:
            w(f"### {v['label']}")
            w("")
            if not v["paths"]:
                w("No path found.")
                w("")
                continue
            w("| # | Likelihood | Chain |")
            w("|---|---|---|")
            for i, p in enumerate(v["paths"], 1):
                w(f"| {i} | {p['probability']:.0%} | {_cell(' → '.join(p['steps']))} |")
            w("")
    else:
        w("No attack path could be built from the findings.")
        w("")
    w("Likelihoods come from each finding's CVSS exploitability metrics, scaled for known preconditions and "
      "detection confidence, and multiplied along the chain. They rank paths against each other; they are not "
      "absolute predictions.")
    w("")

    # ---------------------------------------------------------------- plan
    w("## 3. Fix-first plan")
    w("")
    chokes = a.get("chokepoints", [])
    if chokes:
        w("Each row shows what fixing one finding on its own does to the attack paths above.")
        w("")
        w("| Finding | Title | Crown jewels cut off | Risk reduction |")
        w("|---|---|---|---|")
        for c in chokes:
            f = by_id.get(c["finding"], {})
            cut = ", ".join(targets.get(t, {}).get("label", t) for t in c["targets_cut_off"]) or "none alone"
            w(f"| {c['finding']} | {_cell(f.get('title', ''))} | {_cell(cut)} | {c['risk_reduction']:.2f} |")
        w("")
    if plan:
        w("Recommended order to close every path (greedy minimal fix set):")
        w("")
        for i, step in enumerate(plan, 1):
            f = by_id.get(step["finding"], {})
            left = sum(1 for v in step["remaining_exposure"].values() if v > 0)
            total = len(step["remaining_exposure"])
            after = "no crown jewel is reachable any more" if left == 0 else f"{left} of {total} crown jewels still reachable"
            w(f"{i}. **{step['finding']}** {f.get('title', '')}: afterwards {after}.")
        w("")
    w("After the path-breaking fixes, work through the remaining findings by severity (section 4).")
    w("")

    # ---------------------------------------------------------------- findings table
    w("## 4. Findings")
    w("")
    w("| ID | Severity | CVSS | Title | Location | Confidence |")
    w("|---|---|---|---|---|---|")
    for f in findings:
        w(f"| [{f['id']}](#{f['id'].lower()}) | {f['severity']} | {f['cvss_score']:.1f} | {_cell(f['title'])} | "
          f"{f['location']} | {f['confidence']} |")
    w("")
    for f in findings:
        host = next((h for h in hosts if h["ip"] == f["host"]), None)
        name = f" ({host['hostnames'][0]})" if host and host["hostnames"] else ""
        w(f"### {f['id']}")
        w("")
        w(f"**{f['title']}**")
        w("")
        w(f"| Severity | {f['severity']} ({f['cvss_score']:.1f}) |")
        w("|---|---|")
        w(f"| CVSS v3.1 | `{f['cvss_vector']}` |")
        w(f"| Affected | {f['location']}{_cell(name)} |")
        if f["cves"]:
            w(f"| CVE | {', '.join(f['cves'])} |")
        if f["cwe"]:
            w(f"| CWE | {', '.join(_cwe_link(c) for c in f['cwe'])} |")
        if f["attack"]:
            w(f"| MITRE ATT&CK | {', '.join(_attack_link(t) for t in f['attack'])} |")
        w(f"| Confidence | {f['confidence']} |")
        w(f"| Detected by | {', '.join(s.split(':')[0] for s in f['sources'])} |")
        if f["evidence"]:
            w(f"| Evidence | {', '.join(f['evidence'])} |")
        w("")
        w(f["description"])
        w("")
        if f["proof"]:
            w("Observation:")
            w("")
            w("```text")
            w(f["proof"].strip()[:1500])
            w("```")
            w("")
        w(f"**Remediation.** {f['remediation']}")
        w("")
        if f["references"]:
            w("References: " + ", ".join(f["references"][:4]))
            w("")

    # ---------------------------------------------------------------- scope & method
    w("## 5. Scope and method")
    w("")
    w("In scope: " + ", ".join([str(n) for n in scope.include_networks] + scope.include_domains) + ".")
    if scope.exclude_networks or scope.exclude_domains:
        w("")
        w("Excluded: " + ", ".join([str(n) for n in scope.exclude_networks] + scope.exclude_domains) + ".")
    w("")
    w(f"Authorised activities: {', '.join(sorted(scope.activities))}. Rate limit {scope.max_rate:g} connections "
      f"per second, at most {scope.max_concurrency} at once.")
    w("")
    w("Every target was checked against the signed scope file before any packet was sent or any imported data "
      "was accepted, and every decision is recorded in the hash-chained audit log (Appendix C).")
    w("")
    if ws.state.get("imports"):
        w("| Data source | Tool | Evidence | Hosts kept | Hosts dropped | Collected |")
        w("|---|---|---|---|---|---|")
        for imp in ws.state["imports"]:
            w(f"| {_cell(imp['file'])} | {imp['tool']} | {imp['evidence']} | {imp['hosts_in_scope']} | "
              f"{imp['hosts_dropped']} | {imp['collected'] or 'unknown'} |")
        w("")
    for warn in ws.state.get("warnings", []):
        w(f"- Warning: {warn}")
    if ws.state.get("warnings"):
        w("")

    # ---------------------------------------------------------------- appendices
    w("## Appendix A. Host inventory")
    w("")
    w("| Host | Name | OS | Open services |")
    w("|---|---|---|---|")
    for h in hosts:
        svcs = ", ".join(
            f"{s['port']}/{s['name'] or '?'}" + (f" {s['product']} {s['version']}".rstrip() if s["product"] else "")
            for s in h["services"]
        )
        w(f"| {h['ip']} | {_cell(', '.join(h['hostnames']) or '-')} | {_cell(h['os'] or '-')} | {_cell(svcs)} |")
    w("")
    w("## Appendix B. Out-of-scope data discarded")
    w("")
    if ws.state.get("out_of_scope"):
        w("| Host | Source evidence | Reason |")
        w("|---|---|---|")
        for d in ws.state["out_of_scope"]:
            w(f"| {d['host']} | {d['evidence']} | {_cell(d['reason'])} |")
    else:
        w("None.")
    w("")
    w("## Appendix C. Evidence and audit integrity")
    w("")
    w("| Evidence | File | SHA-256 | Stored |")
    w("|---|---|---|---|")
    for item in ws.evidence.items:
        w(f"| {item['id']} | {_cell(item['original_name'])} | `{item['sha256'][:16]}…` | {item['collected']} |")
    w("")
    w(f"- Evidence re-hashed at report time: {'all match' if not evidence_problems else '; '.join(evidence_problems)}.")
    w(f"- Audit log: {'verified' if ok else 'FAILED'}, {msg}.")
    w(f"- Scope signature: {ws.signature.get('algorithm')} by {ws.signature.get('signer')} at {ws.signature.get('signed_at')}.")
    w("")
    return "\n".join(out)


# ------------------------------------------------------------------ HTML
_CSS = """
body{font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;color:#1f2933;line-height:1.5}
h1{border-bottom:3px solid #1f2933;padding-bottom:.3rem}h2{margin-top:2.5rem;border-bottom:1px solid #d9e2ec}
table{border-collapse:collapse;margin:1rem 0;width:100%}th,td{border:1px solid #d9e2ec;padding:.35rem .6rem;text-align:left;vertical-align:top}
th{background:#f0f4f8}code{background:#f0f4f8;padding:0 .25rem;border-radius:3px}pre{background:#0f172a;color:#e2e8f0;padding:1rem;overflow:auto;border-radius:6px}
pre code{background:none}.sev-Critical{color:#fff;background:#7b1e1e}.sev-High{color:#fff;background:#c0392b}.sev-Medium{background:#f5b041}.sev-Low{background:#aed6f1}.sev-Info{background:#e5e8e8}
.mermaid{background:#fff;border:1px solid #d9e2ec;border-radius:6px;padding:1rem}
"""


def _inline(text: str) -> str:
    text = html.escape(text, quote=False)
    text = re.sub(r"`([^`]+)`", r"<code>\1</code>", text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"\[([^\]]+)\]\(((?:https?://|#)[^)\s\"]+)\)", lambda m: f'<a href="{m.group(2)}">{m.group(1)}</a>', text)
    for sev in SEVERITIES:
        text = re.sub(rf"(?<![\w-]){sev}(?= \(|$)", f'<span class="sev-{sev}">{sev}</span>', text)
    return text


def markdown_to_html(md: str, title: str) -> str:
    lines = md.splitlines()
    body: list[str] = []
    i = 0
    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            lang = line[3:].strip()
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            if lang == "mermaid":
                body.append('<pre class="mermaid">' + html.escape("\n".join(block)) + "</pre>")
            else:
                body.append("<pre><code>" + html.escape("\n".join(block)) + "</code></pre>")
            continue
        m = re.match(r"^(#{1,4}) (.*)", line)
        if m:
            level = len(m.group(1))
            text = m.group(2)
            anchor = text.lower() if re.fullmatch(r"PW-\d+", text) else re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")
            body.append(f'<h{level} id="{anchor}">{_inline(text)}</h{level}>')
            i += 1
            continue
        if line.startswith("|"):
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                rows.append(lines[i])
                i += 1
            cells = [re.split(r"(?<!\\)\|", r.strip().strip("|")) for r in rows]
            table = ["<table>"]
            for j, row in enumerate(cells):
                if j == 1 and all(set(c.strip()) <= {"-", ":"} for c in row):
                    continue
                tag = "th" if j == 0 else "td"
                table.append("<tr>" + "".join(f"<{tag}>{_inline(c.strip().replace(chr(92) + '|', '|'))}</{tag}>" for c in row) + "</tr>")
            table.append("</table>")
            body.append("\n".join(table))
            continue
        if re.match(r"^(- |\d+\. )", line):
            ordered = bool(re.match(r"^\d+\. ", line))
            items = []
            while i < len(lines) and re.match(r"^(- |\d+\. )", lines[i]):
                items.append(re.sub(r"^(- |\d+\. )", "", lines[i]))
                i += 1
            tag = "ol" if ordered else "ul"
            body.append(f"<{tag}>" + "".join(f"<li>{_inline(it)}</li>" for it in items) + f"</{tag}>")
            continue
        if line.strip():
            para = [line]
            i += 1
            while i < len(lines) and lines[i].strip() and not re.match(r"^(#|\||```|- |\d+\. )", lines[i]):
                para.append(lines[i])
                i += 1
            body.append("<p>" + _inline(" ".join(para)) + "</p>")
            continue
        i += 1
    return (
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">"
        f"<title>{html.escape(title)}</title><style>{_CSS}</style>"
        '<script type="module">import mermaid from "https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.esm.min.mjs";'
        "mermaid.initialize({startOnLoad:true});</script></head><body>\n"
        + "\n".join(body)
        + "\n</body></html>\n"
    )


def findings_csv(findings: list[dict]) -> str:
    buf = io.StringIO()
    cols = ["id", "severity", "cvss_score", "cvss_vector", "title", "host", "port", "cves", "cwe", "attack",
            "confidence", "remediation", "evidence"]
    writer = csv.writer(buf)
    writer.writerow(cols)
    for f in findings:
        writer.writerow([";".join(f[c]) if isinstance(f[c], list) else f[c] for c in cols])
    return buf.getvalue()


def attack_layer(ws) -> dict:
    """MITRE ATT&CK Navigator layer: every technique an attacker could use here, scored by worst CVSS."""
    techniques: dict[str, dict] = {}
    for f in ws.state["analysis"]["findings"]:
        for tid in f["attack"]:
            t = techniques.setdefault(tid, {"score": 0.0, "ids": []})
            t["score"] = max(t["score"], f["cvss_score"])
            t["ids"].append(f["id"])
    return {
        "name": f"{ws.scope.engagement_id} exposure",
        "versions": {"attack": "16", "navigator": "5.1.0", "layer": "4.5"},
        "domain": "enterprise-attack",
        "description": f"Techniques enabled by findings in {ws.scope.engagement_id} ({ws.scope.client}). Score = worst CVSS.",
        "sorting": 3,
        "techniques": [
            {"techniqueID": tid, "score": round(v["score"], 1), "comment": ", ".join(v["ids"]), "enabled": True}
            for tid, v in sorted(techniques.items())
        ],
        "gradient": {"colors": ["#fff7bc", "#fe9929", "#cc0000"], "minValue": 0, "maxValue": 10},
        "legendItems": [],
        "showTechniqueCount": False,
    }


def write_reports(ws, formats=("md", "html", "json", "csv", "attack")) -> list[Path]:
    if not ws.state.get("analysis"):
        ws.analyze()
    outdir = ws.root / "reports"
    outdir.mkdir(exist_ok=True)
    md = build_markdown(ws)
    written = []
    base = f"{ws.scope.engagement_id}-report"
    if "md" in formats:
        p = outdir / f"{base}.md"
        p.write_text(md + "\n", encoding="utf-8")
        written.append(p)
    if "html" in formats:
        p = outdir / f"{base}.html"
        p.write_text(markdown_to_html(md, f"Penetration test report: {ws.scope.client}"), encoding="utf-8")
        written.append(p)
    if "json" in formats:
        p = outdir / f"{ws.scope.engagement_id}-findings.json"
        doc = {
            "engagement": ws.scope.engagement_id,
            "client": ws.scope.client,
            "scope_sha256": ws.scope.sha256,
            "generated": datetime.now(UTC).isoformat(timespec="seconds"),
            "findings": ws.state["analysis"]["findings"],
            "attack_paths": ws.state["analysis"]["targets"],
            "chokepoints": ws.state["analysis"]["chokepoints"],
            "fix_plan": ws.state["analysis"]["fix_plan"],
        }
        p.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
        written.append(p)
    if "csv" in formats:
        p = outdir / f"{ws.scope.engagement_id}-findings.csv"
        p.write_text(findings_csv(ws.state["analysis"]["findings"]), encoding="utf-8")
        written.append(p)
    if "attack" in formats:
        p = outdir / f"{ws.scope.engagement_id}-attack-layer.json"
        p.write_text(json.dumps(attack_layer(ws), indent=2) + "\n", encoding="utf-8")
        written.append(p)
    from pathwarden.evidence import sha256_file

    ws.audit.append("report", files=[{"file": p.name, "sha256": sha256_file(p)} for p in written])
    return written


def severity_rank(sev: str) -> int:
    return SEVERITY_ORDER.get(sev, 0)
