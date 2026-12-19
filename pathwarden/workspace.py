"""An engagement workspace ties scope, audit log, evidence and results together.

    <workspace>/
        scope.toml, scope.toml.sig   the signed rules of engagement (copied at init)
        audit.jsonl                  hash-chained log of every decision and action
        evidence/                    read-only artefacts plus manifest.json
        state.json                   normalised hosts, findings and analysis
        reports/                     generated reports

Opening a workspace re-verifies the scope signature every time, so a scope file
edited after signing stops all work.
"""

from __future__ import annotations

import ipaddress
import json
import shutil
from datetime import UTC, datetime
from pathlib import Path

from pathwarden import graph as graphmod
from pathwarden import ingest, recon, rules
from pathwarden.audit import AuditLog
from pathwarden.evidence import EvidenceLocker
from pathwarden.guard import ScopeGuard, system_resolver
from pathwarden.models import Finding, Host, finding_from_dict, host_from_dict, host_to_dict
from pathwarden.scope import Scope, ScopeError, load_signed


class Workspace:
    def __init__(self, root: Path, scope: Scope, signature: dict, resolver=system_resolver, clock=None):
        self.root = Path(root)
        self.scope = scope
        self.signature = signature
        self.audit = AuditLog(self.root / "audit.jsonl")
        self.guard = ScopeGuard(scope, self.audit, resolver=resolver, clock=clock)
        self.evidence = EvidenceLocker(self.root / "evidence", self.audit)
        self.state_path = self.root / "state.json"
        self.state = self._load_state()

    # ------------------------------------------------------------ lifecycle
    @classmethod
    def init(cls, root: Path, scope_path: Path, key: bytes, **kw) -> Workspace:
        root = Path(root)
        if (root / "scope.toml").exists():
            raise ScopeError(f"{root} is already a workspace")
        scope, signature = load_signed(scope_path, key)  # refuse before creating anything
        root.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(scope_path, root / "scope.toml")
        shutil.copyfile(Path(str(scope_path) + ".sig"), root / "scope.toml.sig")
        ws = cls(root, scope, signature, **kw)
        ws.audit.append(
            "workspace.init",
            engagement=scope.engagement_id,
            scope_sha256=scope.sha256,
            signer=signature.get("signer"),
            window=[scope.start.isoformat(), scope.end.isoformat()],
        )
        ws.save()
        return ws

    @classmethod
    def open(cls, root: Path, key: bytes, **kw) -> Workspace:
        root = Path(root)
        if not (root / "scope.toml").exists():
            raise ScopeError(f"{root} is not a Pathwarden workspace (run `pathwarden init` first)")
        scope, signature = load_signed(root / "scope.toml", key)
        return cls(root, scope, signature, **kw)

    def _load_state(self) -> dict:
        if self.state_path.exists():
            return json.loads(self.state_path.read_text(encoding="utf-8"))
        return {"hosts": [], "imported_findings": [], "imports": [], "out_of_scope": [], "warnings": [], "analysis": {}}

    def save(self) -> None:
        tmp = self.state_path.with_suffix(".tmp")
        tmp.write_text(json.dumps(self.state, indent=2, default=str) + "\n", encoding="utf-8")
        tmp.replace(self.state_path)

    # ------------------------------------------------------------ data
    def hosts(self) -> list[Host]:
        return [host_from_dict(h) for h in self.state["hosts"]]

    def _store_hosts(self, hosts: list[Host]) -> None:
        ordered = sorted(hosts, key=lambda h: (ipaddress.ip_address(h.ip).version, ipaddress.ip_address(h.ip)))
        self.state["hosts"] = [host_to_dict(h) for h in ordered]

    def import_file(self, path: Path) -> dict:
        path = Path(path)
        result = ingest.load(path)
        item = self.evidence.add_file(path, f"{result.tool}-output", f"{result.tool} output imported from {path.name}")
        tag = f"{result.tool}:{item['id']}"
        kept, dropped = [], []
        for host in result.hosts:
            decision = self.guard.check(host.ip, "import", live=False)
            if decision.allowed:
                kept.append(host)
            else:
                dropped.append({"host": host.ip, "reason": decision.reason, "evidence": item["id"]})
        kept_ips = {h.ip for h in kept}
        for host in kept:
            host.sources = [tag]
            for svc in host.services.values():
                svc.sources = [tag]
        findings = [f for f in result.findings if f.host in kept_ips]
        for f in findings:
            f.sources = [tag]
            f.evidence = [item["id"]]
        warnings = list(result.warnings)
        if result.started and result.started.tzinfo is None:
            result.started = result.started.replace(tzinfo=UTC)  # Nessus writes naive local times
        if result.started and not self.scope.in_window(result.started):
            warnings.append(
                f"{path.name}: data was collected on {result.started.isoformat()}, outside the authorised window"
            )
        existing = {h.ip: h for h in self.hosts()}
        for host in kept:
            if host.ip in existing:
                existing[host.ip].merge(host)
            else:
                existing[host.ip] = host
        self._store_hosts(list(existing.values()))
        self.state["imported_findings"].extend(f.to_dict() for f in findings)
        self.state["out_of_scope"].extend(dropped)
        self.state["warnings"].extend(warnings)
        summary = {
            "file": path.name,
            "tool": result.tool,
            "evidence": item["id"],
            "sha256": item["sha256"],
            "command": result.command,
            "hosts_in_scope": len(kept),
            "hosts_dropped": len(dropped),
            "findings": len(findings),
            "collected": result.started.isoformat() if result.started else None,
            "imported": datetime.now(UTC).isoformat(timespec="seconds"),
        }
        self.state["imports"].append(summary)
        self.audit.append("import", **{k: v for k, v in summary.items() if k != "imported"})
        self.save()
        return summary

    def scan(self, targets: list[str], ports: str | None = None, timeout: float = 2.0) -> dict:
        doc = recon.scan(self.guard, targets, ports=ports, timeout=timeout)
        stamp = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        tmp = self.root / f"scan-{stamp}.json"
        tmp.write_text(recon.dumps(doc), encoding="utf-8")
        try:
            summary = self.import_file(tmp)
        finally:
            tmp.unlink(missing_ok=True)
        summary["refused"] = doc["refused"]
        return summary

    def analyze(self) -> dict:
        hosts = self.hosts()
        by_ip = {h.ip: h for h in hosts}
        detected = rules.evaluate(hosts)
        for f in detected:
            svc = by_ip[f.host].services.get(f"{f.port}/tcp") if f.port else None
            srcs = svc.sources if svc else by_ip[f.host].sources
            f.sources = list(srcs)
            f.evidence = sorted({s.split(":", 1)[1] for s in srcs if ":" in s})
        imported = [finding_from_dict(d) for d in self.state["imported_findings"]]
        findings = rules.merge(detected + imported)
        g = graphmod.build(hosts, findings, self.scope)
        by_id = {f.id: f for f in findings}
        targets = {}
        for target, label in g.targets.items():
            paths = g.all_paths(target, limit=5)
            best = g.best_path(target)
            targets[target] = {
                "label": label,
                "best_probability": round(best.probability, 4) if best else 0.0,
                "paths": [
                    {
                        "probability": round(p.probability, 4),
                        "nodes": p.nodes,
                        "findings": p.findings,
                        "steps": graphmod.describe(g, p, by_id),
                    }
                    for p in paths
                ],
            }
        top_paths = [pp for t in g.targets for pp in g.all_paths(t, limit=3)]
        mermaid = graphmod.to_mermaid(g, top_paths) if top_paths else ""
        analysis = {
            "generated": datetime.now(UTC).isoformat(timespec="seconds"),
            "findings": [f.to_dict() for f in findings],
            "targets": targets,
            "chokepoints": g.chokepoints(),
            "fix_plan": g.minimal_fix_set(),
            "mermaid": mermaid,
            "graph": {"nodes": len(g.nodes), "edges": len(g.edges)},
        }
        (self.root / "attack-graph.dot").write_text(graphmod.to_dot(g) + "\n", encoding="utf-8")
        self.state["analysis"] = analysis
        self.audit.append(
            "analysis",
            findings=len(findings),
            targets={t: v["best_probability"] for t, v in targets.items()},
            graph=analysis["graph"],
        )
        self.save()
        return analysis

    def findings(self) -> list[Finding]:
        return [finding_from_dict(d) for d in self.state.get("analysis", {}).get("findings", [])]
