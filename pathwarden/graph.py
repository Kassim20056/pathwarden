"""Attack-path graph: from individual findings to how an attacker would chain them.

Nodes
    ``attacker``           the tester's starting position
    ``svc:<ip>:<port>``    a reachable network service
    ``foothold:<ip>``      code execution on a host
    ``data:<ip>``          access to the data a host holds

Edges
    attacker -> service   the service is reachable from the start (exposed segment)
    foothold -> service   a compromised host can reach the service (segment rules)
    service  -> foothold  a finding with capability ``code-execution``
    service  -> data      a finding with capability ``data-access``
    foothold -> data      owning a host means owning its data

Every finding edge carries a probability derived from its CVSS exploitability
sub-score (AV, AC, PR, UI), scaled by the rule's ``path_factor`` (preconditions
such as "needs mod_cgi") and by confidence. A path's likelihood is the product of
its edges, so the most likely path is a shortest path on ``-log(p)``.

The same model answers the question a client actually asks: which fixes break
the most attack paths to the systems I care about? ``chokepoints`` removes each
finding in turn and measures how much the best path to every crown jewel drops,
and ``minimal_fix_set`` greedily picks fixes until no crown jewel is reachable.
"""

from __future__ import annotations

import heapq
import math
from dataclasses import dataclass, field

from pathwarden import cvss
from pathwarden.models import Finding, Host
from pathwarden.scope import Scope

CONFIDENCE_WEIGHT = {"confirmed": 1.0, "firm": 0.9, "tentative": 0.6}
ATTACKER = "attacker"


@dataclass
class Edge:
    src: str
    dst: str
    p: float
    label: str
    finding: str | None = None


@dataclass
class Path:
    nodes: list[str]
    edges: list[Edge]
    probability: float
    target: str

    @property
    def findings(self) -> list[str]:
        return [e.finding for e in self.edges if e.finding]


@dataclass
class AttackGraph:
    nodes: dict[str, dict] = field(default_factory=dict)
    edges: list[Edge] = field(default_factory=list)
    targets: dict[str, str] = field(default_factory=dict)  # node -> label

    def add_node(self, node_id: str, **attrs) -> None:
        self.nodes.setdefault(node_id, {}).update(attrs)

    def add_edge(self, edge: Edge) -> None:
        for e in self.edges:
            if e.src == edge.src and e.dst == edge.dst and e.finding == edge.finding:
                e.p = max(e.p, edge.p)
                return
        self.edges.append(edge)

    def adjacency(self, without: set[str] | None = None) -> dict[str, list[Edge]]:
        adj: dict[str, list[Edge]] = {}
        for e in self.edges:
            if without and e.finding in without:
                continue
            adj.setdefault(e.src, []).append(e)
        return adj

    # -------------------------------------------------------------- search
    def best_path(self, target: str, without: set[str] | None = None) -> Path | None:
        adj = self.adjacency(without)
        dist = {ATTACKER: 0.0}
        prev: dict[str, Edge] = {}
        heap = [(0.0, ATTACKER)]
        while heap:
            d, node = heapq.heappop(heap)
            if node == target:
                break
            if d > dist.get(node, math.inf):
                continue
            for e in adj.get(node, []):
                if e.p <= 0:
                    continue
                nd = d - math.log(e.p)
                if nd < dist.get(e.dst, math.inf) - 1e-12:
                    dist[e.dst] = nd
                    prev[e.dst] = e
                    heapq.heappush(heap, (nd, e.dst))
        if target not in dist:
            return None
        edges: list[Edge] = []
        node = target
        while node != ATTACKER:
            e = prev[node]
            edges.append(e)
            node = e.src
        edges.reverse()
        return Path([ATTACKER] + [e.dst for e in edges], edges, math.exp(-dist[target]), target)

    def all_paths(self, target: str, limit: int = 10, max_depth: int = 12, budget: int = 20000) -> list[Path]:
        """Enumerate simple paths to ``target`` (bounded), most likely first."""
        adj = self.adjacency()
        found: list[Path] = []
        steps = 0
        stack: list[tuple[str, list[Edge], set[str], float]] = [(ATTACKER, [], {ATTACKER}, 1.0)]
        while stack and steps < budget:
            node, edges, seen, p = stack.pop()
            steps += 1
            if node == target:
                found.append(Path([ATTACKER] + [e.dst for e in edges], edges, p, target))
                continue
            if len(edges) >= max_depth:
                continue
            for e in adj.get(node, []):
                if e.dst not in seen and e.p > 0:
                    stack.append((e.dst, edges + [e], seen | {e.dst}, p * e.p))
        # keep only paths that use at least one distinct set of findings
        uniq: dict[tuple, Path] = {}
        for path in found:
            key = tuple(path.findings) or tuple(path.nodes)
            if key not in uniq or path.probability > uniq[key].probability:
                uniq[key] = path
        ranked = sorted(uniq.values(), key=lambda pth: (-pth.probability, len(pth.edges)))
        # drop dominated chains: a path whose findings are a strict superset of a likelier
        # path's findings adds nothing a defender needs to know
        kept: list[Path] = []
        for path in ranked:
            fs = set(path.findings)
            if any(set(k.findings) < fs for k in kept):
                continue
            kept.append(path)
        return kept[:limit]

    def exposure(self, without: set[str] | None = None) -> dict[str, float]:
        out = {}
        for target in self.targets:
            path = self.best_path(target, without)
            out[target] = path.probability if path else 0.0
        return out

    # -------------------------------------------------------------- remediation
    def finding_ids(self) -> list[str]:
        return sorted({e.finding for e in self.edges if e.finding})

    def chokepoints(self) -> list[dict]:
        base = self.exposure()
        base_total = sum(base.values())
        out = []
        for fid in self.finding_ids():
            after = self.exposure({fid})
            cut = [t for t in self.targets if base[t] > 0 and after[t] == 0]
            out.append({
                "finding": fid,
                "risk_reduction": round(base_total - sum(after.values()), 4),
                "targets_cut_off": cut,
                "targets_reduced": [t for t in self.targets if after[t] < base[t] - 1e-9],
            })
        out.sort(key=lambda c: (-len(c["targets_cut_off"]), -c["risk_reduction"], c["finding"]))
        return [c for c in out if c["risk_reduction"] > 0]

    def minimal_fix_set(self, max_steps: int = 25) -> list[dict]:
        removed: set[str] = set()
        steps = []
        current = self.exposure()
        for _ in range(max_steps):
            if not any(v > 0 for v in current.values()):
                break
            best = None
            for fid in self.finding_ids():
                if fid in removed:
                    continue
                trial = self.exposure(removed | {fid})
                gain = sum(current.values()) - sum(trial.values())
                cut = sum(1 for t in trial if trial[t] == 0 and current[t] > 0)
                score = (cut, gain)
                if gain > 1e-12 and (best is None or score > best[0]):
                    best = (score, fid, trial)
            if best is None:
                break
            _, fid, trial = best
            removed.add(fid)
            steps.append({"finding": fid, "remaining_exposure": {t: round(v, 4) for t, v in trial.items()}})
            current = trial
        return steps


def _reachable(scope: Scope | None, src_ip: str | None, dst_ip: str) -> bool:
    """Can traffic from ``src_ip`` (None = the attacker's start) reach ``dst_ip``?"""
    if scope is None or not scope.segments:
        return True
    dst = scope.segment_of(dst_ip)
    if src_ip is None:
        return dst is None or dst.exposed  # unknown placement is treated as reachable: be conservative
    if src_ip == dst_ip:
        return True
    src = scope.segment_of(src_ip)
    if src is None or dst is None:
        return True
    return dst.name == src.name or dst.name in src.can_reach


def edge_probability(f: Finding) -> float:
    try:
        expl = cvss.score(f.cvss_vector).exploitability
    except cvss.CVSSError:
        expl = cvss.MAX_EXPLOITABILITY / 2
    p = (expl / cvss.MAX_EXPLOITABILITY) * f.path_factor * CONFIDENCE_WEIGHT.get(f.confidence, 0.6)
    return max(0.0, min(1.0, p))


def build(hosts: list[Host], findings: list[Finding], scope: Scope | None = None) -> AttackGraph:
    g = AttackGraph()
    g.add_node(ATTACKER, kind="attacker", label="Tester start position")
    by_ip = {h.ip: h for h in hosts}
    for h in hosts:
        jewel = scope.crown_jewel(h.ip) if scope else None
        g.add_node(f"foothold:{h.ip}", kind="foothold", label=f"Code execution on {h.name}", ip=h.ip)
        g.add_node(f"data:{h.ip}", kind="data", label=f"Data on {h.name}" + (f" ({jewel.label})" if jewel else ""), ip=h.ip)
        g.add_edge(Edge(f"foothold:{h.ip}", f"data:{h.ip}", 1.0, "owns the host's data"))
        for svc in h.services.values():
            sid = f"svc:{h.ip}:{svc.port}"
            g.add_node(sid, kind="service", label=f"{h.name}:{svc.port} {svc.name or '?'}", ip=h.ip, port=svc.port)
            if _reachable(scope, None, h.ip):
                g.add_edge(Edge(ATTACKER, sid, 1.0, "reachable"))
            for other in hosts:
                if other.ip != h.ip and _reachable(scope, other.ip, h.ip):
                    g.add_edge(Edge(f"foothold:{other.ip}", sid, 1.0, "pivot"))
            g.add_edge(Edge(f"foothold:{h.ip}", sid, 1.0, "local"))
    for f in findings:
        if f.port is None or f.host not in by_ip or f.capability not in ("code-execution", "data-access"):
            continue
        sid = f"svc:{f.host}:{f.port}"
        if sid not in g.nodes:
            continue
        dst = f"foothold:{f.host}" if f.capability == "code-execution" else f"data:{f.host}"
        g.add_edge(Edge(sid, dst, edge_probability(f), f"{f.id} {f.title}", f.id))
    if scope and scope.crown_jewels:
        for jewel in scope.crown_jewels:
            if f"data:{jewel.host}" in g.nodes:
                g.targets[f"data:{jewel.host}"] = jewel.label
    else:
        for h in hosts:
            g.targets[f"data:{h.ip}"] = h.name
    return g


# ------------------------------------------------------------------ rendering
def _mid(node: str) -> str:
    return "n_" + "".join(ch if ch.isalnum() else "_" for ch in node)


def to_mermaid(graph: AttackGraph, paths: list[Path]) -> str:
    lines = ["flowchart LR"]
    seen_nodes: set[str] = set()
    seen_edges: set[tuple] = set()
    for path in paths:
        for node in path.nodes:
            if node in seen_nodes:
                continue
            seen_nodes.add(node)
            label = graph.nodes.get(node, {}).get("label", node).replace('"', "'")
            kind = graph.nodes.get(node, {}).get("kind", "")
            shape = {"attacker": ('(["', '"])'), "data": ('[("', '")]'), "foothold": ('{{"', '"}}')}.get(kind, ('["', '"]'))
            lines.append(f"    {_mid(node)}{shape[0]}{label}{shape[1]}")
        for e in path.edges:
            key = (e.src, e.dst, e.finding)
            if key in seen_edges:
                continue
            seen_edges.add(key)
            text = f"{e.finding} p={e.p:.2f}" if e.finding else e.label
            arrow = "==>" if e.finding else "-->"
            lines.append(f"    {_mid(e.src)} {arrow}|{text}| {_mid(e.dst)}")
    for node in seen_nodes:
        if node in graph.targets:
            lines.append(f"    style {_mid(node)} fill:#fde2e1,stroke:#c0392b,stroke-width:2px")
    return "\n".join(lines)


def to_dot(graph: AttackGraph) -> str:
    out = ["digraph attack_paths {", "  rankdir=LR;", '  node [fontname="Helvetica"];']
    shapes = {"attacker": "doublecircle", "service": "box", "foothold": "hexagon", "data": "cylinder"}
    for nid, attrs in graph.nodes.items():
        color = ', color="red", penwidth=2' if nid in graph.targets else ""
        out.append(f'  "{nid}" [label="{attrs.get("label", nid)}", shape={shapes.get(attrs.get("kind"), "box")}{color}];')
    for e in graph.edges:
        style = f', label="{e.finding} {e.p:.2f}", color="red"' if e.finding else ', color="gray"'
        out.append(f'  "{e.src}" -> "{e.dst}" [{style.lstrip(", ")}];')
    out.append("}")
    return "\n".join(out)


def describe(graph: AttackGraph, path: Path, findings: dict[str, Finding]) -> list[str]:
    steps = []
    for e in path.edges:
        dst = graph.nodes.get(e.dst, {}).get("label", e.dst)
        if e.finding:
            f = findings.get(e.finding)
            steps.append(f"exploit {e.finding} ({f.title if f else e.label}) to gain {_lower_first(dst)} (p={e.p:.2f})")
        elif e.label == "reachable":
            steps.append(f"reach {dst}")
        elif e.label == "pivot":
            steps.append(f"pivot to {dst}")
        elif e.label == "owns the host's data":
            steps.append(f"read {_lower_first(dst)}")
        else:
            steps.append(f"{e.label} {dst}")
    return steps


def _lower_first(text: str) -> str:
    return text[:1].lower() + text[1:]
