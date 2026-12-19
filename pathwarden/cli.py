"""Command line interface."""

from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path

from pathwarden import __version__, audit, diff, report
from pathwarden.audit import AuditLog
from pathwarden.guard import ScopeGuard, ScopeViolation
from pathwarden.scope import ScopeError, load_key, load_signed, sign_file
from pathwarden.workspace import Workspace

REPO_SAMPLES = Path(__file__).resolve().parent.parent / "samples"

BANNER = (
    "Pathwarden is for authorised testing only. It refuses any target outside the signed scope, "
    "and records every decision in the workspace audit log."
)


def _ws(args) -> Workspace:
    return Workspace.open(Path(args.workspace), load_key(args.key_file))


def cmd_keygen(args) -> int:
    path = Path(args.output)
    if path.exists():
        print(f"error: {path} already exists", file=sys.stderr)
        return 1
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(secrets.token_hex(32) + "\n")
    print(f"wrote signing key {path} (keep it off the testing machine's shared folders)")
    return 0


def cmd_scope_sign(args) -> int:
    sig = sign_file(args.scope, load_key(args.key_file), args.signer)
    print(f"signed {args.scope} -> {sig}")
    return 0


def cmd_scope_verify(args) -> int:
    scope, sig = load_signed(args.scope, load_key(args.key_file))
    print(f"OK  {scope.engagement_id} for {scope.client}")
    print(f"    signed by {sig.get('signer')} at {sig.get('signed_at')}, sha256 {scope.sha256}")
    print(f"    window {scope.start.isoformat()} to {scope.end.isoformat()} ({'open' if scope.in_window() else 'CLOSED'})")
    print(f"    include {', '.join([str(n) for n in scope.include_networks] + scope.include_domains)}")
    if scope.exclude_networks or scope.exclude_domains:
        print(f"    exclude {', '.join([str(n) for n in scope.exclude_networks] + scope.exclude_domains)}")
    return 0


def cmd_scope_check(args) -> int:
    scope, _ = load_signed(args.scope, load_key(args.key_file))
    guard = ScopeGuard(scope, AuditLog(None))
    refused = 0
    for target in args.targets:
        d = guard.check(target, args.activity, port=args.port)
        refused += not d.allowed
        print(f"{'ALLOW' if d.allowed else 'DENY '}  {target}: {d.reason}")
    return 2 if refused else 0


def cmd_init(args) -> int:
    ws = Workspace.init(Path(args.workspace), Path(args.scope), load_key(args.key_file))
    print(f"workspace {ws.root} ready for {ws.scope.engagement_id} ({ws.scope.client})")
    print(BANNER)
    return 0


def cmd_scan(args) -> int:
    ws = _ws(args)
    print(BANNER)
    summary = ws.scan(args.targets, ports=args.ports, timeout=args.timeout)
    for r in summary.get("refused", []):
        print(f"DENY  {r['target']}: {r['reason']}")
    print(f"scan stored as evidence {summary['evidence']}: {summary['hosts_in_scope']} host(s) with open services")
    return 2 if summary.get("refused") else 0


def cmd_import(args) -> int:
    ws = _ws(args)
    for path in args.files:
        s = ws.import_file(Path(path))
        print(
            f"{s['file']}: {s['tool']}, evidence {s['evidence']}, {s['hosts_in_scope']} host(s) kept, "
            f"{s['hosts_dropped']} dropped as out of scope, {s['findings']} imported finding(s)"
        )
    for warn in ws.state.get("warnings", []):
        print(f"warning: {warn}")
    return 0


def cmd_analyze(args) -> int:
    ws = _ws(args)
    a = ws.analyze()
    print(f"{len(a['findings'])} findings, attack graph {a['graph']['nodes']} nodes / {a['graph']['edges']} edges")
    for v in a["targets"].values():
        print(f"  {v['label']}: best path likelihood {v['best_probability']:.0%}, {len(v['paths'])} path(s)")
    if a["fix_plan"]:
        print("  fix first: " + ", ".join(s["finding"] for s in a["fix_plan"]))
    return 0


def cmd_report(args) -> int:
    ws = _ws(args)
    for p in report.write_reports(ws, tuple(args.format.split(","))):
        print(f"wrote {p}")
    return 0


def cmd_verify(args) -> int:
    ws = _ws(args)
    ok, n, msg = audit.verify(ws.root / "audit.jsonl")
    problems = ws.evidence.verify()
    print(f"audit log: {'OK' if ok else 'TAMPERED'} ({msg})")
    print(f"evidence: {'OK' if not problems else 'PROBLEMS'} ({len(ws.evidence.items)} item(s))")
    for p in problems:
        print(f"  {p}")
    return 0 if ok and not problems else 3


def cmd_diff(args) -> int:
    before = json.loads((Path(args.before) / "state.json").read_text())["analysis"]["findings"]
    after = json.loads((Path(args.after) / "state.json").read_text())["analysis"]["findings"]
    result = diff.compare(before, after)
    print(diff.render(result))
    return 0


def cmd_demo(args) -> int:
    samples = Path(args.samples) if args.samples else REPO_SAMPLES
    out = Path(args.output)
    key = load_key(samples / "demo.key")
    ws = Workspace.init(out, samples / "scope.toml", key)
    for name in ("lab-nmap.xml", "lab-nessus.nessus", "lab-nuclei.jsonl"):
        s = ws.import_file(samples / name)
        print(f"imported {name}: {s['hosts_in_scope']} host(s) kept, {s['hosts_dropped']} dropped as out of scope")
    a = ws.analyze()
    written = report.write_reports(ws)
    print(f"{len(a['findings'])} findings; fix first: {', '.join(s['finding'] for s in a['fix_plan']) or 'n/a'}")
    for p in written:
        print(f"wrote {p}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="pathwarden", description="Scope-enforced engagement toolkit for authorised penetration testers.")
    p.add_argument("--version", action="version", version=f"pathwarden {__version__}")
    sub = p.add_subparsers(dest="command", required=True)

    def with_key(sp):
        sp.add_argument("--key-file", help="scope signing key (or set PATHWARDEN_SCOPE_KEY)")
        return sp

    sp = sub.add_parser("keygen", help="create a random scope signing key")
    sp.add_argument("output")
    sp.set_defaults(func=cmd_keygen)

    scope = sub.add_parser("scope", help="sign, verify or test a scope file").add_subparsers(dest="scope_cmd", required=True)
    sp = with_key(scope.add_parser("sign", help="sign a scope file"))
    sp.add_argument("scope")
    sp.add_argument("--signer", required=True, help="who approved this scope, for the record")
    sp.set_defaults(func=cmd_scope_sign)
    sp = with_key(scope.add_parser("verify", help="check a scope file's signature and summarise it"))
    sp.add_argument("scope")
    sp.set_defaults(func=cmd_scope_verify)
    sp = with_key(scope.add_parser("check", help="ask the guard about targets without touching them"))
    sp.add_argument("scope")
    sp.add_argument("targets", nargs="+")
    sp.add_argument("--activity", default="discovery")
    sp.add_argument("--port", type=int)
    sp.set_defaults(func=cmd_scope_check)

    sp = with_key(sub.add_parser("init", help="create an engagement workspace from a signed scope"))
    sp.add_argument("workspace")
    sp.add_argument("--scope", required=True)
    sp.set_defaults(func=cmd_init)

    sp = with_key(sub.add_parser("scan", help="polite, scope-checked service discovery"))
    sp.add_argument("workspace")
    sp.add_argument("targets", nargs="+")
    sp.add_argument("--ports", help="e.g. 22,80,443 or 1-1024 (default: common service ports)")
    sp.add_argument("--timeout", type=float, default=2.0)
    sp.set_defaults(func=cmd_scan)

    sp = with_key(sub.add_parser("import", help="import Nmap XML, Nessus v2, Nuclei JSONL or Pathwarden scan files"))
    sp.add_argument("workspace")
    sp.add_argument("files", nargs="+")
    sp.set_defaults(func=cmd_import)

    sp = with_key(sub.add_parser("analyze", help="correlate findings and build attack paths"))
    sp.add_argument("workspace")
    sp.set_defaults(func=cmd_analyze)

    sp = with_key(sub.add_parser("report", help="write Markdown, HTML, JSON, CSV and ATT&CK Navigator outputs"))
    sp.add_argument("workspace")
    sp.add_argument("--format", default="md,html,json,csv,attack", help="any of md,html,json,csv,attack")
    sp.set_defaults(func=cmd_report)

    sp = with_key(sub.add_parser("verify", help="verify the audit chain and evidence hashes"))
    sp.add_argument("workspace")
    sp.set_defaults(func=cmd_verify)

    sp = sub.add_parser("diff", help="compare findings between two workspaces (retest)")
    sp.add_argument("before")
    sp.add_argument("after")
    sp.set_defaults(func=cmd_diff)

    sp = sub.add_parser("demo", help="run the full pipeline on the bundled synthetic lab")
    sp.add_argument("output", help="new directory for the demo workspace")
    sp.add_argument("--samples", help="samples directory (default: the repository's samples/)")
    sp.set_defaults(func=cmd_demo)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        return args.func(args)
    except ScopeViolation as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 2
    except (ScopeError, ValueError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
