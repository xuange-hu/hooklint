"""CLI 入口。text/json 双出口共用同一份 Report。"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ._core import SEVERITY_ORDER, analyze, gate_reached

PROG = "hooklint"


def _render_text(report) -> str:
    lines = [
        f"{PROG} report",
        f"  hooks       : {report.hooks}",
        "  by_event   :",
    ]
    for ev, n in sorted(report.events.items()):
        lines.append(f"    {ev:<18} count={n}")
    lines.append("  findings    :")
    for f in sorted(report.findings, key=lambda x: SEVERITY_ORDER.get(x.severity, 9)):
        lines.append(f"  [{f.severity:<8}] {f.rule} {f.where} {f.message}")
        lines.append(f"             evidence: {f.evidence}")
    for n in report.notes:
        lines.append(f"  note: {n}")
    return "\n".join(lines)


def _render_json(report) -> str:
    return json.dumps({
        "hooks": report.hooks,
        "scanned": report.scanned,
        "by_event": report.events,
        "findings": [{"rule": f.rule, "severity": f.severity, "where": f.where,
                      "message": f.message, "evidence": f.evidence}
                     for f in report.findings],
        "notes": report.notes,
    }, ensure_ascii=False, indent=2)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog=PROG, description="static review of agent lifecycle hooks configs")
    ap.add_argument("--input", required=True, help="JSON hooks config with a 'hooks' array")
    ap.add_argument("--format", choices=["text", "json"], default="text")
    ap.add_argument("--fail-on", default="none", choices=["none", "critical", "high", "medium", "low"])
    args = ap.parse_args(argv)

    path = Path(args.input)
    try:
        text = path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as e:
        print(f"{PROG}: cannot read {args.input}: {e}", file=sys.stderr)
        return 2
    try:
        data = json.loads(text)
    except json.JSONDecodeError as e:
        print(f"{PROG}: invalid JSON in {args.input}: {e}", file=sys.stderr)
        return 2

    report = analyze(data)
    print(_render_json(report) if args.format == "json" else _render_text(report))
    return 1 if gate_reached(report.findings, args.fail_on) else 0


if __name__ == "__main__":
    sys.exit(main())
