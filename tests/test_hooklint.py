"""hooklint 回归：规则命中、双出口一致、门禁退出码、证据可复核。"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from hooklint._core import analyze, gate_reached  # noqa: E402

CFG = ROOT / "config" / "hooklint.json"
RULE_IDS = {"HK001", "HK002", "HK003", "HK004", "HK005", "HK006"}


def _data() -> dict:
    return json.loads(CFG.read_text(encoding="utf-8"))


def _rules(report):
    return {f.rule for f in report.findings}


def test_fixture_triggers_expected_findings():
    report = analyze(_data())
    assert len(report.findings) >= 4
    assert _rules(report) <= RULE_IDS
    assert "HK001" in _rules(report)
    assert "HK002" in _rules(report)
    assert "HK003" in _rules(report)


def test_aggregates_are_computed_not_hardcoded():
    report = analyze(_data())
    assert report.hooks == 5
    assert report.scanned == 5
    assert report.events["PreToolUse"] == 3


def test_disabled_hook_is_visible():
    report = analyze(_data())
    assert "HK004" in _rules(report)


def test_non_dict_input_is_visible_and_safe():
    report = analyze(["not", "an", "object"])
    assert report.scanned == 0
    assert any("not a JSON object" in n for n in report.notes)


def test_no_hooks_array_notes_explicitly():
    report = analyze({})
    assert any("no 'hooks' array" in n for n in report.notes)


def test_gate_none_never_blocks():
    report = analyze(_data())
    assert gate_reached([f.__dict__ for f in report.findings], "none") is False


def test_gate_levels_block_only_at_or_above_threshold():
    report = analyze(_data())
    payload = [f.__dict__ for f in report.findings]
    for level in ("critical", "high", "medium", "low"):
        assert gate_reached(payload, level) is True


def test_gate_no_findings_never_blocks():
    report = analyze({"hooks": [{"event": "PreToolUse", "matcher": "Bash",
                                 "command": "echo hi", "line": 1, "exit_code": 0,
                                 "permission": "workspace"}]})
    assert report.findings == []
    for level in ("critical", "high", "medium", "low"):
        assert gate_reached([f.__dict__ for f in report.findings], level) is False


def test_every_finding_has_reproducible_evidence():
    report = analyze(_data())
    for f in report.findings:
        assert f.where, f"finding {f.rule} has no location"
        assert f.evidence, f"finding {f.rule} has no evidence"


def test_text_and_json_report_agree_on_counts():
    sys.path.insert(0, str(ROOT / "src"))
    from hooklint.__main__ import _render_json, _render_text

    report = analyze(_data())
    text = _render_text(report)
    parsed = json.loads(_render_json(report))
    assert parsed["hooks"] == report.hooks
    assert len(parsed["findings"]) == len(report.findings)
    assert f"hooks       : {report.hooks}" in text
