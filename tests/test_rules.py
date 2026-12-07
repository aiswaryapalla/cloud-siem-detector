import json
from pathlib import Path

import pytest

from detector import evaluate, load_rules, resolve
from detector.cli import main, read_events
from detector.handler import lambda_handler

ROOT = Path(__file__).resolve().parent.parent
RULES = load_rules(ROOT / "rules")
SAMPLES = ROOT / "samples"


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_each_rule_fires_on_its_sample(rule):
    event = read_events(SAMPLES / f"{rule.id.lower()}.json")[0]
    fired = {a["rule_id"] for a in evaluate([event], RULES)}
    assert rule.id in fired


@pytest.mark.parametrize("rule", RULES, ids=lambda r: r.id)
def test_each_rule_is_specific(rule):
    """A rule's sample should not trip unrelated rules (except the noisy CT-010)."""
    event = read_events(SAMPLES / f"{rule.id.lower()}.json")[0]
    fired = {a["rule_id"] for a in evaluate([event], RULES)}
    assert fired == {rule.id}


def test_benign_events_raise_nothing():
    events = read_events(SAMPLES / "benign.json")
    assert evaluate(events, RULES) == []


def test_every_rule_maps_to_attack():
    for rule in RULES:
        assert rule.mitre["technique"].startswith("T1"), rule.id


def test_resolve_fans_out_over_lists():
    event = {"a": {"items": [{"b": 1}, {"b": 2}, {"c": 3}]}}
    assert resolve(event, "a.items[].b") == [1, 2]
    assert resolve(event, "a.missing") == []


def test_alerts_sorted_by_severity():
    events = [read_events(SAMPLES / f)[0] for f in ("ct-010.json", "ct-003.json")]
    alerts = evaluate(events, RULES)
    assert [a["severity"] for a in alerts] == ["critical", "low"]


def test_lambda_handler_reads_eventbridge_envelope():
    detail = read_events(SAMPLES / "ct-003.json")[0]
    assert lambda_handler({"detail-type": "AWS API Call via CloudTrail", "detail": detail}, None) == {"alerts": 1}


def test_cli_fail_on(capsys):
    assert main([str(SAMPLES), "--fail-on", "critical"]) == 1
    assert main([str(SAMPLES / "benign.json"), "--fail-on", "low"]) == 0
    out = capsys.readouterr().out
    assert "Root account console sign-in" in out


def test_cli_reads_cloudtrail_log_file(tmp_path):
    log = tmp_path / "trail.json"
    log.write_text(json.dumps({"Records": [read_events(SAMPLES / "ct-007.json")[0]]}))
    assert len(read_events(log)) == 1
