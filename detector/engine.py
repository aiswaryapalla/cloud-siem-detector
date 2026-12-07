"""Rule engine for CloudTrail detections.

A rule is a YAML file with a ``match`` block. Every condition in ``all`` must
hold, and at least one condition in ``any`` must hold when ``any`` is present.

Field paths use dots for nesting and ``[]`` to fan out over a list, so
``requestParameters.ipPermissions.items[].ipRanges.items[].cidrIp`` returns
every CIDR in an AuthorizeSecurityGroupIngress call. A condition holds when
any of the values found at the path satisfies it.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable

_MISSING = object()
SEVERITY_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}


def resolve(event: Any, path: str) -> list[Any]:
    """Return every value found at ``path`` (empty list when nothing is there)."""
    values = [event]
    for part in path.split("."):
        fan_out = part.endswith("[]")
        key = part[:-2] if fan_out else part
        next_values = []
        for value in values:
            if not isinstance(value, dict):
                continue
            child = value.get(key, _MISSING)
            if child is _MISSING or child is None:
                continue
            if fan_out:
                if isinstance(child, list):
                    next_values.extend(child)
            else:
                next_values.append(child)
        values = next_values
    return values


def _as_str(value: Any) -> str:
    return value if isinstance(value, str) else str(value)


def check(event: dict, cond: dict) -> bool:
    """Evaluate one condition against an event."""
    values = resolve(event, cond["field"])

    if "exists" in cond:
        return bool(values) == bool(cond["exists"])
    if not values:
        return False

    if "equals" in cond:
        return any(_as_str(v) == _as_str(cond["equals"]) for v in values)
    if "in" in cond:
        allowed = {_as_str(x) for x in cond["in"]}
        return any(_as_str(v) in allowed for v in values)
    if "contains" in cond:
        return any(_as_str(cond["contains"]) in _as_str(v) for v in values)
    if "regex" in cond:
        pattern = re.compile(cond["regex"])
        return any(pattern.search(_as_str(v)) for v in values)
    if "not_equals_field" in cond:
        others = {_as_str(v) for v in resolve(event, cond["not_equals_field"])}
        return any(_as_str(v) not in others for v in values)

    raise ValueError(f"Condition has no operator: {cond}")


@dataclass
class Rule:
    id: str
    title: str
    severity: str
    description: str
    mitre: dict
    match: dict
    response: list[str] = field(default_factory=list)

    @classmethod
    def from_file(cls, path: Path) -> "Rule":
        if path.suffix == ".json":
            data = json.loads(path.read_text())
        else:
            import yaml  # only needed for YAML rules; the Lambda bundle ships JSON

            data = yaml.safe_load(path.read_text())
        missing = {"id", "title", "severity", "description", "mitre", "match"} - data.keys()
        if missing:
            raise ValueError(f"{path.name}: missing keys {sorted(missing)}")
        if data["severity"] not in SEVERITY_ORDER:
            raise ValueError(f"{path.name}: unknown severity {data['severity']!r}")
        return cls(**{k: data[k] for k in cls.__dataclass_fields__ if k in data})

    def matches(self, event: dict) -> bool:
        all_conds = self.match.get("all", [])
        any_conds = self.match.get("any", [])
        if not all(check(event, c) for c in all_conds):
            return False
        if any_conds and not any(check(event, c) for c in any_conds):
            return False
        return bool(all_conds or any_conds)


def load_rules(rules_dir: Path) -> list[Rule]:
    paths = sorted(Path(rules_dir).glob("*.yml")) + sorted(Path(rules_dir).glob("*.json"))
    rules = [Rule.from_file(p) for p in paths]
    ids = [r.id for r in rules]
    if len(ids) != len(set(ids)):
        raise ValueError("Duplicate rule ids")
    return rules


def actor(event: dict) -> str:
    ident = event.get("userIdentity", {})
    return (
        ident.get("arn")
        or ident.get("userName")
        or ident.get("principalId")
        or ident.get("type", "unknown")
    )


def build_alert(rule: Rule, event: dict) -> dict:
    return {
        "rule_id": rule.id,
        "title": rule.title,
        "severity": rule.severity,
        "mitre_tactic": rule.mitre.get("tactic"),
        "mitre_technique": rule.mitre.get("technique"),
        "event_name": event.get("eventName"),
        "event_source": event.get("eventSource"),
        "event_time": event.get("eventTime"),
        "event_id": event.get("eventID"),
        "aws_region": event.get("awsRegion"),
        "account_id": event.get("recipientAccountId"),
        "actor": actor(event),
        "source_ip": event.get("sourceIPAddress"),
        "description": rule.description.strip(),
        "response": rule.response,
    }


def evaluate(events: Iterable[dict], rules: list[Rule]) -> list[dict]:
    alerts = []
    for event in events:
        for rule in rules:
            if rule.matches(event):
                alerts.append(build_alert(rule, event))
    alerts.sort(key=lambda a: -SEVERITY_ORDER[a["severity"]])
    return alerts
