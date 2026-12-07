"""Run the detection rules over CloudTrail JSON files on disk.

Accepts single events, a list of events, or a CloudTrail log file
(``{"Records": [...]}``), optionally gzipped.

    python -m detector.cli samples/
    python -m detector.cli path/to/123456789012_CloudTrail_us-east-1_*.json.gz --json
"""

from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from .engine import evaluate, load_rules

RULES_DIR = Path(__file__).resolve().parent.parent / "rules"


def read_events(path: Path) -> list[dict]:
    opener = gzip.open if path.suffix == ".gz" else open
    with opener(path, "rt", encoding="utf-8") as fh:
        data = json.load(fh)
    if isinstance(data, dict) and "Records" in data:
        return data["Records"]
    if isinstance(data, dict) and "detail" in data:  # EventBridge envelope
        return [data["detail"]]
    if isinstance(data, list):
        return data
    return [data]


def collect(paths: list[str]) -> list[dict]:
    events = []
    for raw in paths:
        p = Path(raw)
        files = sorted(p.rglob("*.json*")) if p.is_dir() else [p]
        for f in files:
            events.extend(read_events(f))
    return events


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="CloudTrail detection rules, offline.")
    parser.add_argument("paths", nargs="+", help="Files or folders of CloudTrail JSON")
    parser.add_argument("--rules", default=str(RULES_DIR), help="Folder of rule YAML files")
    parser.add_argument("--json", action="store_true", help="Print alerts as JSON lines")
    parser.add_argument("--fail-on", choices=["low", "medium", "high", "critical"],
                        help="Exit 1 if any alert is at or above this severity")
    args = parser.parse_args(argv)

    rules = load_rules(Path(args.rules))
    events = collect(args.paths)
    alerts = evaluate(events, rules)

    if args.json:
        for a in alerts:
            print(json.dumps(a))
    else:
        print(f"{len(events)} events, {len(rules)} rules, {len(alerts)} alerts\n")
        for a in alerts:
            print(f"[{a['severity'].upper():8}] {a['title']}")
            print(f"           {a['mitre_technique']} · {a['event_name']} by {a['actor']} "
                  f"from {a['source_ip']} at {a['event_time']}")

    if args.fail_on:
        from .engine import SEVERITY_ORDER
        floor = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[a["severity"]] >= floor for a in alerts):
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
