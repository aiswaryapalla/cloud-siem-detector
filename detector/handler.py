"""AWS Lambda entry point.

EventBridge delivers each CloudTrail management event as ``event["detail"]``.
Matching rules are published to the SNS topic in ``ALERT_TOPIC_ARN`` and also
logged as JSON so they land in CloudWatch Logs Insights.
"""

from __future__ import annotations

import json
import logging
import os
from pathlib import Path

from .engine import evaluate, load_rules

log = logging.getLogger()
log.setLevel(logging.INFO)

RULES = load_rules(Path(__file__).resolve().parent.parent / "rules")
TOPIC_ARN = os.environ.get("ALERT_TOPIC_ARN", "")
MIN_SEVERITY = os.environ.get("MIN_ALERT_SEVERITY", "medium")
_ORDER = {"low": 1, "medium": 2, "high": 3, "critical": 4}

_sns = None


def _publish(alert: dict) -> None:
    global _sns
    if not TOPIC_ARN:
        return
    if _sns is None:
        import boto3  # available in the Lambda runtime

        _sns = boto3.client("sns")
    subject = f"[{alert['severity'].upper()}] {alert['title']}"[:100]
    _sns.publish(TopicArn=TOPIC_ARN, Subject=subject, Message=json.dumps(alert, indent=2))


def lambda_handler(event, _context):
    detail = event.get("detail", event)
    alerts = evaluate([detail], RULES)
    for alert in alerts:
        log.info(json.dumps({"alert": alert}))
        if _ORDER[alert["severity"]] >= _ORDER[MIN_SEVERITY]:
            _publish(alert)
    return {"alerts": len(alerts)}
