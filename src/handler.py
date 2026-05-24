from __future__ import annotations

import hashlib
import hmac
import json
import logging
import os
from typing import Any

from src.triage import run_triage

logger = logging.getLogger()
logger.setLevel(logging.INFO)


def _verify_signature(body: bytes, signature: str, secret: str) -> bool:
    if not signature or not signature.startswith("v1="):
        return False
    expected = "v1=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
    return hmac.compare_digest(signature, expected)


def _parse_incident(payload: dict) -> dict | None:
    event = payload.get("event", {})
    if event.get("event_type") not in ("incident.triggered", "incident.acknowledged"):
        return None
    data = event.get("data", {})
    service = data.get("service", {})
    return {
        "id": data.get("id", "UNKNOWN"),
        "title": data.get("summary", "Unknown incident"),
        "status": data.get("status", "triggered"),
        "urgency": data.get("urgency", "high"),
        "service_id": service.get("id", ""),
        "service_name": service.get("summary", "unknown-service"),
        "html_url": data.get("html_url", ""),
        "created_at": data.get("created_at", ""),
    }


def lambda_handler(event: dict[str, Any], context: Any) -> None:
    """SQS-triggered handler. API Gateway posts directly to SQS; this Lambda
    verifies the PagerDuty signature (passed as a message attribute) then runs
    the full triage pipeline.

    Discard conditions (no retry):
      - Invalid/missing signature  → attacker noise or misconfiguration
      - Malformed JSON             → corrupt message, retrying won't help
      - Unsupported event type     → not an actionable incident

    Propagate exceptions for all other failures so SQS retries up to
    maxReceiveCount times before routing to the DLQ.
    """
    secret = os.environ.get("PAGERDUTY_WEBHOOK_SECRET", "")

    for record in event["Records"]:
        body_str: str = record["body"]
        signature: str = (
            record.get("messageAttributes", {})
            .get("signature", {})
            .get("stringValue", "")
        )

        if not _verify_signature(body_str.encode(), signature, secret):
            logger.warning("Invalid PagerDuty signature on SQS record — discarding (no retry)")
            continue

        try:
            payload = json.loads(body_str)
        except json.JSONDecodeError as exc:
            logger.error("Malformed JSON in SQS record — discarding: %s", exc)
            continue

        incident = _parse_incident(payload)
        if not incident:
            event_type = payload.get("event", {}).get("event_type", "unknown")
            logger.info("Skipping unsupported event type: %s", event_type)
            continue

        logger.info("Processing incident %s: %s", incident["id"], incident["title"])
        run_triage(incident)  # raises on failure → SQS retries → DLQ after 3 attempts
