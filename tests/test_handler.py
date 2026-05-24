from __future__ import annotations

import hashlib
import hmac
import json
import os
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

WEBHOOK_FIXTURE = Path(__file__).parent / "fixtures" / "pagerduty_webhook.json"
WEBHOOK_BODY = WEBHOOK_FIXTURE.read_text()
WEBHOOK_SECRET = "test_secret_key"

ENV_VARS = {
    "PAGERDUTY_WEBHOOK_SECRET": WEBHOOK_SECRET,
    "ANTHROPIC_API_KEY": "test_anthropic_key",
    "DATADOG_API_KEY": "test_dd_api_key",
    "DATADOG_APP_KEY": "test_dd_app_key",
    "SLACK_BOT_TOKEN": "test_slack_token",
    "SLACK_INCIDENT_CHANNEL": "#test-incidents",
    "LOG_WINDOW_MINUTES": "15",
}


def _sign(body: str, secret: str) -> str:
    return "v1=" + hmac.new(secret.encode(), body.encode(), hashlib.sha256).hexdigest()


def _sqs_event(body: str, signature: str) -> dict:
    """Mimics the SQS record format Lambda receives from the queue."""
    return {
        "Records": [
            {
                "body": body,
                "messageAttributes": {
                    "signature": {
                        "stringValue": signature,
                        "dataType": "String",
                    }
                },
            }
        ]
    }


@patch.dict(os.environ, ENV_VARS)
class TestLambdaHandler:
    @patch("src.handler.run_triage")
    def test_valid_incident_calls_triage(self, mock_triage: MagicMock):
        from src.handler import lambda_handler

        sig = _sign(WEBHOOK_BODY, WEBHOOK_SECRET)
        lambda_handler(_sqs_event(WEBHOOK_BODY, sig), None)

        mock_triage.assert_called_once()
        incident = mock_triage.call_args[0][0]
        assert incident["id"] == "P123456"
        assert incident["service_name"] == "Payment Service"

    @patch("src.handler.run_triage")
    def test_invalid_signature_discards_without_retry(self, mock_triage: MagicMock):
        """Bad signature must be silently discarded — not retried (attacker noise)."""
        from src.handler import lambda_handler

        lambda_handler(_sqs_event(WEBHOOK_BODY, "v1=deadbeef"), None)

        mock_triage.assert_not_called()

    @patch("src.handler.run_triage")
    def test_missing_signature_discards_without_retry(self, mock_triage: MagicMock):
        from src.handler import lambda_handler

        event = {"Records": [{"body": WEBHOOK_BODY, "messageAttributes": {}}]}
        lambda_handler(event, None)

        mock_triage.assert_not_called()

    @patch("src.handler.run_triage")
    def test_malformed_json_discards_without_retry(self, mock_triage: MagicMock):
        from src.handler import lambda_handler

        body = "not json"
        sig = _sign(body, WEBHOOK_SECRET)
        lambda_handler(_sqs_event(body, sig), None)

        mock_triage.assert_not_called()

    @patch("src.handler.run_triage")
    def test_non_trigger_event_skips_without_retry(self, mock_triage: MagicMock):
        from src.handler import lambda_handler

        body = json.dumps({"event": {"event_type": "incident.resolved", "data": {}}})
        sig = _sign(body, WEBHOOK_SECRET)
        lambda_handler(_sqs_event(body, sig), None)

        mock_triage.assert_not_called()

    @patch("src.handler.run_triage", side_effect=RuntimeError("Slack API down"))
    def test_triage_failure_propagates_for_sqs_retry(self, mock_triage: MagicMock):
        """Triage failures must propagate so SQS retries and eventually routes to DLQ."""
        from src.handler import lambda_handler

        sig = _sign(WEBHOOK_BODY, WEBHOOK_SECRET)
        with pytest.raises(RuntimeError, match="Slack API down"):
            lambda_handler(_sqs_event(WEBHOOK_BODY, sig), None)


class TestVerifySignature:
    def test_valid_signature(self):
        from src.handler import _verify_signature

        body = b"hello world"
        secret = "my_secret"
        sig = "v1=" + hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        assert _verify_signature(body, sig, secret) is True

    def test_wrong_signature(self):
        from src.handler import _verify_signature

        assert _verify_signature(b"body", "v1=wronghex", "secret") is False

    def test_missing_v1_prefix(self):
        from src.handler import _verify_signature

        body = b"body"
        secret = "secret"
        raw_hex = hmac.new(secret.encode(), body, hashlib.sha256).hexdigest()
        assert _verify_signature(body, raw_hex, secret) is False

    def test_empty_signature(self):
        from src.handler import _verify_signature

        assert _verify_signature(b"body", "", "secret") is False


class TestParseIncident:
    def test_parses_triggered_event(self):
        from src.handler import _parse_incident

        payload = json.loads(WEBHOOK_BODY)
        incident = _parse_incident(payload)
        assert incident is not None
        assert incident["id"] == "P123456"
        assert incident["title"] == "High error rate on payment-service: 503 errors spiking"
        assert incident["service_name"] == "Payment Service"
        assert incident["urgency"] == "high"

    def test_returns_none_for_resolved(self):
        from src.handler import _parse_incident

        payload = {"event": {"event_type": "incident.resolved", "data": {}}}
        assert _parse_incident(payload) is None

    def test_returns_none_for_unknown_type(self):
        from src.handler import _parse_incident

        payload = {"event": {"event_type": "incident.delegated", "data": {}}}
        assert _parse_incident(payload) is None
