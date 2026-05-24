from __future__ import annotations

import os
from unittest.mock import MagicMock, patch

import pytest

ENV_VARS = {
    "ANTHROPIC_API_KEY": "test_anthropic_key",
}


def _make_tool_use_response(fields: dict) -> MagicMock:
    tool_block = MagicMock()
    tool_block.type = "tool_use"
    tool_block.input = fields

    response = MagicMock()
    response.content = [tool_block]
    return response


@patch.dict(os.environ, ENV_VARS)
class TestAnalyzeIncident:
    def test_returns_triage_summary(self):
        tool_input = {
            "severity": "P2",
            "likely_cause": "Database connection pool exhausted due to query spike",
            "affected_services": ["payment-service", "order-service"],
            "runbook_id": "RB-1001",
            "first_three_actions": [
                "Check DB connection pool metrics in Datadog",
                "Increase pool size via CONN_POOL_SIZE env var and redeploy",
                "Page the database team if connections remain saturated",
            ],
        }

        with patch("anthropic.Anthropic") as mock_anthropic_cls:
            mock_client = MagicMock()
            mock_anthropic_cls.return_value = mock_client
            mock_client.messages.create.return_value = _make_tool_use_response(tool_input)

            import importlib
            import src.llm_client as llm_module
            importlib.reload(llm_module)

            summary = llm_module.analyze_incident(
                incident_title="High error rate on payment-service",
                service_name="payment-service",
                logs="[ERROR] ConnectionPool timeout after 30s",
                metrics="error_rate: avg=0.35 peak=0.87\np99_latency_ms: avg=4200.00 peak=9800.00",
            )

        assert summary.severity == "P2"
        assert summary.runbook_id == "RB-1001"
        assert "payment-service" in summary.affected_services
        assert len(summary.first_three_actions) == 3

    def test_tool_choice_forces_submit_triage(self):
        tool_input = {
            "severity": "P1",
            "likely_cause": "Auth service returning 503 for all requests",
            "affected_services": ["auth-service"],
            "runbook_id": "RB-2001",
            "first_three_actions": ["Check auth pod logs", "Restart auth deployment", "Page auth team"],
        }

        with patch("anthropic.Anthropic") as mock_anthropic_cls:
            mock_client = MagicMock()
            mock_anthropic_cls.return_value = mock_client
            mock_client.messages.create.return_value = _make_tool_use_response(tool_input)

            import importlib
            import src.llm_client as llm_module
            importlib.reload(llm_module)

            llm_module.analyze_incident(
                incident_title="Auth service down",
                service_name="auth-service",
                logs="[CRITICAL] 503 Service Unavailable",
                metrics="error_rate: avg=0.99 peak=1.00",
            )

            call_kwargs = mock_client.messages.create.call_args[1]

        assert call_kwargs["tool_choice"] == {"type": "tool", "name": "submit_triage"}

    def test_system_prompt_has_cache_control(self):
        tool_input = {
            "severity": "P3",
            "likely_cause": "Elevated latency in recommendation service",
            "affected_services": ["recommendation-service"],
            "runbook_id": "UNKNOWN",
            "first_three_actions": ["Check p99 latency", "Scale up replicas", "Notify product team"],
        }

        with patch("anthropic.Anthropic") as mock_anthropic_cls:
            mock_client = MagicMock()
            mock_anthropic_cls.return_value = mock_client
            mock_client.messages.create.return_value = _make_tool_use_response(tool_input)

            import importlib
            import src.llm_client as llm_module
            importlib.reload(llm_module)

            llm_module.analyze_incident(
                incident_title="Slow recommendations",
                service_name="recommendation-service",
                logs="",
                metrics="p99_latency_ms: avg=1800.00 peak=3200.00",
            )

            call_kwargs = mock_client.messages.create.call_args[1]

        system = call_kwargs["system"]
        assert isinstance(system, list), "system must be a list for cache_control to work"
        assert len(system) >= 1
        first_block = system[0]
        assert first_block["type"] == "text"
        assert first_block.get("cache_control") == {"type": "ephemeral"}

    def test_uses_correct_model(self):
        tool_input = {
            "severity": "P4",
            "likely_cause": "Minor spike in 404 errors for unused endpoint",
            "affected_services": ["api-gateway"],
            "runbook_id": "UNKNOWN",
            "first_three_actions": ["Verify endpoint config", "Check recent deploy", "Monitor for escalation"],
        }

        with patch("anthropic.Anthropic") as mock_anthropic_cls:
            mock_client = MagicMock()
            mock_anthropic_cls.return_value = mock_client
            mock_client.messages.create.return_value = _make_tool_use_response(tool_input)

            import importlib
            import src.llm_client as llm_module
            importlib.reload(llm_module)

            llm_module.analyze_incident(
                incident_title="Minor 404 spike",
                service_name="api-gateway",
                logs="",
                metrics="error_rate: avg=0.02 peak=0.04",
            )

            call_kwargs = mock_client.messages.create.call_args[1]

        assert call_kwargs["model"] == "claude-sonnet-4-6"
