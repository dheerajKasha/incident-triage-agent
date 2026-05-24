from __future__ import annotations

import logging
import os

logger = logging.getLogger(__name__)


def run_triage(incident: dict) -> None:
    """Pull Datadog signals, run Claude analysis, post summary to Slack."""
    from src.datadog_client import DatadogClient
    from src.llm_client import analyze_incident
    from src.slack_client import post_triage_summary

    window_minutes = int(os.environ.get("LOG_WINDOW_MINUTES", "15"))
    service_name = incident["service_name"].lower().replace(" ", "-")

    dd = DatadogClient()
    logs = dd.get_logs(service_name, window_minutes)
    metrics = dd.get_metrics(service_name, window_minutes)

    summary = analyze_incident(
        incident_title=incident["title"],
        service_name=service_name,
        logs=logs,
        metrics=metrics,
    )

    channel = os.environ.get("SLACK_INCIDENT_CHANNEL", "#incidents")
    post_triage_summary(incident=incident, summary=summary, channel=channel)
    logger.info("Triage posted for incident %s: severity=%s", incident["id"], summary.severity)
