from __future__ import annotations

import logging
import os

from slack_sdk import WebClient
from slack_sdk.errors import SlackApiError

from src.models import TriageSummary

logger = logging.getLogger(__name__)

_SEVERITY_EMOJI = {
    "P1": ":rotating_light:",
    "P2": ":red_circle:",
    "P3": ":large_yellow_circle:",
    "P4": ":large_blue_circle:",
}

_SEVERITY_COLOR = {
    "P1": "#FF0000",
    "P2": "#FF6600",
    "P3": "#FFD700",
    "P4": "#0099FF",
}


def _build_blocks(incident: dict, summary: TriageSummary) -> list[dict]:
    emoji = _SEVERITY_EMOJI.get(summary.severity, ":bell:")
    affected = ", ".join(summary.affected_services) if summary.affected_services else "unknown"
    actions_text = "\n".join(
        f"{i + 1}. {action}" for i, action in enumerate(summary.first_three_actions[:3])
    )

    blocks: list[dict] = [
        {
            "type": "header",
            "text": {
                "type": "plain_text",
                "text": f"{emoji} {summary.severity} — {incident['title']}",
                "emoji": True,
            },
        },
        {"type": "divider"},
        {
            "type": "section",
            "fields": [
                {"type": "mrkdwn", "text": f"*Severity:*\n{summary.severity}"},
                {"type": "mrkdwn", "text": f"*Service:*\n{incident['service_name']}"},
                {"type": "mrkdwn", "text": f"*Status:*\n{incident['status']}"},
                {"type": "mrkdwn", "text": f"*Runbook:*\n{summary.runbook_id}"},
            ],
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Likely Cause:*\n{summary.likely_cause}",
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*Affected Services:*\n{affected}",
            },
        },
        {
            "type": "section",
            "text": {
                "type": "mrkdwn",
                "text": f"*First 3 Actions:*\n{actions_text}",
            },
        },
        {"type": "divider"},
        {
            "type": "context",
            "elements": [
                {
                    "type": "mrkdwn",
                    "text": f"<{incident['html_url']}|View in PagerDuty> · Incident ID: {incident['id']}",
                }
            ],
        },
    ]
    return blocks


def post_triage_summary(incident: dict, summary: TriageSummary, channel: str) -> None:
    token = os.environ["SLACK_BOT_TOKEN"]
    client = WebClient(token=token)
    blocks = _build_blocks(incident, summary)

    try:
        client.chat_postMessage(
            channel=channel,
            text=f"{_SEVERITY_EMOJI.get(summary.severity, ':bell:')} {summary.severity} — {incident['title']}",
            blocks=blocks,
        )
        logger.info("Slack triage posted to %s for incident %s", channel, incident["id"])
    except SlackApiError as exc:
        logger.error(
            "Slack API error posting triage for %s: %s",
            incident["id"],
            exc.response["error"],
        )
        raise
