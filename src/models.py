from __future__ import annotations

from typing import Literal

from pydantic import BaseModel


class TriageSummary(BaseModel):
    severity: Literal["P1", "P2", "P3", "P4"]
    likely_cause: str
    affected_services: list[str]
    runbook_id: str
    first_three_actions: list[str]
