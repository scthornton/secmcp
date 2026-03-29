from typing import Any

from pydantic import BaseModel


class CalderaAgent(BaseModel):
    paw: str
    host: str
    platform: str
    executors: list[str]
    last_seen: str
    group: str


class CalderaAbility(BaseModel):
    ability_id: str
    name: str
    technique_id: str
    technique_name: str
    tactic: str
    description: str
    executors: list[dict[str, Any]]


class CalderaAdversary(BaseModel):
    adversary_id: str
    name: str
    description: str
    atomic_ordering: list[str] = []


class CalderaOperation(BaseModel):
    id: str
    name: str
    state: str  # "running", "finished", "paused", "cleanup"
    adversary: CalderaAdversary | None = None
    start: str | None = None
    finish: str | None = None
    host_group: list[CalderaAgent] = []


class CalderaOperationResult(BaseModel):
    """Result of a single ability execution within an operation."""

    id: str
    paw: str
    ability: dict[str, Any]
    output: str = ""
    status: int  # 0=success, non-zero=failure
    agent_reported_time: str | None = None
