from typing import Any

from pydantic import BaseModel


class LCSensor(BaseModel):
    sid: str
    hostname: str
    platform: str
    architecture: str
    is_online: bool
    last_seen: int  # epoch timestamp
    tags: list[str] = []


class LCDetectionRule(BaseModel):
    name: str
    detect: dict[str, Any]  # D&R rule detect block
    respond: list[dict[str, Any]]  # D&R rule respond block
    namespace: str = "general"
    is_enabled: bool = True


class LCEvent(BaseModel):
    event_type: str
    timestamp: int
    routing: dict[str, Any]
    event: dict[str, Any]


class LCDetection(BaseModel):
    detect_id: str
    cat: str  # detection category
    detect_time: int  # epoch
    source: str
    detect: dict[str, Any]
