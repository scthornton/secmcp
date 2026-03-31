"""LimaCharlie safety guard — mirrors Caldera pattern for write/destructive tools."""

import re
from enum import StrEnum
from typing import TYPE_CHECKING

from secmcp_shared.errors import InputValidationError, SafetyViolationError

if TYPE_CHECKING:
    from .config import LimaCharlieConfig


class SafetyLevel(StrEnum):
    READ_ONLY = "read_only"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


TOOL_SAFETY_LEVELS = {
    "query_sensors": SafetyLevel.READ_ONLY,
    "get_sensor_info": SafetyLevel.READ_ONLY,
    "list_detection_rules": SafetyLevel.READ_ONLY,
    "search_events": SafetyLevel.READ_ONLY,
    "deploy_detection_rule": SafetyLevel.WRITE,
    "delete_detection_rule": SafetyLevel.DESTRUCTIVE,
    "run_yara_scan": SafetyLevel.WRITE,
}

TOOL_ENABLE_FLAGS = {
    "deploy_detection_rule": "enable_deploy_rule",
    "delete_detection_rule": "enable_delete_rule",
    "run_yara_scan": "enable_yara_scan",
}

SID_PATTERN = re.compile(r"^[0-9a-f-]{36}$")
RULE_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_.-]{1,256}$")
NAMESPACE_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")


class LimaCharlieSafetyGuard:
    def __init__(self, config: "LimaCharlieConfig"):
        self.config = config

    def check_tool_enabled(self, tool_name: str) -> None:
        """Verify the tool is explicitly enabled in config."""
        flag_name = TOOL_ENABLE_FLAGS.get(tool_name)
        if flag_name is None:
            return  # read-only tools always enabled
        if not getattr(self.config, flag_name):
            raise SafetyViolationError(
                f"Tool '{tool_name}' is disabled. Set SECMCP_LC_{flag_name.upper()}=true to enable it."
            )

    def check_dry_run(self, tool_name: str, params: dict) -> str | None:
        """If dry_run is True, return description of what WOULD happen."""
        level = TOOL_SAFETY_LEVELS.get(tool_name, SafetyLevel.READ_ONLY)
        if level == SafetyLevel.READ_ONLY:
            return None
        if self.config.dry_run:
            return (
                f"[DRY RUN] Tool '{tool_name}' would execute with parameters: "
                f"{params}. Set SECMCP_LC_DRY_RUN=false to enable real execution."
            )
        return None

    @staticmethod
    def validate_sensor_id(sid: str) -> None:
        if not sid.strip():
            raise InputValidationError("Sensor ID cannot be empty.")
        if not SID_PATTERN.fullmatch(sid):
            raise InputValidationError(
                f"Invalid sensor ID: '{sid}'. "
                "Must be a 36-char lowercase hex UUID (e.g. 550e8400-e29b-41d4-a716-446655440000)."
            )

    @staticmethod
    def validate_rule_name(name: str) -> None:
        if not RULE_NAME_PATTERN.fullmatch(name):
            raise InputValidationError(
                f"Invalid rule name: '{name}'. Must be alphanumeric, dots, underscores, hyphens, max 256 chars."
            )

    @staticmethod
    def validate_namespace(namespace: str) -> None:
        if not NAMESPACE_PATTERN.fullmatch(namespace):
            raise InputValidationError(
                f"Invalid namespace: '{namespace}'. Must be alphanumeric, underscores, hyphens, max 64 chars."
            )
