"""Caldera safety guard — defense-in-depth controls for write/destructive tools."""

import re
import time
from enum import StrEnum
from typing import TYPE_CHECKING

from secmcp_shared.errors import InputValidationError, SafetyViolationError

if TYPE_CHECKING:
    from .config import CalderaConfig


class SafetyLevel(StrEnum):
    READ_ONLY = "read_only"
    WRITE = "write"
    DESTRUCTIVE = "destructive"


TOOL_SAFETY_LEVELS = {
    "list_operations": SafetyLevel.READ_ONLY,
    "get_operation_status": SafetyLevel.READ_ONLY,
    "list_abilities": SafetyLevel.READ_ONLY,
    "list_agents": SafetyLevel.READ_ONLY,
    "list_adversaries": SafetyLevel.READ_ONLY,
    "create_operation": SafetyLevel.WRITE,
    "execute_ability": SafetyLevel.DESTRUCTIVE,
}

TOOL_ENABLE_FLAGS = {
    "create_operation": "enable_create_operation",
    "execute_ability": "enable_execute_ability",
}

ABILITY_ID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
GROUP_NAME_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
OPERATION_ID_PATTERN = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
PAW_PATTERN = re.compile(r"^[a-zA-Z0-9]{1,64}$")
TECHNIQUE_ID_PATTERN = re.compile(r"^T\d{4}(\.\d{3})?$")


class CalderaSafetyGuard:
    def __init__(self, config: "CalderaConfig"):
        self.config = config

    def check_tool_enabled(self, tool_name: str) -> None:
        """Verify the tool is explicitly enabled in config."""
        flag_name = TOOL_ENABLE_FLAGS.get(tool_name)
        if flag_name is None:
            return  # read-only tools are always enabled
        if not getattr(self.config, flag_name):
            raise SafetyViolationError(
                f"Tool '{tool_name}' is disabled. "
                f"Set SECMCP_CALDERA_{flag_name.upper()}=true to enable it."
            )

    def check_dry_run(self, tool_name: str, params: dict) -> str | None:
        """If dry_run is True, return a description of what WOULD happen."""
        level = TOOL_SAFETY_LEVELS.get(tool_name, SafetyLevel.READ_ONLY)
        if level == SafetyLevel.READ_ONLY:
            return None

        if self.config.dry_run:
            return (
                f"[DRY RUN] Tool '{tool_name}' would execute with parameters: "
                f"{params}. Set SECMCP_CALDERA_DRY_RUN=false to enable real execution."
            )
        return None

    def check_group_allowed(self, group: str) -> None:
        """Verify the target group is in the allowlist."""
        if not self.config.allowed_groups:
            raise SafetyViolationError(
                "No groups are allowed. Set SECMCP_CALDERA_ALLOWED_GROUPS_STR "
                "to a comma-separated list of permitted agent groups."
            )
        if group not in self.config.allowed_groups:
            raise SafetyViolationError(
                f"Group '{group}' is not in the allowed groups list. "
                f"Allowed: {self.config.allowed_groups}"
            )

    def enforce_operation_name(self, name: str) -> str:
        """Enforce operation naming convention for auditability."""
        prefix = self.config.operation_name_prefix
        timestamp = int(time.time())
        if not name.startswith(f"{prefix}-"):
            return f"{prefix}-{timestamp}-{name}"
        return name

    @staticmethod
    def validate_ability_id(ability_id: str) -> None:
        if not ABILITY_ID_PATTERN.fullmatch(ability_id):
            raise InputValidationError(f"Invalid ability ID format: '{ability_id}'. Must be a UUID.")

    @staticmethod
    def validate_group_name(group: str) -> None:
        if not GROUP_NAME_PATTERN.fullmatch(group):
            raise InputValidationError(
                f"Invalid group name: '{group}'. Must be alphanumeric, underscore, or hyphen, max 64 chars."
            )

    @staticmethod
    def validate_operation_id(operation_id: str) -> None:
        if not OPERATION_ID_PATTERN.fullmatch(operation_id):
            raise InputValidationError(f"Invalid operation ID: '{operation_id}'. Must be a UUID.")

    @staticmethod
    def validate_agent_paw(paw: str) -> None:
        if not PAW_PATTERN.fullmatch(paw):
            raise InputValidationError(f"Invalid agent paw: '{paw}'. Must be alphanumeric, max 64 chars.")

    @staticmethod
    def validate_technique_id(technique_id: str) -> None:
        if not TECHNIQUE_ID_PATTERN.fullmatch(technique_id):
            raise InputValidationError(f"Invalid technique ID: '{technique_id}'. Must match T####.### format.")
