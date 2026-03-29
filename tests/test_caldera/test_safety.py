"""CRITICAL: Safety guard tests for Caldera.

Every safety claim in the plan must have a corresponding test here.
These tests verify that the defense-in-depth controls work correctly.
"""

import pytest

from secmcp_shared.errors import InputValidationError, SafetyViolationError
from secmcp_caldera.config import CalderaConfig
from secmcp_caldera.safety import CalderaSafetyGuard


def make_config(**overrides) -> CalderaConfig:
    """Create a CalderaConfig with test defaults."""
    defaults = {"caldera_api_key": "test-key"}
    defaults.update(overrides)
    return CalderaConfig(**defaults)


# ============================================================
# Layer 1: Per-tool enable flags
# ============================================================


class TestToolEnableFlags:
    def test_create_operation_blocked_when_disabled(self):
        safety = CalderaSafetyGuard(make_config(enable_create_operation=False))
        with pytest.raises(SafetyViolationError, match="disabled"):
            safety.check_tool_enabled("create_operation")

    def test_create_operation_allowed_when_enabled(self):
        safety = CalderaSafetyGuard(make_config(enable_create_operation=True))
        safety.check_tool_enabled("create_operation")  # should not raise

    def test_execute_ability_blocked_when_disabled(self):
        safety = CalderaSafetyGuard(make_config(enable_execute_ability=False))
        with pytest.raises(SafetyViolationError, match="disabled"):
            safety.check_tool_enabled("execute_ability")

    def test_execute_ability_allowed_when_enabled(self):
        safety = CalderaSafetyGuard(make_config(enable_execute_ability=True))
        safety.check_tool_enabled("execute_ability")  # should not raise

    def test_read_only_tools_always_enabled(self):
        safety = CalderaSafetyGuard(make_config())
        for tool in ["list_agents", "list_abilities", "list_adversaries", "list_operations", "get_operation_status"]:
            safety.check_tool_enabled(tool)  # should not raise


# ============================================================
# Layer 2: Group allowlist
# ============================================================


class TestGroupAllowlist:
    def test_blocked_when_allowlist_empty(self):
        safety = CalderaSafetyGuard(make_config(allowed_groups_str=""))
        with pytest.raises(SafetyViolationError, match="No groups are allowed"):
            safety.check_group_allowed("any_group")

    def test_blocked_when_not_in_allowlist(self):
        safety = CalderaSafetyGuard(make_config(allowed_groups_str="purple_team"))
        with pytest.raises(SafetyViolationError, match="not in the allowed"):
            safety.check_group_allowed("production")

    def test_allowed_when_in_allowlist(self):
        safety = CalderaSafetyGuard(make_config(allowed_groups_str="purple_team,test"))
        safety.check_group_allowed("purple_team")  # should not raise
        safety.check_group_allowed("test")  # should not raise


# ============================================================
# Layer 3: Dry-run default
# ============================================================


class TestDryRun:
    def test_returns_description_for_write_tools(self):
        safety = CalderaSafetyGuard(make_config(dry_run=True))
        result = safety.check_dry_run("create_operation", {"name": "test-op"})
        assert result is not None
        assert "[DRY RUN]" in result

    def test_returns_description_for_destructive_tools(self):
        safety = CalderaSafetyGuard(make_config(dry_run=True))
        result = safety.check_dry_run("execute_ability", {"ability_id": "abc"})
        assert result is not None
        assert "[DRY RUN]" in result

    def test_returns_none_for_read_tools(self):
        safety = CalderaSafetyGuard(make_config(dry_run=True))
        result = safety.check_dry_run("list_agents", {})
        assert result is None

    def test_returns_none_when_dry_run_off(self):
        safety = CalderaSafetyGuard(make_config(dry_run=False))
        result = safety.check_dry_run("create_operation", {"name": "test-op"})
        assert result is None

    def test_dry_run_default_is_true(self):
        config = make_config()
        assert config.dry_run is True


# ============================================================
# Layer 4: Input validation
# ============================================================


class TestInputValidation:
    def test_valid_ability_id(self):
        CalderaSafetyGuard.validate_ability_id("12345678-1234-1234-1234-123456789abc")

    def test_invalid_ability_id(self):
        with pytest.raises(InputValidationError, match="Invalid ability ID"):
            CalderaSafetyGuard.validate_ability_id("not-a-uuid")

    def test_valid_group_name(self):
        CalderaSafetyGuard.validate_group_name("purple_team")
        CalderaSafetyGuard.validate_group_name("test-group")
        CalderaSafetyGuard.validate_group_name("group123")

    def test_invalid_group_name_with_spaces(self):
        with pytest.raises(InputValidationError, match="Invalid group name"):
            CalderaSafetyGuard.validate_group_name("has spaces!")

    def test_invalid_group_name_too_long(self):
        with pytest.raises(InputValidationError):
            CalderaSafetyGuard.validate_group_name("a" * 65)

    def test_valid_operation_id(self):
        CalderaSafetyGuard.validate_operation_id("12345678-1234-1234-1234-123456789abc")

    def test_invalid_operation_id(self):
        with pytest.raises(InputValidationError, match="Invalid operation ID"):
            CalderaSafetyGuard.validate_operation_id("not-valid")

    def test_valid_agent_paw(self):
        CalderaSafetyGuard.validate_agent_paw("abc123")
        CalderaSafetyGuard.validate_agent_paw("AGENT1")

    def test_invalid_agent_paw(self):
        with pytest.raises(InputValidationError, match="Invalid agent paw"):
            CalderaSafetyGuard.validate_agent_paw("has-hyphens!")

    def test_valid_technique_id(self):
        CalderaSafetyGuard.validate_technique_id("T1059")
        CalderaSafetyGuard.validate_technique_id("T1059.001")

    def test_invalid_technique_id_format(self):
        with pytest.raises(InputValidationError, match="Invalid technique ID"):
            CalderaSafetyGuard.validate_technique_id("TXXX")

    def test_invalid_technique_id_too_many_digits(self):
        with pytest.raises(InputValidationError):
            CalderaSafetyGuard.validate_technique_id("T12345")


# ============================================================
# Operation name enforcement
# ============================================================


class TestOperationNameEnforcement:
    def test_adds_prefix_when_missing(self):
        safety = CalderaSafetyGuard(make_config(operation_name_prefix="secmcp"))
        name = safety.enforce_operation_name("my-op")
        assert name.startswith("secmcp-")
        assert "my-op" in name

    def test_preserves_existing_prefix(self):
        safety = CalderaSafetyGuard(make_config(operation_name_prefix="secmcp"))
        name = safety.enforce_operation_name("secmcp-existing-op")
        assert name == "secmcp-existing-op"


# ============================================================
# Config parsing
# ============================================================


class TestCalderaConfig:
    def test_allowed_groups_from_csv_env(self, monkeypatch):
        monkeypatch.setenv("SECMCP_CALDERA_CALDERA_API_KEY", "test-key")
        monkeypatch.setenv("SECMCP_CALDERA_ALLOWED_GROUPS_STR", "purple_team,test")
        config = CalderaConfig()
        assert config.allowed_groups == ["purple_team", "test"]

    def test_allowed_groups_empty_string(self, monkeypatch):
        monkeypatch.setenv("SECMCP_CALDERA_CALDERA_API_KEY", "test-key")
        monkeypatch.setenv("SECMCP_CALDERA_ALLOWED_GROUPS_STR", "")
        config = CalderaConfig()
        assert config.allowed_groups == []

    def test_allowed_groups_with_spaces(self, monkeypatch):
        monkeypatch.setenv("SECMCP_CALDERA_CALDERA_API_KEY", "test-key")
        monkeypatch.setenv("SECMCP_CALDERA_ALLOWED_GROUPS_STR", " purple_team , test ")
        config = CalderaConfig()
        assert config.allowed_groups == ["purple_team", "test"]

    def test_defaults_are_safe(self, monkeypatch):
        monkeypatch.setenv("SECMCP_CALDERA_CALDERA_API_KEY", "test-key")
        config = CalderaConfig()
        assert config.dry_run is True
        assert config.enable_create_operation is False
        assert config.enable_execute_ability is False
        assert config.allowed_groups == []
