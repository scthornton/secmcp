"""Safety guard tests for LimaCharlie."""

import pytest
from secmcp_limacharlie.config import LimaCharlieConfig
from secmcp_limacharlie.safety import LimaCharlieSafetyGuard
from secmcp_shared.errors import InputValidationError, SafetyViolationError


def make_config(**overrides) -> LimaCharlieConfig:
    defaults = {"lc_oid": "test-org", "lc_api_key": "test-key"}
    defaults.update(overrides)
    return LimaCharlieConfig(**defaults)


class TestToolEnableFlags:
    def test_deploy_rule_blocked_when_disabled(self):
        safety = LimaCharlieSafetyGuard(make_config(enable_deploy_rule=False))
        with pytest.raises(SafetyViolationError, match="disabled"):
            safety.check_tool_enabled("deploy_detection_rule")

    def test_deploy_rule_allowed_when_enabled(self):
        safety = LimaCharlieSafetyGuard(make_config(enable_deploy_rule=True))
        safety.check_tool_enabled("deploy_detection_rule")

    def test_delete_rule_blocked_when_disabled(self):
        safety = LimaCharlieSafetyGuard(make_config(enable_delete_rule=False))
        with pytest.raises(SafetyViolationError, match="disabled"):
            safety.check_tool_enabled("delete_detection_rule")

    def test_yara_scan_blocked_when_disabled(self):
        safety = LimaCharlieSafetyGuard(make_config(enable_yara_scan=False))
        with pytest.raises(SafetyViolationError, match="disabled"):
            safety.check_tool_enabled("run_yara_scan")

    def test_read_tools_always_enabled(self):
        safety = LimaCharlieSafetyGuard(make_config())
        for tool in ["query_sensors", "get_sensor_info", "list_detection_rules", "search_events"]:
            safety.check_tool_enabled(tool)


class TestDryRun:
    def test_returns_description_for_write_tools(self):
        safety = LimaCharlieSafetyGuard(make_config(dry_run=True))
        result = safety.check_dry_run("deploy_detection_rule", {"name": "test-rule"})
        assert result is not None
        assert "[DRY RUN]" in result

    def test_returns_description_for_destructive_tools(self):
        safety = LimaCharlieSafetyGuard(make_config(dry_run=True))
        result = safety.check_dry_run("delete_detection_rule", {"name": "test-rule"})
        assert result is not None
        assert "[DRY RUN]" in result

    def test_returns_none_for_read_tools(self):
        safety = LimaCharlieSafetyGuard(make_config(dry_run=True))
        assert safety.check_dry_run("query_sensors", {}) is None

    def test_returns_none_when_dry_run_off(self):
        safety = LimaCharlieSafetyGuard(make_config(dry_run=False))
        assert safety.check_dry_run("deploy_detection_rule", {}) is None

    def test_dry_run_default_is_true(self):
        config = make_config()
        assert config.dry_run is True


class TestInputValidation:
    def test_valid_sensor_id(self):
        LimaCharlieSafetyGuard.validate_sensor_id("550e8400-e29b-41d4-a716-446655440000")

    def test_empty_sensor_id_rejected(self):
        with pytest.raises(InputValidationError, match="empty"):
            LimaCharlieSafetyGuard.validate_sensor_id("")

    def test_whitespace_only_sensor_id_rejected(self):
        with pytest.raises(InputValidationError, match="empty"):
            LimaCharlieSafetyGuard.validate_sensor_id("   ")

    def test_invalid_sensor_id_format_rejected(self):
        with pytest.raises(InputValidationError, match="Invalid sensor ID"):
            LimaCharlieSafetyGuard.validate_sensor_id("not-a-valid-uuid")

    def test_sensor_id_rejects_injection_attempt(self):
        with pytest.raises(InputValidationError, match="Invalid sensor ID"):
            LimaCharlieSafetyGuard.validate_sensor_id("'; DROP TABLE sensors; --")

    def test_valid_rule_name(self):
        LimaCharlieSafetyGuard.validate_rule_name("my-detection-rule_v2.1")

    def test_invalid_rule_name(self):
        with pytest.raises(InputValidationError, match="Invalid rule name"):
            LimaCharlieSafetyGuard.validate_rule_name("has spaces!")

    def test_rule_name_too_long(self):
        with pytest.raises(InputValidationError):
            LimaCharlieSafetyGuard.validate_rule_name("a" * 257)

    def test_valid_namespace(self):
        LimaCharlieSafetyGuard.validate_namespace("general")
        LimaCharlieSafetyGuard.validate_namespace("custom_ns")

    def test_invalid_namespace(self):
        with pytest.raises(InputValidationError, match="Invalid namespace"):
            LimaCharlieSafetyGuard.validate_namespace("bad namespace!")


class TestConfigDefaults:
    def test_defaults_are_safe(self, monkeypatch):
        monkeypatch.setenv("SECMCP_LC_LC_OID", "test-org")
        monkeypatch.setenv("SECMCP_LC_LC_API_KEY", "test-key")
        config = LimaCharlieConfig()
        assert config.dry_run is True
        assert config.enable_deploy_rule is False
        assert config.enable_delete_rule is False
        assert config.enable_yara_scan is False
