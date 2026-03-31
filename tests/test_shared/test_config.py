import pytest
from secmcp_shared.config import BaseServerConfig


class TestEnvPrefixBehavior:
    """Verify that child class env_prefix fully overrides the base prefix.

    This is critical: pydantic-settings replaces the parent prefix entirely,
    so shared fields like log_level resolve as SECMCP_VT_LOG_LEVEL (not
    SECMCP_LOG_LEVEL) when using VirusTotalConfig.
    """

    def test_base_config_uses_secmcp_prefix(self, monkeypatch):
        monkeypatch.setenv("SECMCP_LOG_LEVEL", "DEBUG")
        config = BaseServerConfig()
        assert config.log_level == "DEBUG"

    def test_child_prefix_overrides_base_for_shared_fields(self, monkeypatch):
        """SECMCP_LOG_LEVEL should NOT affect a child with env_prefix=SECMCP_VT_."""
        from secmcp_virustotal.config import VirusTotalConfig

        monkeypatch.setenv("SECMCP_LOG_LEVEL", "DEBUG")
        monkeypatch.setenv("SECMCP_VT_VT_API_KEY", "test-key")
        config = VirusTotalConfig()
        # The base prefix is overridden — shared var is ignored
        assert config.log_level == "INFO"  # default, not DEBUG

    def test_child_reads_own_prefixed_shared_field(self, monkeypatch):
        from secmcp_virustotal.config import VirusTotalConfig

        monkeypatch.setenv("SECMCP_VT_LOG_LEVEL", "DEBUG")
        monkeypatch.setenv("SECMCP_VT_VT_API_KEY", "test-key")
        config = VirusTotalConfig()
        assert config.log_level == "DEBUG"


class TestBaseServerConfig:
    def test_default_values(self):
        config = BaseServerConfig()
        assert config.log_level == "INFO"
        assert config.audit_file is None

    def test_log_level_from_env(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("SECMCP_LOG_LEVEL", "DEBUG")
        config = BaseServerConfig()
        assert config.log_level == "DEBUG"

    def test_invalid_log_level_rejected(self, monkeypatch: pytest.MonkeyPatch):
        monkeypatch.setenv("SECMCP_LOG_LEVEL", "TRACE")
        with pytest.raises(ValueError):
            BaseServerConfig()

    def test_audit_file_from_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        monkeypatch.setenv("SECMCP_AUDIT_FILE", log_path)
        config = BaseServerConfig()
        assert str(config.audit_file) == log_path
