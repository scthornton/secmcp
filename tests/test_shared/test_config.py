import os

import pytest
from secmcp_shared.config import BaseServerConfig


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
        with pytest.raises(Exception):
            BaseServerConfig()

    def test_audit_file_from_env(self, monkeypatch: pytest.MonkeyPatch, tmp_path):
        log_path = str(tmp_path / "audit.jsonl")
        monkeypatch.setenv("SECMCP_AUDIT_FILE", log_path)
        config = BaseServerConfig()
        assert str(config.audit_file) == log_path
