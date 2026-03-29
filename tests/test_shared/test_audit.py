import json

from secmcp_shared.audit import AuditLogger, redact_dict


class TestRedactDict:
    def test_redacts_api_key(self):
        d = {"api_key": "secret123", "name": "test"}
        redacted = redact_dict(d)
        assert redacted["api_key"] == "***REDACTED***"
        assert redacted["name"] == "test"

    def test_redacts_password(self):
        d = {"password": "hunter2", "host": "localhost"}
        redacted = redact_dict(d)
        assert redacted["password"] == "***REDACTED***"
        assert redacted["host"] == "localhost"

    def test_redacts_token(self):
        d = {"token": "abc", "authorization": "Bearer xyz"}
        redacted = redact_dict(d)
        assert redacted["token"] == "***REDACTED***"
        assert redacted["authorization"] == "***REDACTED***"

    def test_deep_redacts_nested(self):
        d = {"config": {"password": "secret", "url": "http://localhost"}}
        redacted = redact_dict(d)
        assert redacted["config"]["password"] == "***REDACTED***"
        assert redacted["config"]["url"] == "http://localhost"

    def test_case_insensitive_matching(self):
        d = {"API_KEY": "secret", "Api_Token": "abc"}
        redacted = redact_dict(d)
        assert redacted["API_KEY"] == "***REDACTED***"
        assert redacted["Api_Token"] == "***REDACTED***"

    def test_preserves_non_sensitive_values(self):
        d = {"name": "test", "count": 42, "enabled": True}
        redacted = redact_dict(d)
        assert redacted == d


class TestAuditLogger:
    def test_writes_json_lines(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        logger.log_tool_call(
            tool_name="test_tool",
            parameters={"key": "value"},
            success=True,
            duration_ms=42.0,
            result_summary="ok",
        )
        lines = log_file.read_text().strip().split("\n")
        assert len(lines) == 1
        entry = json.loads(lines[0])
        assert entry["tool_name"] == "test_tool"
        assert entry["success"] is True
        assert entry["server_name"] == "test"
        assert entry["duration_ms"] == 42.0

    def test_redacts_parameters(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        logger.log_tool_call(
            tool_name="test_tool",
            parameters={"api_key": "my-secret-key", "hash": "abc123"},
            success=True,
            duration_ms=10.0,
        )
        entry = json.loads(log_file.read_text().strip())
        assert entry["parameters"]["api_key"] == "***REDACTED***"
        assert entry["parameters"]["hash"] == "abc123"

    def test_truncates_result_summary(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        long_summary = "x" * 1000
        logger.log_tool_call(
            tool_name="test_tool",
            parameters={},
            success=True,
            duration_ms=1.0,
            result_summary=long_summary,
        )
        entry = json.loads(log_file.read_text().strip())
        assert len(entry["result_summary"]) == 500

    def test_writes_detail_file_for_result_full(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        logger.log_tool_call(
            tool_name="destructive_tool",
            parameters={},
            success=True,
            duration_ms=100.0,
            result_full="full output here",
        )
        detail_path = log_file.with_suffix(".details.jsonl")
        assert detail_path.exists()
        detail = json.loads(detail_path.read_text().strip())
        assert detail["tool_name"] == "destructive_tool"
        assert detail["result_full"] == "full output here"

    def test_result_full_stored_in_entry(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        logger.log_tool_call(
            tool_name="test_tool",
            parameters={},
            success=True,
            duration_ms=1.0,
            result_full="full output",
        )
        entry = json.loads(log_file.read_text().strip())
        assert entry["result_full"] == "full output"

    def test_error_field_recorded(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        logger.log_tool_call(
            tool_name="failing_tool",
            parameters={},
            success=False,
            duration_ms=5.0,
            error="Something went wrong",
        )
        entry = json.loads(log_file.read_text().strip())
        assert entry["success"] is False
        assert entry["error"] == "Something went wrong"

    def test_no_file_when_log_file_is_none(self):
        logger = AuditLogger(server_name="test", log_file=None)
        # Should not raise
        logger.log_tool_call(
            tool_name="test_tool",
            parameters={},
            success=True,
            duration_ms=1.0,
        )

    def test_multiple_entries_appended(self, tmp_path):
        log_file = tmp_path / "audit.jsonl"
        logger = AuditLogger(server_name="test", log_file=log_file)
        for i in range(3):
            logger.log_tool_call(
                tool_name=f"tool_{i}",
                parameters={},
                success=True,
                duration_ms=float(i),
            )
        lines = log_file.read_text().strip().split("\n")
        assert len(lines) == 3
