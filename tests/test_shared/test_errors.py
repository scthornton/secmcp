from secmcp_shared.errors import (
    APIAuthenticationError,
    APIConnectionError,
    InputValidationError,
    RateLimitExceededError,
    SafetyViolationError,
    SecMCPError,
    handle_tool_error,
)


class TestErrorHierarchy:
    def test_all_errors_inherit_from_secmcp_error(self):
        errors = [
            APIConnectionError,
            APIAuthenticationError,
            RateLimitExceededError,
            SafetyViolationError,
            InputValidationError,
        ]
        for error_cls in errors:
            assert issubclass(error_cls, SecMCPError)

    def test_secmcp_error_is_exception(self):
        assert issubclass(SecMCPError, Exception)


class TestHandleToolError:
    def test_api_connection_error(self):
        err = APIConnectionError("timeout")
        result = handle_tool_error(err)
        assert "Connection error" in result
        assert "timeout" in result

    def test_api_auth_error(self):
        err = APIAuthenticationError("bad key")
        result = handle_tool_error(err)
        assert "Authentication error" in result

    def test_rate_limit_error(self):
        err = RateLimitExceededError("too fast")
        result = handle_tool_error(err)
        assert "Rate limit exceeded" in result

    def test_safety_violation_error(self):
        err = SafetyViolationError("group not allowed")
        result = handle_tool_error(err)
        assert "Safety violation" in result
        assert "group not allowed" in result

    def test_input_validation_error(self):
        err = InputValidationError("bad hash")
        result = handle_tool_error(err)
        assert "Invalid input" in result

    def test_unknown_error(self):
        err = ValueError("something unexpected")
        result = handle_tool_error(err)
        assert "Unexpected error" in result
        assert "ValueError" in result
