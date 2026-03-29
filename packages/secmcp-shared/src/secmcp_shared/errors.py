class SecMCPError(Exception):
    """Base error for all SecMCP servers."""


class APIConnectionError(SecMCPError):
    """Cannot reach the upstream API."""


class APIAuthenticationError(SecMCPError):
    """API key or credentials are invalid."""


class RateLimitExceededError(SecMCPError):
    """Rate limit exceeded, try again later."""


class SafetyViolationError(SecMCPError):
    """Operation blocked by safety guard."""


class InputValidationError(SecMCPError):
    """Input failed validation checks."""


def handle_tool_error(error: Exception) -> str:
    """Convert any exception to a user-friendly error string.

    Call this in tool functions' except blocks. The returned string
    is what the AI agent sees. The MCP SDK's ToolError sets isError=True
    on the response automatically.

    Usage:
        try:
            ...
        except Exception as e:
            raise ToolError(handle_tool_error(e))
    """
    if isinstance(error, APIConnectionError):
        return f"Connection error: Cannot reach the upstream API. {error}"
    elif isinstance(error, APIAuthenticationError):
        return f"Authentication error: Check your API key. {error}"
    elif isinstance(error, RateLimitExceededError):
        return f"Rate limit exceeded. Please wait before retrying. {error}"
    elif isinstance(error, SafetyViolationError):
        return f"Safety violation: {error}"
    elif isinstance(error, InputValidationError):
        return f"Invalid input: {error}"
    else:
        return f"Unexpected error: {type(error).__name__}: {error}"
