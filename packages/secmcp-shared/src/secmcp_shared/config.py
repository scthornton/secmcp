from pathlib import Path
from typing import Literal

from pydantic_settings import BaseSettings, SettingsConfigDict


class BaseServerConfig(BaseSettings):
    """Base configuration shared by all SecMCP servers.

    Each server extends this with its own env prefix and specific vars.
    Note: child classes override env_prefix entirely (pydantic-settings
    behavior), so log_level and audit_file use the server-specific prefix
    (e.g. SECMCP_VT_LOG_LEVEL, not SECMCP_LOG_LEVEL).
    v1 is stdio-only. Transport selection is not configurable.
    """

    model_config = SettingsConfigDict(env_prefix="SECMCP_")

    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    audit_file: Path | None = None
