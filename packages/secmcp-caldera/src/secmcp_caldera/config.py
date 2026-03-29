from pydantic import SecretStr, computed_field
from pydantic_settings import SettingsConfigDict
from secmcp_shared.config import BaseServerConfig


class CalderaConfig(BaseServerConfig):
    model_config = SettingsConfigDict(env_prefix="SECMCP_CALDERA_")

    # Connection
    caldera_url: str = "http://localhost:8888"
    caldera_api_key: SecretStr  # required, no default

    # === SAFETY CONTROLS ===

    # Master dry-run switch. DEFAULT IS TRUE.
    dry_run: bool = True

    # Per-tool enable flags. Each destructive/write tool must be explicitly enabled.
    enable_create_operation: bool = False
    enable_execute_ability: bool = False

    # Agent group allowlist as comma-separated string.
    # Empty = ALL operations blocked (fail-closed).
    # Stored as str to avoid pydantic-settings JSON-parsing env vars.
    allowed_groups_str: str = ""

    # Operation naming convention prefix for auditability
    operation_name_prefix: str = "secmcp"

    @computed_field  # type: ignore[prop-decorator]
    @property
    def allowed_groups(self) -> list[str]:
        """Parse comma-separated allowed_groups_str into a list."""
        if not self.allowed_groups_str.strip():
            return []
        return [g.strip() for g in self.allowed_groups_str.split(",") if g.strip()]
