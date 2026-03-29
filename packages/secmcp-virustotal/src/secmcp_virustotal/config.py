from pydantic import SecretStr
from pydantic_settings import SettingsConfigDict
from secmcp_shared.config import BaseServerConfig


class VirusTotalConfig(BaseServerConfig):
    model_config = SettingsConfigDict(env_prefix="SECMCP_VT_")

    vt_api_key: SecretStr  # required, no default
    vt_api_url: str = "https://www.virustotal.com/api/v3"
    rate_limit_max_calls: int = 4  # free tier: 4 req/min
    rate_limit_period_seconds: float = 60.0
