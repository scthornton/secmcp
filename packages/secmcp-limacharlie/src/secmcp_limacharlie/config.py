from pydantic import SecretStr
from pydantic_settings import SettingsConfigDict
from secmcp_shared.config import BaseServerConfig


class LimaCharlieConfig(BaseServerConfig):
    model_config = SettingsConfigDict(env_prefix="SECMCP_LC_")

    lc_oid: str  # organization ID, required
    lc_api_key: SecretStr  # API key, required
    lc_api_url: str = "https://api.limacharlie.io"
    lc_jwt_url: str = "https://jwt.limacharlie.io"

    # Safety controls
    enable_deploy_rule: bool = False
    enable_delete_rule: bool = False
    enable_yara_scan: bool = False
    dry_run: bool = True
