import logging
from enum import Enum

from pydantic import SecretStr, model_validator
from pydantic_settings import BaseSettings

logger = logging.getLogger("anthropic_proxy")


class ScrubMode(str, Enum):
    OFF = "off"
    PSEUDONYMIZE = "pseudonymize"


class Settings(BaseSettings):
    upstream_base_url: str = "https://api.anthropic.com"
    host: str = "0.0.0.0"
    port: int = 8443
    log_level: str = "info"
    log_requests: bool = False
    log_slow_threshold: float = 5.0
    upstream_connect_timeout: float = 10.0
    upstream_read_timeout: float = 300.0
    upstream_write_timeout: float = 30.0
    upstream_pool_timeout: float = 10.0
    upstream_max_connections: int = 20
    upstream_max_keepalive_connections: int = 10
    shutdown_timeout: float = 30.0
    dashboard_port: int = 9090

    scrub_mode: ScrubMode = ScrubMode.OFF
    scrub_hmac_key: SecretStr = SecretStr("")
    scrub_max_body_size: int = 10_485_760

    model_config = {"env_prefix": "ANTHROPIC_PROXY_"}

    @model_validator(mode="after")
    def validate_scrub_config(self) -> "Settings":
        key = self.scrub_hmac_key.get_secret_value()
        if self.scrub_mode == ScrubMode.PSEUDONYMIZE:
            if not key:
                raise ValueError(
                    "scrub_hmac_key is required when scrub_mode is 'pseudonymize'"
                )
            if len(key) != 64:
                raise ValueError(
                    "scrub_hmac_key must be exactly 64 hex characters"
                )
            try:
                bytes.fromhex(key)
            except ValueError:
                raise ValueError(
                    "scrub_hmac_key must be valid hexadecimal"
                )
        elif self.scrub_mode == ScrubMode.OFF and key:
            logger.warning("scrub_hmac_key is set but scrub_mode is 'off'; key is unused")
        return self
