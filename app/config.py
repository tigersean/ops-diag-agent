from functools import lru_cache
from pathlib import Path
import sys

from pydantic import AnyHttpUrl, Field, SecretStr, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def default_topology_dir() -> Path:
    source = Path(__file__).resolve().parent.parent / "config"
    return source if source.is_dir() else Path(sys.prefix) / "share/ops-diag-agent/config"


class Settings(BaseSettings):
    mock_mode: bool = True
    topology_dir: Path = Field(default_factory=default_topology_dir)
    trajectory_dir: Path = Path("data/trajectories")
    diag_api_key: SecretStr | None = None
    prometheus_url: AnyHttpUrl | None = None
    prometheus_bearer_token: SecretStr | None = None
    loki_url: AnyHttpUrl | None = None
    loki_bearer_token: SecretStr | None = None
    loki_tenant_id: str | None = None
    upstream_timeout_seconds: float = Field(default=5, gt=0, le=30)
    llm_base_url: AnyHttpUrl | None = None
    llm_api_key: SecretStr | None = None
    llm_model: str | None = None
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    @model_validator(mode="after")
    def check_real_settings(self):
        if not self.mock_mode and (not self.prometheus_url or not self.loki_url):
            raise ValueError("PROMETHEUS_URL and LOKI_URL are required outside MOCK_MODE")
        if any((self.llm_base_url, self.llm_api_key, self.llm_model)) and not all(
            (self.llm_base_url, self.llm_api_key, self.llm_model)
        ):
            raise ValueError("configure all of LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, or none")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
