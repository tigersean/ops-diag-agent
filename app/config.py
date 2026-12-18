from functools import lru_cache
from pathlib import Path
import sys
from typing import Literal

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
    gateway_backend: Literal["prometheus", "loki"] = "prometheus"
    grafana_url: AnyHttpUrl | None = None
    grafana_bearer_token: SecretStr | None = None
    gateway_loki_uid: str | None = None
    nginx_loki_uid: str | None = None  # Nginx access log (fault-point correlation)
    business_loki_uid: str | None = None  # business app log (exception signature)
    error_exclusions_file: Path | None = None  # default: <topology_dir>/error_exclusions.yaml
    upstream_timeout_seconds: float = Field(default=5, gt=0, le=30)
    llm_base_url: AnyHttpUrl | None = None
    llm_api_key: SecretStr | None = None
    llm_model: str | None = None
    llm_error_analysis_enabled: bool = False  # error-log samples are masked, but keep LLM off by default
    llm_timeout_seconds: float = Field(default=6.0, gt=0, le=30)
    llm_request_extra: str | None = None  # JSON merged into the advisory payload, e.g. '{"thinking":{"type":"disabled"}}'
    model_config = SettingsConfigDict(env_file=".env", extra="ignore", env_ignore_empty=True)

    @model_validator(mode="after")
    def check_real_settings(self):
        if not self.mock_mode and (not self.prometheus_url or not self.loki_url):
            raise ValueError("PROMETHEUS_URL and LOKI_URL are required outside MOCK_MODE")
        if self.gateway_backend == "loki" and not self.mock_mode and not (
            (self.grafana_url and self.gateway_loki_uid) or self.loki_url
        ):
            raise ValueError("GATEWAY_BACKEND=loki needs GRAFANA_URL+GATEWAY_LOKI_UID or LOKI_URL")
        if any((self.llm_base_url, self.llm_api_key, self.llm_model)) and not all(
            (self.llm_base_url, self.llm_api_key, self.llm_model)
        ):
            raise ValueError("configure all of LLM_BASE_URL, LLM_API_KEY, LLM_MODEL, or none")
        return self


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings()
