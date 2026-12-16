import re
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, field_validator


LABEL = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")


def normalize_domain(value: str) -> str:
    value = value.strip().removesuffix(".")
    try:
        value = value.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("invalid DNS domain") from exc
    if len(value) > 253 or "." not in value or any(
        not DNS_LABEL.fullmatch(label) for label in value.split(".")
    ):
        raise ValueError("provide a DNS domain, without URL, port, or path")
    return value


def checked_selector(labels: dict[str, str]) -> dict[str, str]:
    if not labels or any(
        not LABEL.fullmatch(key) or not val.strip() or len(val) > 512 or
        any(ord(char) < 32 for char in val) for key, val in labels.items()
    ):
        raise ValueError("selectors need non-empty, valid exact-match labels")
    return labels


class Gateway(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prom_selector: dict[str, str]
    _validate = field_validator("prom_selector")(checked_selector)


class Backend(BaseModel):
    model_config = ConfigDict(extra="forbid")
    prom_selector: dict[str, str]
    log_selector: dict[str, str]
    _validate = field_validator("prom_selector", "log_selector")(checked_selector)


class Topology(BaseModel):
    model_config = ConfigDict(extra="forbid")
    cluster: str
    gateway: Gateway
    backend: Backend

    @field_validator("cluster")
    @classmethod
    def require_cluster(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("cluster must be non-empty")
        return value


def _merge(base: dict, overlay: dict) -> dict:
    merged = dict(base)
    for key, value in overlay.items():
        if value is None:
            merged.pop(key, None)
        elif isinstance(value, dict):
            previous = merged.get(key)
            merged[key] = _merge(previous if isinstance(previous, dict) else {}, value)
        else:
            merged[key] = value
    return merged


def _read(path: Path) -> dict[str, dict]:
    document = yaml.safe_load(path.read_text(encoding="utf-8"))
    if not isinstance(document, dict) or set(document) != {"domains"} or not isinstance(document["domains"], dict):
        raise ValueError(f"{path.name}: expected top-level domains mapping")
    domains: dict[str, dict] = {}
    for name, entry in document["domains"].items():
        if not isinstance(name, str) or not isinstance(entry, dict):
            raise ValueError(f"{path.name}: invalid domain entry")
        name = normalize_domain(name)
        if name in domains:
            raise ValueError(f"{path.name}: duplicate normalized domain {name}")
        domains[name] = entry
    return domains


class TopologyResolver:
    def __init__(self, directory: Path):
        auto = _read(directory / "topology_auto.yaml")
        manual = _read(directory / "topology_manual.yaml")
        self._domains = {
            name: Topology.model_validate(_merge(auto.get(name, {}), manual.get(name, {})))
            for name in sorted(auto.keys() | manual.keys())
        }
        for entry in self._domains.values():
            if entry.backend.log_selector.get("level", "error").lower() not in {"error", "err", "fatal", "critical"}:
                raise ValueError("backend.log_selector level must be an error severity")
            if "status" in entry.gateway.prom_selector or "status" in entry.backend.prom_selector:
                raise ValueError("prom_selector must not pin the status label")
            if "client_ip" in entry.gateway.prom_selector:
                raise ValueError("gateway prom_selector must not pin the client_ip label")

    def resolve_topology(self, domain: str) -> Topology | None:
        return self._domains.get(normalize_domain(domain))


def resolve_topology(domain: str, directory: Path | None = None) -> Topology | None:
    if directory is None:
        from app.config import get_settings
        directory = get_settings().topology_dir
    return TopologyResolver(directory).resolve_topology(domain)
