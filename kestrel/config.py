"""Configuration loading.

Two files under ``<KESTREL_HOME>/config``:
  kestrel.yaml       - storage, network, LLM, scoring
  connectors.yaml  - connector instances (one entry per tool/server)

Relative paths are resolved against KESTREL_HOME, so the whole install can be
moved to another drive by moving the folder or by pointing paths elsewhere.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, Field, field_validator


class StorageConfig(BaseModel):
    # Any SQLAlchemy URL. Default is SQLite in data_dir. For a bigger setup
    # later: postgresql+psycopg://kestrel@db-host/kestrel (pip install kestrel[postgres]).
    url: str | None = None
    data_dir: Path = Path("data")
    cases_dir: Path = Path("cases")
    logs_dir: Path = Path("logs")


class NetworkConfig(BaseModel):
    egress_allowlist: list[str] = Field(default_factory=lambda: ["127.0.0.1", "localhost"])
    ca_bundle: str | None = None  # path to your internal CA PEM
    internal_domains: list[str] = Field(default_factory=list)  # never sent to external TIPs

    @field_validator("egress_allowlist", "internal_domains", mode="before")
    @classmethod
    def _none_is_empty(cls, v):
        # A YAML key with only commented-out items loads as None.
        return [] if v is None else v


class LLMConfig(BaseModel):
    enabled: bool = False
    base_url: str = "http://127.0.0.1:11434/v1"  # Ollama's OpenAI-compatible API
    fast_model: str | None = None
    reasoning_model: str | None = None
    api_key_secret: str | None = None
    timeout_s: float = 300.0
    max_context_tokens: int = 4096


class AgentConfig(BaseModel):
    confirm_searches: bool = True  # analyst confirms each SIEM query before it runs
    max_steps: int = 15  # tool calls per request
    max_search_results: int = 500
    tool_result_chars: int = 8000  # per tool result sent to the model
    action_ttl_hours: float = 24.0  # unapproved proposals expire
    temperature: float = 0.1


class ScoringConfig(BaseModel):
    source_weights: dict[str, float] = Field(default_factory=lambda: {"misp": 1.0, "groupib": 1.0})
    half_life_days: float = 180.0
    min_decay: float = 0.3
    corroboration_bonus: int = 10
    malicious_threshold: int = 70
    suspicious_threshold: int = 40
    cache_ttl_hours: float = 24.0


class ConnectorInstance(BaseModel):
    id: str
    type: str
    enabled: bool = True
    settings: dict[str, Any] = Field(default_factory=dict)
    secrets: dict[str, str] = Field(default_factory=dict)  # role -> secret name

    @field_validator("id")
    @classmethod
    def _id_ok(cls, v: str) -> str:
        if not v or any(c in v for c in " /\\"):
            raise ValueError("connector id must be non-empty with no spaces or slashes")
        return v


class KestrelConfig(BaseModel):
    home: Path
    storage: StorageConfig = Field(default_factory=StorageConfig)
    network: NetworkConfig = Field(default_factory=NetworkConfig)
    llm: LLMConfig = Field(default_factory=LLMConfig)
    scoring: ScoringConfig = Field(default_factory=ScoringConfig)
    agent: AgentConfig = Field(default_factory=AgentConfig)
    connectors: list[ConnectorInstance] = Field(default_factory=list)

    def path(self, p: Path) -> Path:
        return p if p.is_absolute() else (self.home / p)

    @property
    def data_dir(self) -> Path:
        return self.path(self.storage.data_dir)

    @property
    def cases_dir(self) -> Path:
        return self.path(self.storage.cases_dir)

    @property
    def logs_dir(self) -> Path:
        return self.path(self.storage.logs_dir)

    @property
    def db_url(self) -> str:
        if self.storage.url:
            return self.storage.url
        return "sqlite:///" + (self.data_dir / "kestrel.db").as_posix()


class ConfigError(Exception):
    pass


def resolve_home(explicit: str | None = None) -> Path:
    if explicit:
        return Path(explicit).resolve()
    env = os.environ.get("KESTREL_HOME")
    if env:
        return Path(env).resolve()
    return Path.cwd().resolve()


def _read_yaml(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {}
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    except yaml.YAMLError as e:
        raise ConfigError(f"{path}: invalid YAML: {e}") from e
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping at top level")
    return data


def load_config(home: Path) -> KestrelConfig:
    main = _read_yaml(home / "config" / "kestrel.yaml")
    conn = _read_yaml(home / "config" / "connectors.yaml")
    ids = [c.get("id") for c in conn.get("connectors", []) or []]
    dupes = {i for i in ids if ids.count(i) > 1}
    if dupes:
        raise ConfigError(f"duplicate connector ids: {sorted(dupes)}")
    try:
        return KestrelConfig(home=home, connectors=conn.get("connectors", []) or [], **main)
    except Exception as e:  # pydantic ValidationError -> readable message
        raise ConfigError(str(e)) from e
