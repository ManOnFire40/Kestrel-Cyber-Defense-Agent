"""Hunting: Sigma rules -> native SIEM queries (SPL, AQL, ...).

Uses pySigma and its backends (pip install -e ".[sigma]"). Each SIEM
instance can have its own field mapping in config/field_mappings/<instance>.yml
(a pySigma processing pipeline), because your field names differ from Sigma's.
New SIEMs: add their pySigma backend to BACKENDS.
"""
from __future__ import annotations

import importlib
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

# query language -> (backend module, class, default pipeline module, pipeline function)
BACKENDS: dict[str, tuple[str, str, str | None, str | None]] = {
    "spl": ("sigma.backends.splunk", "SplunkBackend", None, None),
    "aql": ("sigma.backends.QRadarAQL", "QRadarAQLBackend",
            "sigma.pipelines.QRadarAQL", "QRadarAQL_fields_pipeline"),
    "kql": ("sigma.backends.kusto", "KustoBackend", "sigma.pipelines.microsoft365defender",
            "microsoft_365_defender_pipeline"),
    "lucene": ("sigma.backends.elasticsearch", "LuceneBackend", None, None),
}


class HuntError(Exception):
    pass


@dataclass
class SigmaRuleInfo:
    id: str
    title: str
    level: str
    tags: list[str]
    path: Path
    description: str = ""


def _require_pysigma():
    try:
        from sigma.collection import SigmaCollection  # noqa: F401
    except ImportError as e:
        raise HuntError('pySigma is not installed. Run: pip install -e ".[sigma]"') from e


def validate(rule_yaml: str) -> dict[str, Any]:
    """Parse and validate a Sigma rule. Returns the parsed dict."""
    _require_pysigma()
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    try:
        data = yaml.safe_load(rule_yaml)
    except yaml.YAMLError as e:
        raise HuntError(f"rule is not valid YAML: {e}") from e
    if not isinstance(data, dict) or "detection" not in data or "logsource" not in data:
        raise HuntError("rule needs at least title, logsource and detection")
    try:
        coll = SigmaCollection.from_yaml(rule_yaml)
        errors = [str(e) for r in coll.rules for e in getattr(r, "errors", [])]
    except SigmaError as e:
        raise HuntError(f"invalid Sigma rule: {e}") from e
    if errors:
        raise HuntError("invalid Sigma rule: " + "; ".join(errors))
    return data


def translate(rule_yaml: str, language: str, mapping_file: Path | None = None) -> list[str]:
    _require_pysigma()
    from sigma.collection import SigmaCollection
    from sigma.exceptions import SigmaError
    from sigma.processing.pipeline import ProcessingPipeline

    validate(rule_yaml)
    if language not in BACKENDS:
        raise HuntError(f"no Sigma backend for '{language}' (have: {sorted(BACKENDS)})")
    mod, cls, pmod, pfn = BACKENDS[language]
    try:
        backend_cls = getattr(importlib.import_module(mod), cls)
    except (ImportError, AttributeError) as e:
        raise HuntError(f"Sigma backend for {language} not installed ({mod})") from e

    pipeline = None
    if pmod and pfn:
        try:
            pipeline = getattr(importlib.import_module(pmod), pfn)()
        except (ImportError, AttributeError):
            pipeline = None
    if mapping_file and mapping_file.exists():
        custom = ProcessingPipeline.from_yaml(mapping_file.read_text(encoding="utf-8"))
        pipeline = custom if pipeline is None else pipeline + custom
    try:
        backend = backend_cls(pipeline) if pipeline is not None else backend_cls()
        return [str(q) for q in backend.convert(SigmaCollection.from_yaml(rule_yaml))]
    except SigmaError as e:
        raise HuntError(f"cannot convert to {language}: {e}") from e


class HuntLibrary:
    """Your Sigma hunt rules in rules/sigma/ (*.yml)."""

    def __init__(self, folder: Path):
        self.folder = folder

    def list(self) -> list[SigmaRuleInfo]:
        out = []
        for p in sorted(self.folder.glob("**/*.y*ml")):
            try:
                d = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
            except yaml.YAMLError:
                continue
            if isinstance(d, dict) and "detection" in d:
                out.append(SigmaRuleInfo(str(d.get("id") or p.stem), str(d.get("title") or p.stem),
                                         str(d.get("level") or ""), list(d.get("tags") or []), p,
                                         str(d.get("description") or "")))
        return out

    def get(self, rule_id: str) -> str:
        for info in self.list():
            if info.id == rule_id or info.path.stem == rule_id:
                return info.path.read_text(encoding="utf-8")
        raise HuntError(f"no hunt rule '{rule_id}' in {self.folder}")
