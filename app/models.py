"""Data models for SigmaForge conversions."""

from dataclasses import dataclass, field
from typing import Optional
from enum import Enum


class RuleFormat(Enum):
    YARA = "yara"
    SIGMA = "sigma"
    SURICATA = "suricata"


class SIEMBackend(Enum):
    ELASTIC = "elastic"
    SPLUNK = "splunk"
    DEFENDER = "defender"
    SENTINELONE = "sentinelone"
    QRADAR = "qradar"


@dataclass
class ConversionRequest:
    source_format: RuleFormat
    target_format: RuleFormat
    source_rule: str
    backends: list = field(default_factory=list)


@dataclass
class ConversionResult:
    success: bool
    source_format: str
    target_format: str
    converted_rule: str = ""
    backend_queries: dict = field(default_factory=dict)
    attack_tags: list = field(default_factory=list)
    validation_errors: list = field(default_factory=list)
    warnings: list = field(default_factory=list)
    error: Optional[str] = None

    def to_dict(self):
        return {
            "success": self.success,
            "source_format": self.source_format,
            "target_format": self.target_format,
            "converted_rule": self.converted_rule,
            "backend_queries": self.backend_queries,
            "attack_tags": self.attack_tags,
            "validation_errors": self.validation_errors,
            "warnings": self.warnings,
            "error": self.error,
        }
