"""Sigma rule parser and validator."""

import yaml
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class SigmaRule:
    title: str = ""
    id: str = ""
    status: str = "experimental"
    level: str = "medium"
    description: str = ""
    author: str = ""
    date: str = ""
    references: list = field(default_factory=list)
    tags: list = field(default_factory=list)
    logsource: dict = field(default_factory=dict)
    detection: dict = field(default_factory=dict)
    falsepositives: list = field(default_factory=list)
    raw: dict = field(default_factory=dict)


class SigmaParser:
    """Parse and validate Sigma YAML rules."""

    REQUIRED_FIELDS = ["title", "logsource", "detection"]

    def parse(self, raw_yaml: str) -> SigmaRule:
        data = yaml.safe_load(raw_yaml)
        if not isinstance(data, dict):
            raise ValueError("Invalid Sigma rule: expected YAML mapping")

        rule = SigmaRule(raw=data)
        rule.title = data.get("title", "")
        rule.id = data.get("id", "")
        rule.status = data.get("status", "experimental")
        rule.level = data.get("level", "medium")
        rule.description = data.get("description", "")
        rule.author = data.get("author", "")
        rule.date = str(data.get("date", ""))
        rule.references = data.get("references", [])
        rule.tags = data.get("tags", [])
        rule.logsource = data.get("logsource", {})
        rule.detection = data.get("detection", {})
        rule.falsepositives = data.get("falsepositives", [])
        return rule

    def validate(self, rule: SigmaRule) -> list[str]:
        errors = []
        if not rule.title:
            errors.append("Missing required field: title")
        if not rule.logsource:
            errors.append("Missing required field: logsource")
        if not rule.detection:
            errors.append("Missing required field: detection")
        if rule.detection and "condition" not in rule.detection:
            errors.append("Detection block missing 'condition' field")
        if rule.logsource and "category" not in rule.logsource and "product" not in rule.logsource:
            errors.append("Logsource should have 'category' or 'product'")
        if rule.level not in ("informational", "low", "medium", "high", "critical"):
            errors.append(f"Invalid level: {rule.level}")
        if rule.status not in ("stable", "test", "experimental", "deprecated", "unsupported"):
            errors.append(f"Invalid status: {rule.status}")
        return errors

    def to_yaml(self, rule: SigmaRule) -> str:
        data = {}
        if rule.title:
            data["title"] = rule.title
        if rule.id:
            data["id"] = rule.id
        data["status"] = rule.status
        data["level"] = rule.level
        if rule.description:
            data["description"] = rule.description
        if rule.author:
            data["author"] = rule.author
        if rule.date:
            data["date"] = rule.date
        if rule.references:
            data["references"] = rule.references
        if rule.tags:
            data["tags"] = rule.tags
        if rule.logsource:
            data["logsource"] = rule.logsource
        if rule.detection:
            data["detection"] = rule.detection
        if rule.falsepositives:
            data["falsepositives"] = rule.falsepositives
        return yaml.dump(data, default_flow_style=False, sort_keys=False, allow_unicode=True)
