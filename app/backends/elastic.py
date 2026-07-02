"""Elasticsearch / Kibana query backend."""

from ..parsers.sigma_parser import SigmaRule
from ._common import expand_detection_value

# Sigma's field-less "keyword list" detection form has no field to search —
# "message" is the conventional ECS field holding free-text log content.
DEFAULT_FIELD = "message"


class ElasticBackend:
    name = "Elasticsearch / Kibana"
    id = "elastic"

    def generate(self, rule: SigmaRule) -> str:
        detection = rule.detection or {}
        parts = []

        for key, value in detection.items():
            if key == "condition":
                continue
            clause = expand_detection_value(value, self._make_clause, DEFAULT_FIELD, " AND ", " OR ")
            if clause:
                parts.append(clause)

        return " AND ".join(parts) if parts else "// No query generated"

    def _make_clause(self, field: str, modifier: str, value) -> str:
        if isinstance(value, (int, float)) and not modifier:
            return f"{field}:{value}"
        value = str(value)
        if modifier == "contains":
            return f'{field}:*{self._escape(value)}*'
        elif modifier == "startswith":
            return f'{field}:{self._escape(value)}*'
        elif modifier == "endswith":
            return f'{field}:*{self._escape(value)}'
        elif modifier == "re":
            return f'{field}:/{value}/'
        else:
            return f'{field}:"{self._escape(value)}"'

    @staticmethod
    def _escape(value: str) -> str:
        special = ['\\', '"', ':', '(', ')', '[', ']', '{', '}', '!', '^', '~', '*', '?', '+', '-', '&', '|']
        for ch in special:
            value = value.replace(ch, f"\\{ch}")
        return value
