"""Splunk SPL query backend."""

from ..parsers.sigma_parser import SigmaRule
from ._common import expand_detection_value, extract_field_names

# Sigma's field-less "keyword list" detection form has no field to search —
# _raw is Splunk's built-in field holding the full raw event text.
DEFAULT_FIELD = "_raw"


class SplunkBackend:
    name = "Splunk SPL"
    id = "splunk"

    def generate(self, rule: SigmaRule) -> str:
        detection = rule.detection or {}
        search_parts = []
        index = self._infer_index(rule)

        for key, value in detection.items():
            if key == "condition":
                continue
            clause = expand_detection_value(value, self._make_clause, DEFAULT_FIELD, " ", " OR ")
            if clause:
                search_parts.append(clause)

        if not search_parts:
            return "| // No query generated"

        query = f'index={index} ' + " ".join(search_parts)
        query += f'\n| table _time, host, {", ".join(self._get_fields(detection))}'
        return query

    def _make_clause(self, field: str, modifier: str, value) -> str:
        if isinstance(value, (int, float)) and not modifier:
            return f"{field}={value}"
        value = str(value)
        if modifier == "contains":
            return f'{field}="*{value}*"'
        elif modifier == "startswith":
            return f'{field}="{value}*"'
        elif modifier == "endswith":
            return f'{field}="*{value}"'
        elif modifier == "re":
            return f'| regex {field}="{value}"'
        else:
            return f'{field}="{value}"'

    @staticmethod
    def _infer_index(rule: SigmaRule) -> str:
        cat = rule.logsource.get("category", "")
        product = rule.logsource.get("product", "")
        if product == "windows":
            return "wineventlog"
        if cat in ("proxy", "firewall"):
            return "proxy"
        if "dns" in cat:
            return "dns"
        return "main"

    @staticmethod
    def _get_fields(detection: dict) -> list:
        fields = set()
        for key, value in detection.items():
            if key == "condition":
                continue
            fields.update(extract_field_names(value))
        return sorted(fields) if fields else ["source", "dest"]
