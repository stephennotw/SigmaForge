"""Splunk SPL query backend."""

from ..parsers.sigma_parser import SigmaRule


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
            if isinstance(value, dict):
                for field_name, patterns in value.items():
                    base_field = field_name.split("|")[0]
                    modifier = ""
                    if "|" in field_name:
                        modifier = field_name.split("|", 1)[1]

                    if isinstance(patterns, list):
                        clauses = [self._make_clause(base_field, modifier, str(p)) for p in patterns]
                        search_parts.append("(" + " OR ".join(clauses) + ")")
                    elif isinstance(patterns, str):
                        search_parts.append(self._make_clause(base_field, modifier, patterns))
                    elif isinstance(patterns, (int, float)):
                        search_parts.append(f"{base_field}={patterns}")

        if not search_parts:
            return "| // No query generated"

        query = f'index={index} ' + " ".join(search_parts)
        query += f'\n| table _time, host, {", ".join(self._get_fields(detection))}'
        return query

    def _make_clause(self, field: str, modifier: str, value: str) -> str:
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
            if isinstance(value, dict):
                for field_name in value.keys():
                    fields.add(field_name.split("|")[0])
        return sorted(fields) if fields else ["source", "dest"]
