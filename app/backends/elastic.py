"""Elasticsearch / Kibana query backend."""

from ..parsers.sigma_parser import SigmaRule


class ElasticBackend:
    name = "Elasticsearch / Kibana"
    id = "elastic"

    def generate(self, rule: SigmaRule) -> str:
        detection = rule.detection or {}
        parts = []

        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                field_parts = []
                for field_name, patterns in value.items():
                    base_field = field_name.split("|")[0]
                    modifier = ""
                    if "|" in field_name:
                        modifier = field_name.split("|", 1)[1]

                    if isinstance(patterns, list):
                        clauses = []
                        for p in patterns:
                            clauses.append(self._make_clause(base_field, modifier, str(p)))
                        field_parts.append("(" + " OR ".join(clauses) + ")")
                    elif isinstance(patterns, str):
                        field_parts.append(self._make_clause(base_field, modifier, patterns))
                    elif isinstance(patterns, (int, float)):
                        field_parts.append(f"{base_field}:{patterns}")

                condition = detection.get("condition", "selection")
                joiner = " AND " if "all of" in condition else " AND "
                parts.append(joiner.join(field_parts))

        return " AND ".join(parts) if parts else "// No query generated"

    def _make_clause(self, field: str, modifier: str, value: str) -> str:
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
