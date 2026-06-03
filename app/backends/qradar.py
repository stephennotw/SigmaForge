"""IBM QRadar AQL query backend."""

from ..parsers.sigma_parser import SigmaRule


QRADAR_FIELD_MAP = {
    "CommandLine": "Command",
    "Image": "\"Image\"",
    "ParentImage": "\"ParentImage\"",
    "TargetFilename": "Filename",
    "DestinationIp": "destinationip",
    "DestinationPort": "destinationport",
    "DestinationHostname": "\"DestinationHostname\"",
    "SourceIp": "sourceip",
    "User": "username",
    "QueryName": "\"DNS_QueryName\"",
}


class QRadarBackend:
    name = "IBM QRadar (AQL)"
    id = "qradar"

    def generate(self, rule: SigmaRule) -> str:
        detection = rule.detection or {}
        where_parts = []

        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                for field_name, patterns in value.items():
                    base_field = field_name.split("|")[0]
                    modifier = field_name.split("|", 1)[1] if "|" in field_name else ""
                    qr_field = QRADAR_FIELD_MAP.get(base_field, f'"{base_field}"')

                    if isinstance(patterns, list):
                        clauses = [self._make_clause(qr_field, modifier, str(p)) for p in patterns]
                        where_parts.append("(" + " OR ".join(clauses) + ")")
                    elif isinstance(patterns, str):
                        where_parts.append(self._make_clause(qr_field, modifier, patterns))
                    elif isinstance(patterns, (int, float)):
                        where_parts.append(f"{qr_field} = {patterns}")

        if not where_parts:
            return "-- No query generated"

        where_clause = " AND ".join(where_parts)
        return f"SELECT * FROM events WHERE {where_clause} LAST 24 HOURS"

    def _make_clause(self, field: str, modifier: str, value: str) -> str:
        escaped = value.replace("'", "''")
        if modifier == "contains":
            return f"{field} ILIKE '%{escaped}%'"
        elif modifier == "startswith":
            return f"{field} ILIKE '{escaped}%'"
        elif modifier == "endswith":
            return f"{field} ILIKE '%{escaped}'"
        elif modifier == "re":
            return f"{field} MATCHES '{escaped}'"
        else:
            return f"{field} = '{escaped}'"
