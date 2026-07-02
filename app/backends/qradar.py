"""IBM QRadar AQL query backend."""

from ..parsers.sigma_parser import SigmaRule
from ._common import expand_detection_value

# Sigma's field-less "keyword list" detection form has no field to search —
# UTF8(payload) is QRadar's full raw event payload.
DEFAULT_FIELD = "UTF8(payload)"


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
            clause = expand_detection_value(value, self._make_clause, DEFAULT_FIELD, " AND ", " OR ")
            if clause:
                where_parts.append(clause)

        if not where_parts:
            return "-- No query generated"

        where_clause = " AND ".join(where_parts)
        return f"SELECT * FROM events WHERE {where_clause} LAST 24 HOURS"

    def _make_clause(self, field: str, modifier: str, value) -> str:
        qr_field = field if field == DEFAULT_FIELD else QRADAR_FIELD_MAP.get(field, f'"{field}"')
        if isinstance(value, (int, float)) and not modifier:
            return f"{qr_field} = {value}"
        escaped = str(value).replace("'", "''")
        if modifier == "contains":
            return f"{qr_field} ILIKE '%{escaped}%'"
        elif modifier == "startswith":
            return f"{qr_field} ILIKE '{escaped}%'"
        elif modifier == "endswith":
            return f"{qr_field} ILIKE '%{escaped}'"
        elif modifier == "re":
            return f"{qr_field} MATCHES '{escaped}'"
        else:
            return f"{qr_field} = '{escaped}'"
