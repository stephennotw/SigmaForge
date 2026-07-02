"""Microsoft Defender / Sentinel KQL query backend."""

from ..parsers.sigma_parser import SigmaRule
from ._common import expand_detection_value, extract_field_names

# Sentinel value for Sigma's field-less "keyword list" detection form, where
# KQL's "has" operator searches every column of the row.
DEFAULT_FIELD = "*"


SIGMA_TO_KQL_TABLE = {
    "process_creation": "DeviceProcessEvents",
    "image_load": "DeviceImageLoadEvents",
    "file_event": "DeviceFileEvents",
    "registry_event": "DeviceRegistryEvents",
    "network_connection": "DeviceNetworkEvents",
    "dns_query": "DeviceEvents",
    "proxy": "DeviceNetworkEvents",
    "firewall": "DeviceNetworkEvents",
}

SIGMA_TO_KQL_FIELD = {
    "CommandLine": "ProcessCommandLine",
    "Image": "FolderPath",
    "ParentImage": "InitiatingProcessFolderPath",
    "ParentCommandLine": "InitiatingProcessCommandLine",
    "TargetFilename": "FolderPath",
    "TargetObject": "RegistryKey",
    "DestinationIp": "RemoteIP",
    "DestinationPort": "RemotePort",
    "DestinationHostname": "RemoteUrl",
    "SourceIp": "LocalIP",
    "User": "AccountName",
    "ImageLoaded": "FolderPath",
    "QueryName": "RemoteUrl",
}


class DefenderBackend:
    name = "Microsoft Defender / Sentinel (KQL)"
    id = "defender"

    def generate(self, rule: SigmaRule) -> str:
        detection = rule.detection or {}
        category = rule.logsource.get("category", "process_creation")
        table = SIGMA_TO_KQL_TABLE.get(category, "DeviceProcessEvents")

        where_parts = []

        for key, value in detection.items():
            if key == "condition":
                continue
            clause = expand_detection_value(value, self._make_clause, DEFAULT_FIELD, " and ", " or ")
            if clause:
                where_parts.append(clause)

        if not where_parts:
            return "// No query generated"

        query = f"{table}\n| where " + "\n    and ".join(where_parts)
        query += f"\n| project Timestamp, DeviceName, {', '.join(self._get_kql_fields(detection))}"
        return query

    def _make_clause(self, field: str, modifier: str, value) -> str:
        kql_field = field if field == DEFAULT_FIELD else SIGMA_TO_KQL_FIELD.get(field, field)
        if kql_field == DEFAULT_FIELD:
            escaped = str(value).replace("'", "\\'")
            return f"{kql_field} has '{escaped}'"
        if isinstance(value, (int, float)) and not modifier:
            return f"{kql_field} == {value}"
        escaped = str(value).replace("'", "\\'")
        if modifier == "contains":
            return f"{kql_field} contains '{escaped}'"
        elif modifier == "startswith":
            return f"{kql_field} startswith '{escaped}'"
        elif modifier == "endswith":
            return f"{kql_field} endswith '{escaped}'"
        elif modifier == "re":
            return f"{kql_field} matches regex '{escaped}'"
        else:
            return f"{kql_field} == '{escaped}'"

    def _get_kql_fields(self, detection: dict) -> list:
        fields = set()
        for key, value in detection.items():
            if key == "condition":
                continue
            for base in extract_field_names(value):
                fields.add(SIGMA_TO_KQL_FIELD.get(base, base))
        return sorted(fields) if fields else ["ProcessCommandLine"]
