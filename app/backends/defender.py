"""Microsoft Defender / Sentinel KQL query backend."""

from ..parsers.sigma_parser import SigmaRule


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
            if isinstance(value, dict):
                for field_name, patterns in value.items():
                    base_field = field_name.split("|")[0]
                    modifier = field_name.split("|", 1)[1] if "|" in field_name else ""
                    kql_field = SIGMA_TO_KQL_FIELD.get(base_field, base_field)

                    if isinstance(patterns, list):
                        clauses = [self._make_clause(kql_field, modifier, str(p)) for p in patterns]
                        where_parts.append("(" + " or ".join(clauses) + ")")
                    elif isinstance(patterns, str):
                        where_parts.append(self._make_clause(kql_field, modifier, patterns))
                    elif isinstance(patterns, (int, float)):
                        where_parts.append(f"{kql_field} == {patterns}")

        if not where_parts:
            return "// No query generated"

        query = f"{table}\n| where " + "\n    and ".join(where_parts)
        query += f"\n| project Timestamp, DeviceName, {', '.join(self._get_kql_fields(detection))}"
        return query

    def _make_clause(self, field: str, modifier: str, value: str) -> str:
        escaped = value.replace("'", "\\'")
        if modifier == "contains":
            return f"{field} contains '{escaped}'"
        elif modifier == "startswith":
            return f"{field} startswith '{escaped}'"
        elif modifier == "endswith":
            return f"{field} endswith '{escaped}'"
        elif modifier == "re":
            return f"{field} matches regex '{escaped}'"
        else:
            return f"{field} == '{escaped}'"

    def _get_kql_fields(self, detection: dict) -> list:
        fields = set()
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                for field_name in value.keys():
                    base = field_name.split("|")[0]
                    kql = SIGMA_TO_KQL_FIELD.get(base, base)
                    fields.add(kql)
        return sorted(fields) if fields else ["ProcessCommandLine"]
