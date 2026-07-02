"""SentinelOne Deep Visibility query backend."""

from ..parsers.sigma_parser import SigmaRule
from ._common import expand_detection_value

# Sigma's field-less "keyword list" detection form has no field to search —
# fall back to a bare full-text match against the event's command line.
DEFAULT_FIELD = "CmdLine"


S1_FIELD_MAP = {
    "CommandLine": "CmdLine",
    "Image": "TgtFilePath",
    "ParentImage": "SrcProcImagePath",
    "ParentCommandLine": "SrcProcCmdLine",
    "TargetFilename": "TgtFilePath",
    "TargetObject": "RegistryKeyPath",
    "DestinationIp": "DstIP",
    "DestinationPort": "DstPort",
    "DestinationHostname": "DNS",
    "SourceIp": "SrcIP",
    "User": "UserName",
    "ImageLoaded": "ModulePath",
    "QueryName": "DNS",
}


class SentinelOneBackend:
    name = "SentinelOne Deep Visibility"
    id = "sentinelone"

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
        s1_field = S1_FIELD_MAP.get(field, field)
        escaped = str(value).replace('"', '\\"')
        if modifier == "startswith":
            return f'{s1_field} startswithCIS "{escaped}"'
        elif modifier == "endswith":
            return f'{s1_field} endswithCIS "{escaped}"'
        elif modifier == "re":
            return f'{s1_field} RegExp "{escaped}"'
        else:
            return f'{s1_field} ContainsCIS "{escaped}"'
