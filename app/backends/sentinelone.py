"""SentinelOne Deep Visibility query backend."""

from ..parsers.sigma_parser import SigmaRule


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
            if isinstance(value, dict):
                for field_name, patterns in value.items():
                    base_field = field_name.split("|")[0]
                    modifier = field_name.split("|", 1)[1] if "|" in field_name else ""
                    s1_field = S1_FIELD_MAP.get(base_field, base_field)

                    if isinstance(patterns, list):
                        clauses = [self._make_clause(s1_field, modifier, str(p)) for p in patterns]
                        parts.append("(" + " OR ".join(clauses) + ")")
                    elif isinstance(patterns, str):
                        parts.append(self._make_clause(s1_field, modifier, patterns))

        return " AND ".join(parts) if parts else "// No query generated"

    def _make_clause(self, field: str, modifier: str, value: str) -> str:
        escaped = value.replace('"', '\\"')
        if modifier in ("contains", ""):
            return f'{field} ContainsCIS "{escaped}"'
        elif modifier == "startswith":
            return f'{field} startswithCIS "{escaped}"'
        elif modifier == "endswith":
            return f'{field} endswithCIS "{escaped}"'
        elif modifier == "re":
            return f'{field} RegExp "{escaped}"'
        else:
            return f'{field} ContainsCIS "{escaped}"'
