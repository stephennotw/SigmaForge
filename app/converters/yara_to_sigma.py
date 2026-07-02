"""YARA to Sigma conversion with field-aware mapping."""

import json
import os
import uuid
from datetime import date

from ..parsers.yara_parser import YaraParser, YaraRule, YaraString
from ..parsers.sigma_parser import SigmaRule


# Built-in context-aware field mapping: analyze YARA rule content to pick Sigma
# fields. Kept as a fallback if mappings/field_mappings.json is unavailable
# (e.g. the app is installed as a package without the repo's data files).
_DEFAULT_FIELD_CONTEXT_MAP = {
    "pe_imports": {
        "keywords": ["import", "dll", "loadlibrary", "getprocaddress", "kernel32", "ntdll", "advapi32"],
        "sigma_field": "ImageLoaded",
        "logsource": {"category": "image_load", "product": "windows"},
    },
    "registry": {
        "keywords": ["hkey_", "registry", "regkey", "currentversion\\run", "software\\microsoft"],
        "sigma_field": "TargetObject",
        "logsource": {"category": "registry_event", "product": "windows"},
    },
    "network": {
        "keywords": ["http", "https", "user-agent", "host:", "get /", "post /", "connect", "socket"],
        "sigma_field": "DestinationHostname",
        "logsource": {"category": "proxy"},
    },
    "file_system": {
        "keywords": ["\\appdata\\", "\\temp\\", "\\programdata\\", ".exe", ".dll", ".bat", ".ps1", ".vbs"],
        "sigma_field": "TargetFilename",
        "logsource": {"category": "file_event", "product": "windows"},
    },
    "process": {
        "keywords": ["cmd.exe", "powershell", "wscript", "cscript", "mshta", "regsvr32", "rundll32", "certutil"],
        "sigma_field": "CommandLine",
        "logsource": {"category": "process_creation", "product": "windows"},
    },
    "dns": {
        "keywords": ["dns", "nslookup", "resolve", "dnsapi"],
        "sigma_field": "QueryName",
        "logsource": {"category": "dns_query", "product": "windows"},
    },
}

_MAPPINGS_PATH = os.path.join(os.path.dirname(__file__), "..", "..", "mappings", "field_mappings.json")


def _load_field_context_map(path: str = _MAPPINGS_PATH) -> dict:
    """Load context rules from mappings/field_mappings.json, falling back to
    the built-in defaults if the file is missing or malformed."""
    if os.path.exists(path):
        try:
            with open(path, "r") as f:
                data = json.load(f)
            return {
                rule["context"]: {
                    "keywords": rule["keywords"],
                    "sigma_field": rule["sigma_field"],
                    "logsource": rule["logsource"],
                }
                for rule in data.get("context_rules", [])
            }
        except (json.JSONDecodeError, KeyError, OSError):
            pass
    return dict(_DEFAULT_FIELD_CONTEXT_MAP)


FIELD_CONTEXT_MAP = _load_field_context_map()

DEFAULT_LOGSOURCE = {"category": "process_creation", "product": "windows"}
DEFAULT_FIELD = "CommandLine"


class YaraToSigmaConverter:
    """Convert YARA rules to Sigma detection rules."""

    def __init__(self):
        self.parser = YaraParser()

    def convert(self, raw_yara: str) -> list[dict]:
        rules = self.parser.parse(raw_yara)
        results = []
        for rule in rules:
            sigma, warnings = self._convert_rule(rule)
            results.append({"sigma": sigma, "warnings": warnings})
        return results

    def _convert_rule(self, rule: YaraRule) -> tuple[SigmaRule, list[str]]:
        warnings = []
        sigma = SigmaRule()

        sigma.title = self._format_title(rule.name)
        sigma.id = str(uuid.uuid4())
        sigma.status = "experimental"
        sigma.description = rule.meta.get("description", f"Converted from YARA rule: {rule.name}")
        sigma.author = rule.meta.get("author", "SigmaForge (auto-converted)")
        sigma.date = str(date.today())

        if rule.meta.get("reference"):
            sigma.references = [rule.meta["reference"]]

        context, field_name = self._detect_context(rule)
        sigma.logsource = context.get("logsource", DEFAULT_LOGSOURCE.copy())
        target_field = context.get("sigma_field", DEFAULT_FIELD)

        detection = {"condition": "selection"}
        selection = {}
        text_values = []
        hex_count = 0
        regex_count = 0

        for s in rule.strings:
            if s.string_type == "text":
                val = s.value
                if "nocase" in s.modifiers:
                    text_values.append(val)
                else:
                    text_values.append(val)
            elif s.string_type == "hex":
                hex_count += 1
                hex_clean = s.value.replace(" ", "").replace("?", "*")
                if len(hex_clean) <= 40:
                    text_values.append(f"|{hex_clean}|")
                    warnings.append(f"Hex pattern {s.name} approximated as pipe-delimited bytes")
                else:
                    warnings.append(
                        f"Hex pattern {s.name} too long for Sigma field match — consider hash-based detection"
                    )
            elif s.string_type == "regex":
                regex_count += 1
                text_values.append(s.value)
                warnings.append(f"Regex pattern {s.name} inserted as-is — may need manual Sigma regex syntax adjustment")

        if text_values:
            if len(text_values) == 1:
                selection[f"{target_field}|contains"] = text_values[0]
            else:
                selection[f"{target_field}|contains"] = text_values

        condition = self._map_condition(rule.condition, len(rule.strings))
        detection["condition"] = condition
        detection["selection"] = selection

        sigma.detection = detection
        sigma.level = self._infer_level(rule)
        sigma.falsepositives = ["Legitimate software matching YARA patterns"]

        if hex_count > 0:
            warnings.append(f"{hex_count} hex pattern(s) — review converted values for accuracy")
        if regex_count > 0:
            warnings.append(f"{regex_count} regex pattern(s) — Sigma regex support varies by backend")

        return sigma, warnings

    def _detect_context(self, rule: YaraRule) -> tuple[dict, str]:
        all_text = " ".join(
            s.value.lower() for s in rule.strings if s.string_type == "text"
        )
        all_text += " " + " ".join(rule.meta.values()).lower()

        best_match = None
        best_score = 0

        for ctx_name, ctx_def in FIELD_CONTEXT_MAP.items():
            score = sum(1 for kw in ctx_def["keywords"] if kw in all_text)
            if score > best_score:
                best_score = score
                best_match = ctx_def

        if best_match and best_score >= 2:
            return best_match, best_match["sigma_field"]

        return {"logsource": DEFAULT_LOGSOURCE.copy(), "sigma_field": DEFAULT_FIELD}, DEFAULT_FIELD

    def _map_condition(self, yara_cond: str, string_count: int) -> str:
        cond_lower = yara_cond.lower().strip()
        if "all of them" in cond_lower or "all of ($" in cond_lower:
            return "all of selection"
        elif "any of them" in cond_lower or "any of ($" in cond_lower:
            return "selection"
        elif cond_lower.isdigit():
            return "selection"
        else:
            return "selection"

    def _format_title(self, name: str) -> str:
        clean = name.replace("_", " ").replace("-", " ")
        return clean.title()

    def _infer_level(self, rule: YaraRule) -> str:
        severity = rule.meta.get("severity", "").lower()
        if severity in ("critical", "high", "medium", "low", "informational"):
            return severity

        threat_kw = ["ransomware", "apt", "backdoor", "rootkit", "exploit", "trojan", "rat"]
        name_lower = rule.name.lower()
        if any(kw in name_lower for kw in threat_kw):
            return "high"
        return "medium"
