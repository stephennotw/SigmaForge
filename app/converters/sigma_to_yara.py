"""Sigma to YARA conversion — behavioral log rules to file-based signatures."""

from ..parsers.sigma_parser import SigmaParser, SigmaRule
from ._common import flatten_sigma_patterns


class SigmaToYaraConverter:
    """Convert Sigma rules to YARA file-scanning rules."""

    def __init__(self):
        self.parser = SigmaParser()

    def convert(self, raw_sigma: str) -> list[dict]:
        rule = self.parser.parse(raw_sigma)
        yara_str, warnings = self._convert_rule(rule)
        return [{"yara": yara_str, "warnings": warnings}]

    def _convert_rule(self, rule: SigmaRule) -> tuple[str, list[str]]:
        warnings = []
        strings_block = []
        string_names = []
        idx = 0

        detection = rule.detection or {}
        for key, value in detection.items():
            if key == "condition":
                continue
            for pat in flatten_sigma_patterns(value):
                sname = f"$s{idx}"
                strings_block.append(f'        {sname} = "{self._escape_yara(pat)}"')
                string_names.append(sname)
                idx += 1

        if not strings_block:
            warnings.append("No string patterns extracted from Sigma detection block")
            return "// No convertible patterns found", warnings

        condition_str = detection.get("condition", "selection")
        if "all of" in condition_str.lower():
            yara_condition = "all of them"
        else:
            yara_condition = "any of them"

        rule_name = self._sanitize_name(rule.title or "converted_rule")

        tags = ""
        if rule.tags:
            clean_tags = [t.replace("attack.", "").replace(".", "_") for t in rule.tags]
            tags = " : " + " ".join(clean_tags)

        lines = [f"rule {rule_name}{tags} {{"]

        # Meta
        lines.append("    meta:")
        lines.append(f'        description = "{self._escape_yara(rule.description or rule.title)}"')
        if rule.author:
            lines.append(f'        author = "{self._escape_yara(rule.author)}"')
        lines.append(f'        date = "{rule.date}"')
        lines.append(f'        sigma_level = "{rule.level}"')
        lines.append('        converted_by = "SigmaForge"')

        # Strings
        lines.append("    strings:")
        lines.extend(strings_block)

        # Condition
        lines.append("    condition:")
        lines.append(f"        {yara_condition}")
        lines.append("}")

        warnings.append("YARA operates on file content — Sigma log-field context is lost in conversion")
        if rule.logsource.get("category") in ("process_creation", "registry_event", "dns_query"):
            warnings.append(
                f"Sigma logsource '{rule.logsource.get('category')}' is behavioral; "
                "YARA file scanning may not detect the same activity"
            )

        return "\n".join(lines), warnings

    @staticmethod
    def _sanitize_name(name: str) -> str:
        clean = "".join(c if c.isalnum() or c == "_" else "_" for c in name)
        if clean and clean[0].isdigit():
            clean = "rule_" + clean
        return clean or "converted_rule"

    @staticmethod
    def _escape_yara(text: str) -> str:
        return text.replace("\\", "\\\\").replace('"', '\\"')
