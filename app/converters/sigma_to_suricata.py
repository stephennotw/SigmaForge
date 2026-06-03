"""Sigma to Suricata rule conversion."""

from ..parsers.sigma_parser import SigmaParser, SigmaRule


NETWORK_CATEGORIES = {"proxy", "firewall", "dns", "webserver", "dns_query", "network_connection"}


class SigmaToSuricataConverter:
    """Convert Sigma network-related rules to Suricata alert rules."""

    def __init__(self):
        self.parser = SigmaParser()
        self._sid_counter = 9000001

    def convert(self, raw_sigma: str) -> list[dict]:
        rule = self.parser.parse(raw_sigma)
        suri_str, warnings = self._convert_rule(rule)
        return [{"suricata": suri_str, "warnings": warnings}]

    def _convert_rule(self, rule: SigmaRule) -> tuple[str, list[str]]:
        warnings = []

        category = rule.logsource.get("category", "")
        if category and category not in NETWORK_CATEGORIES:
            warnings.append(
                f"Sigma logsource category '{category}' is not network-based; "
                "Suricata conversion may produce inaccurate rules"
            )

        content_parts = []
        detection = rule.detection or {}
        for key, value in detection.items():
            if key == "condition":
                continue
            if isinstance(value, dict):
                for field_name, patterns in value.items():
                    if isinstance(patterns, list):
                        for p in patterns:
                            content_parts.append(str(p))
                    elif isinstance(patterns, str):
                        content_parts.append(patterns)
            elif isinstance(value, list):
                for item in value:
                    content_parts.append(str(item))

        if not content_parts:
            return "# No content patterns to convert", warnings

        protocol = self._infer_protocol(rule, content_parts)
        dst_port = self._infer_port(rule, content_parts)

        opts = [f'msg:"{self._escape(rule.title or "SigmaForge converted rule")}"']
        for content in content_parts:
            opts.append(f'content:"{self._escape(content)}"')
            opts.append("nocase")

        if rule.tags:
            ref_parts = []
            for tag in rule.tags:
                if tag.startswith("attack.t"):
                    ref_parts.append(f"url,attack.mitre.org/techniques/{tag.replace('attack.', '').upper()}")
            for ref in ref_parts:
                opts.append(f"reference:{ref}")

        opts.append(f"classtype:bad-unknown")
        opts.append(f"sid:{self._sid_counter}")
        self._sid_counter += 1
        opts.append("rev:1")

        opts_str = "; ".join(opts) + ";"
        suri_rule = f'alert {protocol} $HOME_NET any -> $EXTERNAL_NET {dst_port} ({opts_str})'

        return suri_rule, warnings

    def _infer_protocol(self, rule: SigmaRule, contents: list) -> str:
        cat = rule.logsource.get("category", "").lower()
        if "dns" in cat:
            return "dns"
        if "http" in cat or "proxy" in cat or "webserver" in cat:
            return "http"

        all_content = " ".join(contents).lower()
        if "dns" in all_content:
            return "dns"
        if "http" in all_content:
            return "http"
        return "tcp"

    def _infer_port(self, rule: SigmaRule, contents: list) -> str:
        cat = rule.logsource.get("category", "").lower()
        if "dns" in cat:
            return "53"
        if "http" in cat or "proxy" in cat or "webserver" in cat:
            return "[80,443,8080]"
        return "any"

    @staticmethod
    def _escape(text: str) -> str:
        return text.replace('"', '\\"').replace(";", "\\;")
