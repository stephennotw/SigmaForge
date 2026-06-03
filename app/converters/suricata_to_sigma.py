"""Suricata to Sigma rule conversion."""

import uuid
from datetime import date

from ..parsers.suricata_parser import SuricataParser, SuricataRule
from ..parsers.sigma_parser import SigmaRule


PROTOCOL_LOGSOURCE = {
    "http": {"category": "proxy"},
    "dns": {"category": "dns"},
    "tcp": {"category": "network_connection", "product": "windows"},
    "udp": {"category": "network_connection", "product": "windows"},
    "tls": {"category": "proxy"},
    "ip": {"category": "firewall"},
}


class SuricataToSigmaConverter:
    """Convert Suricata rules to Sigma detection rules."""

    def __init__(self):
        self.parser = SuricataParser()

    def convert(self, raw_suricata: str) -> list[dict]:
        rule = self.parser.parse(raw_suricata)
        sigma, warnings = self._convert_rule(rule)
        return [{"sigma": sigma, "warnings": warnings}]

    def _convert_rule(self, rule: SuricataRule) -> tuple[SigmaRule, list[str]]:
        warnings = []
        sigma = SigmaRule()

        sigma.title = rule.msg or "Suricata Converted Rule"
        sigma.id = str(uuid.uuid4())
        sigma.status = "experimental"
        sigma.description = f"Auto-converted from Suricata SID {rule.sid}: {rule.msg}"
        sigma.author = "SigmaForge (auto-converted)"
        sigma.date = str(date.today())

        sigma.logsource = PROTOCOL_LOGSOURCE.get(
            rule.protocol, {"category": "network_connection"}
        ).copy()

        detection = {"condition": "selection"}
        selection = {}

        if rule.content_matches:
            if len(rule.content_matches) == 1:
                field = self._pick_field(rule)
                selection[f"{field}|contains"] = rule.content_matches[0]
            else:
                field = self._pick_field(rule)
                selection[f"{field}|contains"] = rule.content_matches

        if rule.dst_ip not in ("any", "$EXTERNAL_NET", "$HOME_NET"):
            selection["DestinationIp"] = rule.dst_ip

        if rule.dst_port not in ("any",):
            try:
                selection["DestinationPort"] = int(rule.dst_port)
            except (ValueError, TypeError):
                pass

        detection["selection"] = selection
        sigma.detection = detection

        severity_map = {
            "trojan-activity": "critical",
            "attempted-admin": "high",
            "web-application-attack": "high",
            "bad-unknown": "medium",
            "misc-attack": "medium",
            "policy-violation": "low",
            "not-suspicious": "informational",
        }
        sigma.level = severity_map.get(rule.classtype, "medium")

        if not rule.content_matches:
            warnings.append("No content matches found in Suricata rule — detection may be incomplete")
        if rule.protocol not in PROTOCOL_LOGSOURCE:
            warnings.append(f"Protocol '{rule.protocol}' has no direct Sigma logsource mapping")

        return sigma, warnings

    def _pick_field(self, rule: SuricataRule) -> str:
        if rule.protocol in ("http", "tls"):
            return "cs-uri"
        if rule.protocol == "dns":
            return "QueryName"
        return "DestinationHostname"
