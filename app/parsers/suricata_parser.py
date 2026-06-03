"""Suricata rule parser."""

import re
from dataclasses import dataclass, field


@dataclass
class SuricataRule:
    action: str = "alert"
    protocol: str = "tcp"
    src_ip: str = "any"
    src_port: str = "any"
    direction: str = "->"
    dst_ip: str = "any"
    dst_port: str = "any"
    options: dict = field(default_factory=dict)
    content_matches: list = field(default_factory=list)
    msg: str = ""
    sid: str = ""
    rev: str = "1"
    classtype: str = ""
    reference: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    raw: str = ""


class SuricataParser:
    """Parse Suricata rules into structured objects."""

    HEADER_RE = re.compile(
        r"^(\w+)\s+"          # action
        r"(\w+)\s+"           # protocol
        r"(\S+)\s+"           # src_ip
        r"(\S+)\s+"           # src_port
        r"(->|<>)\s+"         # direction
        r"(\S+)\s+"           # dst_ip
        r"(\S+)\s+"           # dst_port
        r"\((.*)\)\s*$",      # options
        re.DOTALL,
    )

    def parse(self, raw_rule: str) -> SuricataRule:
        raw_rule = raw_rule.strip()
        rule = SuricataRule(raw=raw_rule)

        match = self.HEADER_RE.match(raw_rule)
        if not match:
            raise ValueError("Cannot parse Suricata rule header")

        rule.action = match.group(1)
        rule.protocol = match.group(2)
        rule.src_ip = match.group(3)
        rule.src_port = match.group(4)
        rule.direction = match.group(5)
        rule.dst_ip = match.group(6)
        rule.dst_port = match.group(7)

        opts_str = match.group(8)
        rule.options = self._parse_options(opts_str)

        rule.msg = rule.options.get("msg", "").strip('"')
        rule.sid = rule.options.get("sid", "")
        rule.rev = rule.options.get("rev", "1")
        rule.classtype = rule.options.get("classtype", "")

        for key in ("reference",):
            if key in rule.options:
                val = rule.options[key]
                rule.reference = val if isinstance(val, list) else [val]

        rule.content_matches = self._extract_contents(opts_str)

        return rule

    def _parse_options(self, opts_str: str) -> dict:
        options = {}
        parts = re.split(r";\s*", opts_str)
        for part in parts:
            part = part.strip()
            if not part:
                continue
            if ":" in part:
                key, _, val = part.partition(":")
                key = key.strip()
                val = val.strip()
                if key in options:
                    existing = options[key]
                    if isinstance(existing, list):
                        existing.append(val)
                    else:
                        options[key] = [existing, val]
                else:
                    options[key] = val
            else:
                options[part] = True
        return options

    def _extract_contents(self, opts_str: str) -> list:
        contents = []
        for m in re.finditer(r'content\s*:\s*"([^"]*)"', opts_str):
            contents.append(m.group(1))
        return contents

    def to_string(self, rule: SuricataRule) -> str:
        opts_parts = []
        if rule.msg:
            opts_parts.append(f'msg:"{rule.msg}"')
        for content in rule.content_matches:
            opts_parts.append(f'content:"{content}"')
        if rule.classtype:
            opts_parts.append(f"classtype:{rule.classtype}")
        if rule.sid:
            opts_parts.append(f"sid:{rule.sid}")
        opts_parts.append(f"rev:{rule.rev}")

        opts_str = "; ".join(opts_parts) + ";"

        return (
            f"{rule.action} {rule.protocol} {rule.src_ip} {rule.src_port} "
            f"{rule.direction} {rule.dst_ip} {rule.dst_port} ({opts_str})"
        )
