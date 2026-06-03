"""Full YARA rule parser — handles text, hex, regex patterns and complex conditions."""

import re
from dataclasses import dataclass, field
from typing import Optional


@dataclass
class YaraString:
    name: str
    value: str
    string_type: str  # "text", "hex", "regex"
    modifiers: list = field(default_factory=list)  # nocase, wide, ascii, fullword, etc.


@dataclass
class YaraRule:
    name: str
    tags: list = field(default_factory=list)
    meta: dict = field(default_factory=dict)
    strings: list = field(default_factory=list)
    condition: str = ""
    imports: list = field(default_factory=list)


class YaraParser:
    """Parse YARA rules into structured objects."""

    def parse(self, raw_rule: str) -> list[YaraRule]:
        try:
            import plyara
            parser = plyara.Plyara()
            parsed = parser.parse_string(raw_rule)
            return [self._convert_plyara(r) for r in parsed]
        except ImportError:
            return [self._fallback_parse(raw_rule)]

    def _convert_plyara(self, entry: dict) -> YaraRule:
        rule = YaraRule(name=entry.get("rule_name", "unknown"))
        rule.tags = entry.get("tags", [])
        rule.condition = self._extract_condition(entry)

        for key, val in entry.get("metadata", [{}])[0].items() if entry.get("metadata") else []:
            pass
        if entry.get("metadata"):
            for meta_item in entry["metadata"]:
                for k, v in meta_item.items():
                    rule.meta[k] = v

        for s in entry.get("strings", []):
            name = s.get("name", "")
            value = s.get("value", "")
            modifiers = s.get("modifiers", [])

            if value.startswith("{") and value.endswith("}"):
                stype = "hex"
            elif value.startswith("/") and "/" in value[1:]:
                stype = "regex"
            else:
                stype = "text"

            rule.strings.append(YaraString(
                name=name, value=value, string_type=stype, modifiers=modifiers
            ))

        return rule

    def _extract_condition(self, entry: dict) -> str:
        cond_parts = entry.get("condition_terms", [])
        return " ".join(cond_parts) if cond_parts else "any of them"

    def _fallback_parse(self, raw_rule: str) -> YaraRule:
        rule = YaraRule(name="unknown")

        name_match = re.search(r"rule\s+(\w+)", raw_rule)
        if name_match:
            rule.name = name_match.group(1)

        tags_match = re.search(r"rule\s+\w+\s*:\s*([\w\s]+)\s*\{", raw_rule)
        if tags_match:
            rule.tags = tags_match.group(1).split()

        meta_block = re.search(r"meta\s*:\s*(.*?)(?:strings|condition|\})", raw_rule, re.DOTALL)
        if meta_block:
            for line in meta_block.group(1).strip().splitlines():
                m = re.match(r'\s*(\w+)\s*=\s*"?([^"]*)"?\s*$', line.strip())
                if m:
                    rule.meta[m.group(1)] = m.group(2)

        strings_block = re.search(r"strings\s*:\s*(.*?)(?:condition|\})", raw_rule, re.DOTALL)
        if strings_block:
            for line in strings_block.group(1).strip().splitlines():
                line = line.strip()
                if not line or line.startswith("//"):
                    continue

                text_match = re.match(
                    r'(\$\w+)\s*=\s*"([^"]*)"(.*)$', line
                )
                hex_match = re.match(
                    r"(\$\w+)\s*=\s*\{([^}]*)\}(.*)$", line
                )
                regex_match = re.match(
                    r"(\$\w+)\s*=\s*/(.+)/([ism]*)(.*)$", line
                )

                if hex_match:
                    mods = self._extract_modifiers(hex_match.group(3))
                    rule.strings.append(YaraString(
                        name=hex_match.group(1),
                        value=hex_match.group(2).strip(),
                        string_type="hex",
                        modifiers=mods,
                    ))
                elif regex_match:
                    flags = regex_match.group(3)
                    mods = self._extract_modifiers(regex_match.group(4))
                    if "i" in flags:
                        mods.append("nocase")
                    rule.strings.append(YaraString(
                        name=regex_match.group(1),
                        value=regex_match.group(2),
                        string_type="regex",
                        modifiers=mods,
                    ))
                elif text_match:
                    mods = self._extract_modifiers(text_match.group(3))
                    rule.strings.append(YaraString(
                        name=text_match.group(1),
                        value=text_match.group(2),
                        string_type="text",
                        modifiers=mods,
                    ))

        cond_match = re.search(r"condition\s*:\s*(.*?)(?:\})", raw_rule, re.DOTALL)
        if cond_match:
            rule.condition = cond_match.group(1).strip()

        return rule

    @staticmethod
    def _extract_modifiers(tail: str) -> list:
        known = ["nocase", "wide", "ascii", "fullword", "xor", "base64", "base64wide", "private"]
        mods = []
        for kw in known:
            if kw in tail.lower():
                mods.append(kw)
        return mods
