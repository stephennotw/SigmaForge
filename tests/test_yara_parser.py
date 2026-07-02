from app.parsers.yara_parser import YaraParser

YARA_RULE = """
rule suspicious_powershell : execution {
    meta:
        description = "Detects suspicious PowerShell usage"
        author = "tester"
        severity = "high"
    strings:
        $s1 = "powershell.exe" nocase
        $s2 = { 4D 5A 90 00 }
        $s3 = /invoke-[a-z]+/i
    condition:
        any of them
}
"""


def test_parse_basic_rule():
    rules = YaraParser().parse(YARA_RULE)
    assert len(rules) == 1
    rule = rules[0]
    assert rule.name == "suspicious_powershell"
    assert rule.meta["description"] == "Detects suspicious PowerShell usage"
    assert rule.meta["severity"] == "high"
    assert len(rule.strings) == 3


def test_string_types_detected():
    rules = YaraParser().parse(YARA_RULE)
    types = {s.string_type for s in rules[0].strings}
    assert types == {"text", "hex", "regex"}


def test_empty_rule_returns_empty_list():
    assert YaraParser().parse("") == []
