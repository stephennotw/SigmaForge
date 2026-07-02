import pytest

from app.parsers.sigma_parser import SigmaParser

VALID_RULE = """
title: Suspicious Process
id: 11111111-1111-1111-1111-111111111111
status: experimental
level: high
logsource:
  category: process_creation
  product: windows
detection:
  selection:
    CommandLine|contains: powershell
  condition: selection
"""


def test_parse_valid_rule():
    rule = SigmaParser().parse(VALID_RULE)
    assert rule.title == "Suspicious Process"
    assert rule.level == "high"
    assert rule.logsource == {"category": "process_creation", "product": "windows"}


def test_validate_valid_rule_has_no_errors():
    parser = SigmaParser()
    rule = parser.parse(VALID_RULE)
    assert parser.validate(rule) == []


def test_validate_missing_required_fields():
    parser = SigmaParser()
    rule = parser.parse("title: ''\nlogsource: {}\ndetection: {}\n")
    errors = parser.validate(rule)
    assert any("title" in e for e in errors)
    assert any("logsource" in e for e in errors)
    assert any("detection" in e for e in errors)


def test_parse_non_mapping_raises():
    with pytest.raises(ValueError):
        SigmaParser().parse("- just\n- a\n- list\n")


def test_to_yaml_round_trip():
    parser = SigmaParser()
    rule = parser.parse(VALID_RULE)
    yaml_out = parser.to_yaml(rule)
    reparsed = parser.parse(yaml_out)
    assert reparsed.title == rule.title
    assert reparsed.detection == rule.detection
