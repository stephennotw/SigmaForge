from app.converters.yara_to_sigma import YaraToSigmaConverter
from app.converters.sigma_to_yara import SigmaToYaraConverter
from app.converters.sigma_to_suricata import SigmaToSuricataConverter
from app.converters.suricata_to_sigma import SuricataToSigmaConverter
from app.parsers.sigma_parser import SigmaRule

YARA_RULE = """
rule mal_dropper {
    meta:
        description = "test dropper"
        severity = "high"
    strings:
        $s1 = "powershell.exe -enc"
        $s2 = "cmd.exe /c"
    condition:
        any of them
}
"""

SURICATA_RULE = (
    'alert http $HOME_NET any -> $EXTERNAL_NET any '
    '(msg:"Suspicious UA"; content:"evilbot"; classtype:trojan-activity; sid:1000001; rev:1;)'
)

# A Sigma detection block using the "OR of AND-blocks" form: a list of
# mappings under a selection. This previously leaked Python dict reprs
# (e.g. "{'Image': 'x'}") into converted output instead of expanding fields.
OR_OF_AND_DETECTION = {
    "selection": [
        {"Image|endswith": "\\powershell.exe", "CommandLine|contains": "IEX"},
        {"Image|endswith": "\\cmd.exe"},
    ],
    "condition": "selection",
}


def _dict_repr_leaked(text: str) -> bool:
    return "{'" in text or '{"' in text


def test_yara_to_sigma_basic():
    results = YaraToSigmaConverter().convert(YARA_RULE)
    assert len(results) == 1
    sigma = results[0]["sigma"]
    assert sigma.title == "Mal Dropper"
    assert sigma.level == "high"
    assert "selection" in sigma.detection


def test_sigma_to_yara_or_of_and_detection_does_not_leak_dict_repr():
    rule = SigmaRule(title="OR of AND", logsource={"category": "process_creation"}, detection=OR_OF_AND_DETECTION)
    yara_out, warnings = SigmaToYaraConverter()._convert_rule(rule)
    assert not _dict_repr_leaked(yara_out)
    assert "IEX" in yara_out
    assert "powershell.exe" in yara_out
    assert "cmd.exe" in yara_out


def test_sigma_to_suricata_or_of_and_detection_does_not_leak_dict_repr():
    rule = SigmaRule(
        title="OR of AND",
        logsource={"category": "proxy"},
        detection=OR_OF_AND_DETECTION,
    )
    suri_out, warnings = SigmaToSuricataConverter()._convert_rule(rule)
    assert not _dict_repr_leaked(suri_out)
    assert "IEX" in suri_out


def test_suricata_to_sigma_basic():
    results = SuricataToSigmaConverter().convert(SURICATA_RULE)
    sigma = results[0]["sigma"]
    assert sigma.title == "Suspicious UA"
    assert sigma.level == "critical"
    assert sigma.detection["selection"]
