import pytest

from app.backends import BACKENDS
from app.parsers.sigma_parser import SigmaRule

OR_OF_AND_DETECTION = {
    "selection": [
        {"Image|endswith": "\\powershell.exe", "CommandLine|contains": "IEX"},
        {"Image|endswith": "\\cmd.exe"},
    ],
    "condition": "selection",
}

KEYWORD_LIST_DETECTION = {
    "keywords": ["mimikatz", "sekurlsa"],
    "condition": "keywords",
}

SIMPLE_DETECTION = {
    "selection": {"CommandLine|contains": "whoami", "DestinationPort": 4444},
    "condition": "selection",
}


def _dict_repr_leaked(text: str) -> bool:
    return "{'" in text or '{"' in text


@pytest.mark.parametrize("backend_id", list(BACKENDS.keys()))
def test_backend_handles_or_of_and_without_leaking_dict_repr(backend_id):
    rule = SigmaRule(title="test", logsource={"category": "process_creation"}, detection=OR_OF_AND_DETECTION)
    query = BACKENDS[backend_id]().generate(rule)
    assert not _dict_repr_leaked(query)
    assert "IEX" in query


@pytest.mark.parametrize("backend_id", list(BACKENDS.keys()))
def test_backend_handles_keyword_list(backend_id):
    rule = SigmaRule(title="test", logsource={"category": "process_creation"}, detection=KEYWORD_LIST_DETECTION)
    query = BACKENDS[backend_id]().generate(rule)
    assert not _dict_repr_leaked(query)
    assert "mimikatz" in query
    assert "sekurlsa" in query


@pytest.mark.parametrize("backend_id", list(BACKENDS.keys()))
def test_backend_handles_numeric_field(backend_id):
    rule = SigmaRule(title="test", logsource={"category": "process_creation"}, detection=SIMPLE_DETECTION)
    query = BACKENDS[backend_id]().generate(rule)
    assert "4444" in query


@pytest.mark.parametrize("backend_id", list(BACKENDS.keys()))
def test_backend_empty_detection_returns_placeholder_not_crash(backend_id):
    rule = SigmaRule(title="test", logsource={}, detection={"condition": "selection"})
    query = BACKENDS[backend_id]().generate(rule)
    assert isinstance(query, str)
