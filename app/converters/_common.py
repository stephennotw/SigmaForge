"""Shared helpers for traversing Sigma detection blocks."""


def flatten_sigma_patterns(value) -> list:
    """Flatten a Sigma detection value into a flat list of raw pattern strings.

    A detection value can be a dict (field -> pattern or list of patterns) or
    a list, which itself may contain plain values and/or nested dicts (the
    "OR of AND-blocks" form). This walks all of those shapes and returns the
    leaf pattern values as strings, discarding field names — used by
    converters whose output format has no concept of a field (YARA strings,
    Suricata content matches).
    """
    patterns = []
    if isinstance(value, dict):
        for v in value.values():
            patterns.extend(flatten_sigma_patterns(v))
    elif isinstance(value, list):
        for item in value:
            patterns.extend(flatten_sigma_patterns(item))
    elif value is not None:
        patterns.append(str(value))
    return patterns
