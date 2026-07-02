"""Shared traversal of Sigma detection blocks for SIEM backend query generation."""


def split_field(field_name: str):
    """Split a Sigma field name like 'CommandLine|contains' into (field, modifier)."""
    if "|" in field_name:
        base, modifier = field_name.split("|", 1)
        return base, modifier
    return field_name, ""


def extract_field_names(value) -> set:
    """Collect all Sigma field base-names referenced by a detection value,
    walking dicts and (possibly nested) lists of dicts."""
    names = set()
    if isinstance(value, dict):
        for field_name in value.keys():
            names.add(split_field(field_name)[0])
    elif isinstance(value, list):
        for item in value:
            names.update(extract_field_names(item))
    return names


def expand_detection_value(value, make_clause, default_field, and_op: str, or_op: str) -> str:
    """Turn a Sigma detection value into a single boolean clause string.

    `value` is either:
      - a dict of field -> pattern(s), ANDed across fields
      - a list, which may contain plain values (OR'd keyword matches against
        `default_field` — Sigma's field-less "keyword list" form) and/or
        nested dicts (an OR of AND-groups)

    `make_clause(field, modifier, raw_value)` builds one field/value clause;
    raw_value may be a str, int, or float.
    """
    if isinstance(value, dict):
        clauses = []
        for field_name, patterns in value.items():
            base_field, modifier = split_field(field_name)
            if isinstance(patterns, list):
                sub = [make_clause(base_field, modifier, p) for p in patterns]
                clauses.append("(" + or_op.join(sub) + ")" if len(sub) > 1 else sub[0])
            else:
                clauses.append(make_clause(base_field, modifier, patterns))
        if not clauses:
            return ""
        return "(" + and_op.join(clauses) + ")" if len(clauses) > 1 else clauses[0]

    if isinstance(value, list):
        group_clauses = []
        for item in value:
            if isinstance(item, dict):
                sub = expand_detection_value(item, make_clause, default_field, and_op, or_op)
            else:
                sub = make_clause(default_field, "contains", item)
            if sub:
                group_clauses.append(sub)
        if not group_clauses:
            return ""
        return "(" + or_op.join(group_clauses) + ")" if len(group_clauses) > 1 else group_clauses[0]

    return ""
