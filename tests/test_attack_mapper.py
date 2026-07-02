from app.tagger.attack_mapper import AttackMapper


def test_tag_matches_known_technique():
    mapper = AttackMapper()
    hits = mapper.tag("powershell.exe -enc invoke-expression downloadstring")
    ids = {h["technique_id"] for h in hits}
    assert "T1059.001" in ids


def test_tag_no_match_returns_empty():
    mapper = AttackMapper()
    assert mapper.tag("nothing interesting here") == []


def test_get_sigma_tags_format():
    mapper = AttackMapper()
    tags = mapper.get_sigma_tags("mimikatz sekurlsa::logonpasswords")
    assert all(t.startswith("attack.") for t in tags)
