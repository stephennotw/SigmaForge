import io
import zipfile

import pytest

from app import create_app


@pytest.fixture
def client():
    app = create_app()
    app.config["TESTING"] = True
    return app.test_client()


def test_debug_disabled_by_default():
    app = create_app()
    assert app.debug is False


def test_convert_rejects_non_object_json(client):
    resp = client.post("/api/convert", data="null", content_type="application/json")
    assert resp.status_code == 400


def test_convert_rejects_wrong_field_types(client):
    resp = client.post("/api/convert", json={"source_format": "yara", "target_format": "sigma", "source_rule": None})
    assert resp.status_code == 400


def test_convert_rejects_non_list_backends(client):
    resp = client.post("/api/convert", json={
        "source_format": "yara", "target_format": "sigma",
        "source_rule": "rule x { condition: true }", "backends": "elastic",
    })
    assert resp.status_code == 400


def test_convert_empty_rule_returns_400(client):
    resp = client.post("/api/convert", json={"source_format": "yara", "target_format": "sigma", "source_rule": "  "})
    assert resp.status_code == 400


def test_convert_yara_to_sigma_success(client):
    rule = 'rule test { strings: $s1 = "malware" condition: $s1 }'
    resp = client.post("/api/convert", json={
        "source_format": "yara", "target_format": "sigma", "source_rule": rule,
    })
    assert resp.status_code == 200
    body = resp.get_json()
    assert body["success"] is True
    assert "title" in body["converted_rule"] or "detection" in body["converted_rule"]


def test_batch_download_rejects_non_object_json(client):
    resp = client.post("/api/batch/download", data="null", content_type="application/json")
    assert resp.status_code == 400


def test_batch_download_rejects_non_list_rules(client):
    resp = client.post("/api/batch/download", json={"rules": "not-a-list"})
    assert resp.status_code == 400


def test_batch_download_rejects_non_object_rule_entry(client):
    resp = client.post("/api/batch/download", json={"rules": ["not-a-dict"]})
    assert resp.status_code == 400


def test_batch_download_sanitizes_path_traversal_filename(client):
    resp = client.post("/api/batch/download", json={
        "target_format": "sigma",
        "rules": [{"filename": "../../../etc/evil.yml", "content": "title: x"}],
    })
    assert resp.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    names = zf.namelist()
    assert len(names) == 1
    assert not names[0].startswith("..")
    assert "/" not in names[0]
    assert names[0] == "evil.yml"


def test_batch_download_deduplicates_colliding_filenames(client):
    resp = client.post("/api/batch/download", json={
        "target_format": "sigma",
        "rules": [
            {"filename": "../a/rule.yml", "content": "one"},
            {"filename": "../b/rule.yml", "content": "two"},
        ],
    })
    assert resp.status_code == 200
    zf = zipfile.ZipFile(io.BytesIO(resp.data))
    assert len(set(zf.namelist())) == 2


def test_validate_rejects_non_object_json(client):
    resp = client.post("/api/validate", data="null", content_type="application/json")
    assert resp.status_code == 400


def test_validate_valid_rule(client):
    rule = "title: X\nlogsource:\n  category: process_creation\ndetection:\n  selection:\n    CommandLine: a\n  condition: selection\n"
    resp = client.post("/api/validate", json={"rule": rule})
    assert resp.status_code == 200
    assert resp.get_json()["valid"] is True
