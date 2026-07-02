"""Flask routes — web UI and REST API."""

import io
import logging
import os
import zipfile
from flask import Blueprint, render_template, request, jsonify, send_file

from .parsers.sigma_parser import SigmaParser
from .converters import (
    YaraToSigmaConverter,
    SigmaToYaraConverter,
    SigmaToSuricataConverter,
    SuricataToSigmaConverter,
)
from .backends import BACKENDS
from .tagger import AttackMapper
from .models import ConversionResult

logger = logging.getLogger(__name__)

main_bp = Blueprint("main", __name__)
api_bp = Blueprint("api", __name__)

yara2sigma = YaraToSigmaConverter()
sigma2yara = SigmaToYaraConverter()
sigma2suri = SigmaToSuricataConverter()
suri2sigma = SuricataToSigmaConverter()
sigma_parser = SigmaParser()
attack_mapper = AttackMapper()

CONVERTER_MAP = {
    ("yara", "sigma"): yara2sigma,
    ("sigma", "yara"): sigma2yara,
    ("sigma", "suricata"): sigma2suri,
    ("suricata", "sigma"): suri2sigma,
}


# ── Web UI routes ──────────────────────────────────────────────

@main_bp.route("/")
def index():
    return render_template("index.html")


@main_bp.route("/batch")
def batch():
    return render_template("batch.html")


# ── API routes ─────────────────────────────────────────────────

@api_bp.route("/convert", methods=["POST"])
def convert():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"success": False, "error": "Request body must be a JSON object"}), 400

    source_format = data.get("source_format", "")
    target_format = data.get("target_format", "")
    source_rule = data.get("source_rule", "")
    backends_requested = data.get("backends", [])
    auto_tag = data.get("auto_tag", True)

    if not isinstance(source_format, str) or not isinstance(target_format, str) or not isinstance(source_rule, str):
        return jsonify({
            "success": False,
            "error": "source_format, target_format, and source_rule must be strings",
        }), 400
    if not isinstance(backends_requested, list):
        return jsonify({"success": False, "error": "backends must be a list"}), 400

    source_format = source_format.lower()
    target_format = target_format.lower()

    if not source_rule.strip():
        return jsonify(ConversionResult(
            success=False, source_format=source_format,
            target_format=target_format, error="Empty source rule"
        ).to_dict()), 400

    key = (source_format, target_format)
    converter = CONVERTER_MAP.get(key)
    if not converter:
        return jsonify(ConversionResult(
            success=False, source_format=source_format,
            target_format=target_format,
            error=f"Unsupported conversion: {source_format} → {target_format}"
        ).to_dict()), 400

    try:
        results = converter.convert(source_rule)
    except Exception as e:
        return jsonify(ConversionResult(
            success=False, source_format=source_format,
            target_format=target_format, error=str(e)
        ).to_dict()), 400

    if not results:
        return jsonify(ConversionResult(
            success=False, source_format=source_format,
            target_format=target_format, error="No rules converted"
        ).to_dict()), 400

    first = results[0]
    warnings = first.get("warnings", [])

    # Get the converted rule text
    if target_format == "sigma":
        sigma_obj = first.get("sigma")
        if hasattr(sigma_obj, "title"):
            converted_text = sigma_parser.to_yaml(sigma_obj)
            sigma_rule = sigma_obj
        else:
            converted_text = str(sigma_obj)
            sigma_rule = None
    elif target_format == "yara":
        converted_text = first.get("yara", "")
        sigma_rule = None
    elif target_format == "suricata":
        converted_text = first.get("suricata", "")
        sigma_rule = None
    else:
        converted_text = str(first)
        sigma_rule = None

    # Generate backend queries if target is sigma
    backend_queries = {}
    if target_format == "sigma" and sigma_rule and backends_requested:
        for backend_id in backends_requested:
            backend_cls = BACKENDS.get(backend_id)
            if backend_cls:
                try:
                    backend_queries[backend_id] = backend_cls().generate(sigma_rule)
                except Exception as e:
                    backend_queries[backend_id] = f"// Error: {e}"

    # If source is sigma and we have backends requested
    if source_format == "sigma" and backends_requested:
        try:
            parsed = sigma_parser.parse(source_rule)
            for backend_id in backends_requested:
                backend_cls = BACKENDS.get(backend_id)
                if backend_cls:
                    try:
                        backend_queries[backend_id] = backend_cls().generate(parsed)
                    except Exception as e:
                        backend_queries[backend_id] = f"// Error: {e}"
        except Exception:
            pass

    # Auto ATT&CK tagging
    attack_tags = []
    if auto_tag:
        all_text = source_rule + " " + converted_text
        attack_tags = attack_mapper.tag(all_text)

    # Validate if target is sigma
    validation_errors = []
    if target_format == "sigma" and sigma_rule:
        validation_errors = sigma_parser.validate(sigma_rule)

    result = ConversionResult(
        success=True,
        source_format=source_format,
        target_format=target_format,
        converted_rule=converted_text,
        backend_queries=backend_queries,
        attack_tags=attack_tags,
        validation_errors=validation_errors,
        warnings=warnings,
    )

    return jsonify(result.to_dict())


@api_bp.route("/backends", methods=["GET"])
def list_backends():
    return jsonify([
        {"id": bid, "name": bcls.name}
        for bid, bcls in BACKENDS.items()
    ])


@api_bp.route("/formats", methods=["GET"])
def list_formats():
    conversions = [
        {"from": "yara", "to": "sigma", "label": "YARA → Sigma"},
        {"from": "sigma", "to": "yara", "label": "Sigma → YARA"},
        {"from": "sigma", "to": "suricata", "label": "Sigma → Suricata"},
        {"from": "suricata", "to": "sigma", "label": "Suricata → Sigma"},
    ]
    return jsonify(conversions)


@api_bp.route("/batch", methods=["POST"])
def batch_convert():
    if "files" not in request.files:
        return jsonify({"error": "No files provided"}), 400

    files = request.files.getlist("files")
    source_format = request.form.get("source_format", "yara")
    target_format = request.form.get("target_format", "sigma")
    backends_requested = request.form.getlist("backends")

    key = (source_format, target_format)
    converter = CONVERTER_MAP.get(key)
    if not converter:
        return jsonify({"error": f"Unsupported: {source_format} → {target_format}"}), 400

    results = []
    for f in files:
        content = f.read().decode("utf-8", errors="replace")
        try:
            converted = converter.convert(content)
            first = converted[0] if converted else {}
            if target_format == "sigma" and hasattr(first.get("sigma"), "title"):
                text = sigma_parser.to_yaml(first["sigma"])
            elif target_format == "yara":
                text = first.get("yara", "")
            elif target_format == "suricata":
                text = first.get("suricata", "")
            else:
                text = str(first)
            results.append({
                "filename": f.filename,
                "success": True,
                "converted": text,
                "warnings": first.get("warnings", []),
            })
        except Exception as e:
            results.append({
                "filename": f.filename,
                "success": False,
                "error": str(e),
            })

    return jsonify({"results": results, "total": len(results)})


@api_bp.route("/batch/download", methods=["POST"])
def batch_download():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"error": "Request body must be a JSON object"}), 400

    rules = data.get("rules", [])
    target_format = data.get("target_format", "sigma")
    if not isinstance(rules, list) or not isinstance(target_format, str):
        return jsonify({"error": "rules must be a list and target_format a string"}), 400

    ext_map = {"sigma": ".yml", "yara": ".yar", "suricata": ".rules"}
    ext = ext_map.get(target_format, ".txt")

    try:
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
            used_names = set()
            for i, rule in enumerate(rules):
                if not isinstance(rule, dict):
                    return jsonify({"error": f"rules[{i}] must be an object"}), 400
                filename = _safe_zip_filename(rule.get("filename"), f"rule_{i}{ext}", ext, used_names)
                zf.writestr(filename, str(rule.get("content", "")))
    except (OSError, zipfile.BadZipFile) as e:
        logger.exception("Failed to build batch download ZIP")
        return jsonify({"error": f"Failed to build archive: {e}"}), 500

    buf.seek(0)
    return send_file(
        buf,
        mimetype="application/zip",
        as_attachment=True,
        download_name=f"sigmaforge_batch{ext}.zip",
    )


def _safe_zip_filename(requested: object, fallback: str, ext: str, used_names: set) -> str:
    """Sanitize a user-supplied ZIP entry name: strip any directory component
    so a crafted filename (e.g. "../../evil.sh") can't escape the archive
    (zip-slip), enforce the target extension, and de-duplicate collisions."""
    name = requested if isinstance(requested, str) and requested.strip() else fallback
    name = os.path.basename(name.replace("\\", "/")) or fallback
    if not name.endswith(ext):
        name = name.rsplit(".", 1)[0] + ext
    base = name
    counter = 1
    while name in used_names:
        name = f"{base.rsplit('.', 1)[0]}_{counter}{ext}"
        counter += 1
    used_names.add(name)
    return name


@api_bp.route("/validate", methods=["POST"])
def validate():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return jsonify({"valid": False, "errors": ["Request body must be a JSON object"]}), 400
    rule_text = data.get("rule", "")
    if not isinstance(rule_text, str):
        return jsonify({"valid": False, "errors": ["'rule' must be a string"]}), 400
    try:
        parsed = sigma_parser.parse(rule_text)
        errors = sigma_parser.validate(parsed)
        return jsonify({"valid": len(errors) == 0, "errors": errors})
    except Exception as e:
        return jsonify({"valid": False, "errors": [str(e)]})
