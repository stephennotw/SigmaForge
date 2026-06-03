#!/usr/bin/env python3
"""SigmaForge CLI — convert detection rules from the command line."""

import argparse
import sys
import os
import json
import glob

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app.converters import (
    YaraToSigmaConverter,
    SigmaToYaraConverter,
    SigmaToSuricataConverter,
    SuricataToSigmaConverter,
)
from app.parsers.sigma_parser import SigmaParser
from app.tagger import AttackMapper
from app.backends import BACKENDS

CONVERTER_MAP = {
    ("yara", "sigma"): YaraToSigmaConverter,
    ("sigma", "yara"): SigmaToYaraConverter,
    ("sigma", "suricata"): SigmaToSuricataConverter,
    ("suricata", "sigma"): SuricataToSigmaConverter,
}

EXT_MAP = {"sigma": ".yml", "yara": ".yar", "suricata": ".rules"}


def main():
    parser = argparse.ArgumentParser(
        prog="sigmaforge",
        description="SigmaForge — Universal Detection Rule Converter (CLI)",
    )
    parser.add_argument("--from", dest="source_format", required=True,
                        choices=["yara", "sigma", "suricata"],
                        help="Source rule format")
    parser.add_argument("--to", dest="target_format", required=True,
                        choices=["yara", "sigma", "suricata"],
                        help="Target rule format")
    parser.add_argument("--input", "-i", required=True,
                        help="Input file or directory of rule files")
    parser.add_argument("--output", "-o", default=None,
                        help="Output file or directory (default: stdout for single, ./converted/ for batch)")
    parser.add_argument("--backends", nargs="*", default=[],
                        choices=list(BACKENDS.keys()),
                        help="Generate SIEM backend queries (only when target is sigma)")
    parser.add_argument("--tag", action="store_true", default=False,
                        help="Auto-tag with MITRE ATT&CK techniques")
    parser.add_argument("--json", dest="json_output", action="store_true",
                        help="Output as JSON instead of rule text")

    args = parser.parse_args()

    key = (args.source_format, args.target_format)
    converter_cls = CONVERTER_MAP.get(key)
    if not converter_cls:
        print(f"Error: Unsupported conversion {args.source_format} -> {args.target_format}", file=sys.stderr)
        sys.exit(1)

    converter = converter_cls()
    sigma_parser = SigmaParser()
    attack_mapper = AttackMapper() if args.tag else None

    input_path = args.input
    if os.path.isdir(input_path):
        files = []
        for ext in ("*.yar", "*.yara", "*.yml", "*.yaml", "*.rules", "*.txt"):
            files.extend(glob.glob(os.path.join(input_path, ext)))
            files.extend(glob.glob(os.path.join(input_path, "**", ext), recursive=True))
        files = sorted(set(files))

        if not files:
            print(f"No rule files found in {input_path}", file=sys.stderr)
            sys.exit(1)

        output_dir = args.output or "converted"
        os.makedirs(output_dir, exist_ok=True)

        success = 0
        failed = 0
        for fpath in files:
            try:
                with open(fpath, "r", encoding="utf-8") as f:
                    content = f.read()
                result = convert_single(converter, sigma_parser, attack_mapper, content,
                                       args.target_format, args.backends)
                out_ext = EXT_MAP.get(args.target_format, ".txt")
                out_name = os.path.splitext(os.path.basename(fpath))[0] + out_ext
                out_path = os.path.join(output_dir, out_name)
                with open(out_path, "w", encoding="utf-8") as f:
                    if args.json_output:
                        json.dump(result, f, indent=2)
                    else:
                        f.write(result["converted_rule"])
                success += 1
                print(f"  OK  {fpath} -> {out_path}")
            except Exception as e:
                failed += 1
                print(f"  FAIL  {fpath}: {e}", file=sys.stderr)

        print(f"\nBatch complete: {success} succeeded, {failed} failed")
    else:
        try:
            with open(input_path, "r", encoding="utf-8") as f:
                content = f.read()
        except FileNotFoundError:
            print(f"File not found: {input_path}", file=sys.stderr)
            sys.exit(1)

        result = convert_single(converter, sigma_parser, attack_mapper, content,
                               args.target_format, args.backends)

        if args.output:
            with open(args.output, "w", encoding="utf-8") as f:
                if args.json_output:
                    json.dump(result, f, indent=2)
                else:
                    f.write(result["converted_rule"])
            print(f"Written to {args.output}")
        else:
            if args.json_output:
                print(json.dumps(result, indent=2))
            else:
                print(result["converted_rule"])

            if result.get("warnings"):
                print("\n--- Warnings ---", file=sys.stderr)
                for w in result["warnings"]:
                    print(f"  ⚠ {w}", file=sys.stderr)

            if result.get("attack_tags"):
                print("\n--- ATT&CK Tags ---", file=sys.stderr)
                for t in result["attack_tags"]:
                    print(f"  {t['technique_id']} {t['technique_name']} ({t['confidence']:.0%})", file=sys.stderr)


def convert_single(converter, sigma_parser, attack_mapper, content,
                   target_format, backends):
    results = converter.convert(content)
    if not results:
        raise ValueError("No rules converted")

    first = results[0]
    warnings = first.get("warnings", [])

    if target_format == "sigma":
        sigma_obj = first.get("sigma")
        if hasattr(sigma_obj, "title"):
            converted_text = sigma_parser.to_yaml(sigma_obj)
        else:
            converted_text = str(sigma_obj)
    elif target_format == "yara":
        converted_text = first.get("yara", "")
    elif target_format == "suricata":
        converted_text = first.get("suricata", "")
    else:
        converted_text = str(first)

    result = {
        "converted_rule": converted_text,
        "warnings": warnings,
    }

    if target_format == "sigma" and backends and hasattr(first.get("sigma"), "title"):
        backend_queries = {}
        for bid in backends:
            backend_cls = BACKENDS.get(bid)
            if backend_cls:
                try:
                    backend_queries[bid] = backend_cls().generate(first["sigma"])
                except Exception as e:
                    backend_queries[bid] = f"Error: {e}"
        result["backend_queries"] = backend_queries

    if attack_mapper:
        all_text = content + " " + converted_text
        result["attack_tags"] = attack_mapper.tag(all_text)

    return result


if __name__ == "__main__":
    main()
