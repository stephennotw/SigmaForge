# SigmaForge

**Universal Detection Rule Converter — YARA ↔ Sigma ↔ Suricata with Multi-SIEM Output**

SigmaForge converts detection rules between YARA, Sigma, and Suricata formats, and simultaneously generates ready-to-use queries for multiple SIEM/EDR platforms. No AI, no cloud dependencies — pure deterministic parsing and conversion.

## Features

- **Bidirectional Conversion** — YARA → Sigma, Sigma → YARA, Sigma → Suricata, Suricata → Sigma
- **Multi-SIEM Backend Output** — Elasticsearch, Splunk SPL, Microsoft Defender KQL, SentinelOne Deep Visibility, IBM QRadar AQL
- **Field-Aware Mapping** — Analyzes rule context (PE imports, registry, network, file system) to pick appropriate Sigma fields instead of defaulting to CommandLine
- **Auto MITRE ATT&CK Tagging** — Keyword-based technique mapping with confidence scoring (30+ techniques covered)
- **Full YARA Parser** — Handles text, hex, and regex patterns plus complex conditions
- **Sigma Validation** — Validates generated rules against the SigmaHQ schema
- **Batch Conversion** — Upload multiple rule files, convert all at once, download as ZIP
- **CLI Mode** — `sigmaforge --from yara --to sigma --input rules/` for CI/CD pipelines
- **Web UI** — Modern dark-theme interface with CodeMirror editors and live preview

## Quick Start

```bash
# Clone
git clone https://github.com/stephennotw/sigmaforge.git
cd sigmaforge

# Install dependencies
python -m venv venv
venv\Scripts\activate  # Windows
# source venv/bin/activate  # Linux/macOS
pip install -r requirements.txt

# Run web UI
python run.py
# Open http://127.0.0.1:5000
```

## CLI Usage

```bash
# Single file conversion
python cli/sigmaforge_cli.py --from yara --to sigma -i rule.yar -o output.yml

# With SIEM backend queries
python cli/sigmaforge_cli.py --from yara --to sigma -i rule.yar --backends elastic splunk defender --json

# Batch conversion (directory)
python cli/sigmaforge_cli.py --from yara --to sigma -i ./yara_rules/ -o ./sigma_rules/

# With ATT&CK tagging
python cli/sigmaforge_cli.py --from yara --to sigma -i rule.yar --tag
```

## API Endpoints

| Method | Endpoint | Description |
|--------|----------|-------------|
| POST | `/api/convert` | Convert a single rule |
| POST | `/api/batch` | Batch convert multiple files |
| POST | `/api/batch/download` | Download batch results as ZIP |
| POST | `/api/validate` | Validate a Sigma rule |
| GET | `/api/backends` | List available SIEM backends |
| GET | `/api/formats` | List supported conversion paths |

### Convert API Example

```bash
curl -X POST http://127.0.0.1:5000/api/convert \
  -H "Content-Type: application/json" \
  -d '{
    "source_format": "yara",
    "target_format": "sigma",
    "source_rule": "rule test { strings: $s1 = \"malware\" condition: $s1 }",
    "backends": ["elastic", "splunk", "defender"],
    "auto_tag": true
  }'
```

## Supported Conversions

| From | To | Status |
|------|----|--------|
| YARA | Sigma | Full (text + hex + regex patterns) |
| Sigma | YARA | Full (detection block extraction) |
| Sigma | Suricata | Network-category rules |
| Suricata | Sigma | Content match extraction |

## SIEM Backends

| Backend | Query Language | Output |
|---------|---------------|--------|
| Elasticsearch | Lucene / KQL | Field:value queries |
| Splunk | SPL | index= search queries |
| Microsoft Defender | KQL | DeviceEvents table queries |
| SentinelOne | Deep Visibility | ContainsCIS queries |
| IBM QRadar | AQL | SELECT FROM events queries |

## Project Structure

```
sigmaforge/
├── app/
│   ├── __init__.py          # Flask app factory
│   ├── routes.py            # Web UI + REST API routes
│   ├── models.py            # Data models
│   ├── parsers/             # YARA, Sigma, Suricata parsers
│   ├── converters/          # Conversion engines
│   ├── backends/            # SIEM query generators
│   └── tagger/              # ATT&CK auto-tagger
├── cli/                     # Command-line interface
├── templates/               # HTML templates
├── static/                  # CSS + JS
├── mappings/                # Field mapping configs
├── requirements.txt
└── run.py                   # Entry point
```

## Tech Stack

- **Backend:** Python 3.10+, Flask
- **Frontend:** Vanilla JS, CodeMirror 5, Tailwind-inspired custom CSS
- **Parsing:** plyara (YARA), PyYAML (Sigma), regex (Suricata)
- **No AI/ML dependencies**

## License

MIT License — see [LICENSE](LICENSE) for details.
