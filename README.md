# CYPHER

**Computer vision dataset, model and inference integrity checks.**

CYPHER is a Python toolkit for auditing computer vision pipelines. It checks datasets for suspicious samples, verifies model files against cryptographic manifests, and validates the integrity of inference records. Results are collected into a single audit report.

[![Python](https://img.shields.io/badge/Python-3.10%20%7C%203.11%20%7C%203.12-blue)](https://www.python.org/)
[![PyTorch](https://img.shields.io/badge/PyTorch-supported-ee4c2c)](https://pytorch.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-supported-009688)](https://fastapi.tiangolo.com/)
[![Tests](https://img.shields.io/badge/tests-171%20passed-success)](https://docs.pytest.org/)
[![License](https://img.shields.io/badge/license-MIT-yellow)](LICENSE)

## What it checks

| Area | Checks |
| --- | --- |
| **Datasets** | Exact duplicates (SHA-256), perceptual duplicates (dHash), annotation changes using Hungarian matching, low-entropy trigger patterns, colour distribution shifts (MAD), and out-of-distribution samples (Mahalanobis distance). Supports YOLO and COCO. |
| **Models** | File hashes, HMAC or RSA manifest signatures, model structure, and safer PyTorch checkpoint loading with `weights_only=True`. Supports PyTorch, TorchScript and ONNX. |
| **Inference** | HMAC-signed records, nonce checks, sequence continuity and a SQLite hash chain to detect altered or reordered records. |
| **Reports** | Combines findings into JSON and standalone HTML reports. A FastAPI service and browser dashboard expose the audit workflow. |

## How it works

A dataset, model or inference log can be audited independently. Each audit produces findings that are passed to the report generator. A full audit combines the available checks.

## System architecture

```mermaid
flowchart TD
    subgraph INPUTS["Inputs"]
        DATA["Dataset (YOLO / COCO)"]
        MODEL["Model (.pt / .pth / TorchScript / ONNX)"]
        LOG["Inference records (.jsonl)"]
    end

    subgraph DATASET["Dataset audit"]
        DI["Dataset inspector"]
        DC["Dataset security checks"]
        DATA --> DI --> DC
    end

    subgraph MODEL_AUDIT["Model audit"]
        ML["Safe model inspection"]
        MV["Manifest and signature verification"]
        MODEL --> ML --> MV
    end

    subgraph INFERENCE["Inference audit"]
        IV["HMAC and nonce verification"]
        CHAIN["Sequence and hash-chain verification"]
        LOG --> IV --> CHAIN
    end

    DC --> FINDINGS["Audit findings"]
    MV --> FINDINGS
    CHAIN --> FINDINGS

    FINDINGS --> CORRELATE["Evidence correlator and verdict"]
    CORRELATE --> JSON["JSON report"]
    CORRELATE --> HTML["Offline HTML report"]
```

## Verdicts

| Verdict | Meaning |
| --- | --- |
| `PASS` | Required checks completed without detected issues. |
| `ANOMALIES_DETECTED` | Statistical or data-quality anomalies were found. |
| `FAIL` | A cryptographic or integrity check failed. |
| `INCONCLUSIVE` | There is not enough evidence to decide. |
| `NOT_ASSESSED` | A check could not run because a dependency or reference data was unavailable. |

A missing result is not treated as a pass.

## Installation

Requires Python 3.10, 3.11 or 3.12.

```bash
git clone https://github.com/x2ankit/cypher.git
cd cypher

python -m venv .venv
# Windows
.venv\Scripts\activate
# Linux / macOS
source .venv/bin/activate

pip install -r requirements.txt
```

## Configuration

Copy the environment template:

```bash
cp .env.example .env
```

Set the HMAC secrets used for manifest and inference signing:

```ini
CYPHER_HMAC_SECRET=<your-secret>
CYPHER_MANIFEST_SECRET=<your-secret>
```

Generate a secret with:

```bash
python -c "import secrets; print(secrets.token_hex(32))"
```

RSA keys can be used for asymmetric manifest verification. See the environment template for optional key and database paths.

## Run

Generate local fixtures and run the test suite:

```bash
python scripts/generate_fixtures.py
pytest tests/ -v
```

Start the API and dashboard:

```bash
python run_server.py
```

Open http://127.0.0.1:8000.

## CLI

```bash
# Dataset
python -m src.cli audit-dataset --dataset-dir data/fixtures/clean --format yolo

# Model
python -m src.cli audit-model --model-path models/fixtures/dummy_detector.pt --manifest-path models/fixtures/manifest.json

# Inference log
python -m src.cli audit-inference --log-path data/fixtures/inference.jsonl

# Combined audit
python -m src.cli audit-all --dataset-dir data/fixtures/clean --model-path models/fixtures/dummy_detector.pt --output-dir reports/
```

## API

| Method | Endpoint | Purpose |
| --- | --- | --- |
| GET | `/api/health` | Service health |
| GET | `/api/coverage` | Available checks |
| POST | `/api/upload/dataset` | Upload a dataset archive |
| POST | `/api/audit/dataset` | Audit a dataset |
| POST | `/api/audit/model` | Audit a model |
| POST | `/api/audit/inference` | Audit inference records |
| POST | `/api/audit/full` | Run a combined audit |
| GET | `/api/audit/status` | Check audit status |
| POST | `/api/provenance/verify-chain` | Verify the inference ledger |
| GET | `/api/reports` | List reports |

## Project layout

```text
src/
├── api/           # FastAPI routes and audit database
├── dataset/       # YOLO / COCO inspection and dataset checks
├── evidence/      # Finding aggregation and verdicts
├── inference/     # HMAC, replay and provenance checks
├── integrations/  # Adapters for external assurance tools
├── models/        # Model inspection and integrity checks
├── reference/     # Dataset reference profiles
├── reporting/     # JSON and HTML reports
├── shift/         # Distribution shift analysis
├── ui/            # Browser dashboard
└── cli.py         # Command-line interface

scripts/           # Fixture generation and benchmarks
tests/             # Automated tests
docs/              # Architecture, API and security documentation
```

## Benchmarks

The benchmark scripts use synthetic computer vision samples. The reported measurements are for controlled test cases, not a claim of performance against arbitrary real-world attacks.

Run the benchmark:

```bash
python scripts/run_benchmark.py
```

Results are written to `reports/benchmark_results.json`.

## Documentation

- [Architecture](docs/ARCHITECTURE.md)
- [Security and threat model](docs/SECURITY_AND_THREAT_MODEL.md)
- [Dataset testing](docs/DATASET_TESTING.md)
- [API reference](docs/API_REFERENCE.md)
- [Development guide](docs/DEVELOPMENT.md)

## License

[MIT](LICENSE)
