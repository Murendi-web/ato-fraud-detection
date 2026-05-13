# ATO Fraud Detection

A real-time fraud detection system for account takeover attacks using rules and machine learning.

## Features

- Real-time scoring API (sub-10ms latency)
- 14 fraud detection rules (brute force, credential stuffing, bot signals, etc.)
- LightGBM ML model for scoring
- Redis for caching, PostgreSQL for history
- FastAPI backend + React dashboard

## Quick Start

```bash
cd ato-fraud-detection
poetry install
poetry run uvicorn services.api.main:app --reload
```

Then open http://localhost:8000/docs

## Architecture

The system has:
1. Feature extraction (GeoIP, device fingerprint, velocity checks)
2. Rules engine (14 rules for common fraud patterns)
3. ML scorer (LightGBM model)
4. Decision engine (blend rules + ML scores)

## Installation

See [INSTALLATION.md](INSTALLATION.md) for details.

## Development

Run tests:
```bash
poetry run pytest tests/
```

Start the API:
```bash
poetry run uvicorn services.api.main:app --reload
```

## Contributing

Contributions are welcome. Please:
1. Write tests for new features
2. Follow PEP 8 style guide
3. Update documentation
