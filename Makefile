.PHONY: help install dev test lint format docker-build docker-up docker-down train

help:
	@echo "ATO Fraud Detection System"
	@echo ""
	@echo "Available commands:"
	@echo "  make install       - Install dependencies"
	@echo "  make dev           - Run API in development mode"
	@echo "  make test          - Run all tests"
	@echo "  make lint          - Run linters (ruff, mypy)"
	@echo "  make format        - Format code with ruff"
	@echo "  make docker-build  - Build Docker images"
	@echo "  make docker-up     - Start all services (docker compose)"
	@echo "  make docker-down   - Stop all services"
	@echo "  make train         - Train ML model"
	@echo "  make seed-features - Seed Redis with test data"

install:
	poetry install

dev:
	poetry run uvicorn services.api.main:app --host 0.0.0.0 --port 8000 --reload

test:
	poetry run pytest tests/ -v --cov=services --cov-report=html

lint:
	poetry run ruff check services/ tests/
	poetry run mypy services/

format:
	poetry run ruff format services/ tests/
	poetry run ruff check --fix services/ tests/

docker-build:
	docker compose build

docker-up:
	docker compose up -d

docker-down:
	docker compose down

docker-logs:
	docker compose logs -f api

train:
	poetry run python ml/training/train.py --synthetic-n 50000

train-tune:
	poetry run python ml/training/train.py --synthetic-n 50000 --tune --trials 100

clean:
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete
	rm -rf .pytest_cache .coverage htmlcov .mypy_cache
