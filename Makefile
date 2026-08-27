.PHONY: all install test test-unit test-integration test-e2e lint format clean run simulate docker-build docker-up docker-down

PYTHON ?= python
PIP ?= pip

all: lint test

install:
	$(PIP) install -e .

test:
	$(PYTHON) -m unittest discover -s tests -p "test_*.py" -v

test-unit:
	$(PYTHON) -m unittest discover -s tests -p "test_*snmp*.py" -v
	$(PYTHON) -m unittest discover -s tests -p "test_*flow*.py" -v
	$(PYTHON) -m unittest discover -s tests -p "test_*dpi*.py" -v

test-integration:
	$(PYTHON) -m unittest discover -s tests -p "test_*api*.py" -v
	$(PYTHON) -m unittest discover -s tests -p "test_*pipeline*.py" -v

lint:
	flake8 netmonitor tests --max-line-length=120 --ignore=E501,W503 || true

format:
	black netmonitor tests --line-length=100

clean:
	rm -rf build/ dist/ *.egg-info/ .pytest_cache/ htmlcov/ .coverage
	find . -type d -name __pycache__ -exec rm -rf {} +
	find . -type f -name "*.pyc" -delete

run:
	$(PYTHON) -m netmonitor.cli start --port 8080

simulate:
	$(PYTHON) -m netmonitor.cli start --with-simulator --port 8080

docker-build:
	docker-compose build

docker-up:
	docker-compose up -d

docker-down:
	docker-compose down
