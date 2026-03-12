.PHONY: test test-cov lint typecheck clean docker-build

IMAGE_NAME := authclient-test
DOCKER_RUN := docker run --rm -v $(CURDIR):/app -w /app -e PYTHONPATH=/app/src $(IMAGE_NAME)

docker-build:
	@docker build -q -t $(IMAGE_NAME) -f Dockerfile.test . > /dev/null

test: docker-build
	$(DOCKER_RUN) pytest -v

test-cov: docker-build
	$(DOCKER_RUN) pytest -v --cov=authclient --cov-report=term-missing

lint: docker-build
	$(DOCKER_RUN) ruff check src/ tests/

typecheck: docker-build
	$(DOCKER_RUN) mypy src/

clean:
	find . -type d -name __pycache__ -exec rm -rf {} + 2>/dev/null || true
	find . -type d -name '*.egg-info' -exec rm -rf {} + 2>/dev/null || true
	rm -rf .pytest_cache .mypy_cache .ruff_cache htmlcov .coverage