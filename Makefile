.PHONY: install lint test fixtures validate validate-broken evidence lambda plan check

install:
	uv sync

lint:
	uv run ruff check validator scripts fixtures lambda tests
	uv run ruff format --check validator scripts fixtures lambda tests

test:
	uv run pytest -q

fixtures:
	uv run python fixtures/make_fixtures.py

# The 60-second path: no AWS account needed.
validate:
	uv run python -m validator.validate fixtures/plan-good.json --fail-on-unverified

validate-broken:
	-uv run python -m validator.validate fixtures/plan-broken.json

evidence:
	uv run python -m validator.evidence fixtures/plan-good.json --out evidence/sample

# Package the Lambda with a current boto3 (the runtime's bundled SDK can lag behind Converse features).
lambda:
	rm -rf build/lambda && mkdir -p build/lambda
	cp lambda/model_service/handler.py build/lambda/
	uv pip install --quiet --target build/lambda boto3

# Real plan against your AWS account (needs Terraform and credentials).
plan: lambda
	cd terraform && terraform init -input=false && terraform plan -out=tfplan -input=false
	cd terraform && terraform show -json tfplan > ../plan.json
	# A first plan leaves values computed at apply time UNVERIFIED; the runtime check covers them.
	uv run python -m validator.validate plan.json

check: lint test validate validate-broken
