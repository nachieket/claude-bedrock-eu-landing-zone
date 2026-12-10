# CLAUDE.md: claude-bedrock-eu-landing-zone

## Scenario
Northbridge Bank (fictional) reaches Claude on Amazon Bedrock in eu-west-2 from private subnets
with no internet route, over a bedrock-runtime interface endpoint. A plan validator (LZ-01 to
LZ-08) turns `terraform show -json` into an evidence pack.

## Scope
In scope: Terraform (network, logging, model service), the Lambda model service, the validator,
fixtures (good and broken), the evidence pack, ADR-001.
Out of scope: Bedrock Guardrails, multi-account landing zone, SIEM integration.

## Rules
- AWS only. Region default eu-west-2. No wildcard model ARNs, no `global.*` profiles.
- Never commit state, `terraform.tfvars`, real plans or real evidence. Fixtures use account
  111122223333 and example IDs. Sanitise any real output before committing.
- Regulatory references are themes, "relevant to", never "compliant with". Sources in `docs/sources.md`.
- Validator results are PASS, FAIL or UNVERIFIED. Never report a computed-at-apply value as PASS.
- Python 3.12+, uv, ruff, pytest. Each control has a passing and a failing test.
