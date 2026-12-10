# Claude on Bedrock: a private EU landing zone with an evidence pack

**A UK bank can use Claude without its AI workload ever touching the public internet.** This
repo builds that path on Amazon Bedrock in eu-west-2 (London), checks every Terraform plan for
known misconfigurations, re-checks the deployed account after apply, and turns both into an
evidence pack an auditor can read. Values Terraform only knows at apply time are reported as
UNVERIFIED, never as passed.

Scenario: **Northbridge Bank (fictional)**. All IDs in committed files are AWS documentation
examples (account `111122223333`). Not affiliated with Anthropic or AWS. Not legal advice.

## Architecture

```mermaid
flowchart LR
  Laptop[Agent and MCP gateway<br/>laptop in the demo] -->|aws lambda invoke<br/>prompt + correlation ID| L
  subgraph VPC[Northbridge VPC, eu-west-2, no internet gateway, no NAT]
    L[Model service Lambda<br/>private subnet] -->|HTTPS 443| EP[bedrock-runtime<br/>interface endpoint<br/>policy: allowlisted models,<br/>bank's own account only]
  end
  EP -->|PrivateLink| BR[Amazon Bedrock<br/>Claude, eu-west-2]
  BR -->|invocation logs, metadata only| S3[(Audit bucket<br/>KMS customer-managed key<br/>public access blocked)]
  CT[CloudTrail, log-file validation] --> S3
  FL[VPC flow logs] --> S3
```

The Lambda's IAM policy allows `bedrock:InvokeModel` **only** for exact, allowlisted model ARNs
**and only** when the call arrives through the private endpoint (`aws:SourceVpce`), and denies
Bedrock in any region outside `approved_regions`. The endpoint policy separately limits the
endpoint to the allowlisted models and to the bank's own account (`aws:PrincipalAccount`), so a
compromised workload can't use credentials from another AWS account to send data out through it.

## Controls the validator checks

| ID | Control | Relevant to (themes, not compliance claims) |
| --- | --- | --- |
| LZ-01 | No internet gateway, NAT, Elastic IP or public-IP subnet | GDPR security of processing; DORA ICT risk; NIS2 |
| LZ-02 | bedrock-runtime interface endpoint with private DNS; endpoint policy limited to allowlisted models and the bank's account | GDPR security of processing; DORA ICT risk |
| LZ-03 | Bedrock permissions name exact ARNs and require the planned private endpoint (`StringEquals` only); no `NotAction`, no broad managed policies | GDPR; DORA; NIS2 |
| LZ-04 | No `global.*` profile (in any form); every model ARN in an approved region; `eu.*` only with declared destinations | GDPR international transfers; DORA ICT third-party risk |
| LZ-05 | KMS customer-managed encryption on log buckets, key rotation on | GDPR; DORA |
| LZ-06 | CloudTrail log-file validation | DORA; NIS2; EU AI Act deployer log-keeping |
| LZ-07 | Bedrock model invocation logging configured | EU AI Act deployer log-keeping; DORA |
| LZ-08 | Public access blocked on every bucket | GDPR; NIS2 |

Each control returns **PASS**, **FAIL** or **UNVERIFIED**. UNVERIFIED means Terraform only
knows the value at apply time (for example, the endpoint ID inside the IAM policy on a first
plan). It is never reported as a pass. `--fail-on-unverified` turns it into a failure (CI uses
it), and after apply the same eight checks run against a read-only snapshot of the deployed
account (`validator.runtime`), which covers what the plan couldn't.

The validator was hardened twice after an independent reviewer found plans it wrongly passed.
Round one: a
managed `AmazonBedrockFullAccess` attachment, `Bedrock:*` in upper case, `NotAction`,
`StringEqualsIfExists` on the endpoint condition, a `global.*` profile written as a full ARN,
an open endpoint policy, a trail with logging switched off, and the AWS-managed key passing as
"customer-managed". Round two found the same bug class elsewhere (an inverted account condition on
the endpoint policy, `managed_policy_arns`, a split `0.0.0.0/1` default route, `?` wildcards), so
condition parsing now follows one rule everywhere and routes are judged by destination. Each case
is a failing test. It is a checker for known patterns, not a proof: treat a PASS as "none of the
known mistakes found".

## Run it in 60 seconds (no AWS account)

```bash
uv sync
make validate          # good plan: 8 x PASS (with --fail-on-unverified)
make validate-broken   # broken plan: LZ-01, LZ-03, LZ-04 FAIL
make evidence          # writes evidence/sample/<date>/report.md and report.json
make test
```

Both fixtures are **synthetic**: hand-built to mirror the Terraform with every value resolved,
and labelled as such in the evidence pack. The broken fixture contains three realistic mistakes: an internet gateway added "to debug", a
wildcard Bedrock permission without the endpoint condition, and a `global.*` inference profile.

## Deploy it to your own account

Prerequisites: Terraform 1.6+, AWS credentials, Anthropic model access enabled in Bedrock.

The whole sequence below (discover, plan, apply, call Claude, runtime evidence, CloudTrail proof
that the call used the endpoint, the AccessDenied demo, destroy) is automated by
`scripts/live-check.sh`; see [docs/LIVE_TEST_PLAN.md](docs/LIVE_TEST_PLAN.md). The manual steps:

1. Check which Claude models are offered in eu-west-2 itself and which only through `eu.*`
   cross-region profiles. Decide the UK-only or EU-wide stance and record it in
   [ADR-001](docs/ADR-001-how-claude-reaches-a-uk-bank.md). For `eu.*`, add the profile's
   destination regions to `approved_regions` and the destination model ARNs to `allowed_model_arns`.
2. `cp terraform/terraform.tfvars.example terraform/terraform.tfvars` and fill in exact ARNs. In
   London, current Claude models are reached in-Region through an application inference profile:
   `scripts/live-check.sh --create-profile <model id>` creates one and prints the lines to paste.
   The runtime evidence then confirms where the profile routes (LZ-04).
3. `make plan` packages the Lambda with a current boto3, runs `terraform plan`, and validates the real plan.
4. `cd terraform && terraform apply`, then invoke the model service:

```bash
aws lambda invoke --function-name northbridge-ai-model-service \
  --cli-binary-format raw-in-base64-out \
  --payload '{"prompt":"Summarise the lending policy in two lines","correlation_id":"demo-0001"}' out.json
```

5. Runtime evidence (read-only calls, account ID sanitised), evaluated against the same controls:
   `uv run python scripts/evidence_live.py --bucket <log bucket> --role northbridge-ai-model-service --out evidence/runtime.json --sanitise`, then
   `uv run python -m validator.evidence plan.json --runtime evidence/runtime.json`.
6. Show a blocked call: add a second model ID to `allowed_model_ids` (so the Lambda passes it on)
   but **not** to `allowed_model_arns` (so IAM refuses it), invoke with that `model_id`, and find the
   `AccessDenied` in CloudTrail event history (delivery can take 5 to 15 minutes). A model ID on
   neither list is refused by the Lambda itself before Bedrock is called.
7. `terraform destroy` the same day. Interface endpoints bill per hour per AZ; KMS keys go into
   7-day scheduled deletion. Log buckets that hold logs block destroy unless you set
   `demo_force_destroy = true` (throwaway demo accounts only; it's off by default).

## Decisions and trade-offs

- [ADR-001](docs/ADR-001-how-claude-reaches-a-uk-bank.md): Claude API vs Bedrock vs Vertex AI vs Microsoft Foundry for a UK bank, with dated, linked sources and cells marked "verify".
- **Audit vs data minimisation:** invocation logging is on, prompt text is off by default (`log_prompt_text = false`). Turning it on is a DPO decision with a purpose and a retention period.
- **Checkov:** all checks pass apart from 11 demo exceptions, which are justified in [`docs/CHECKOV_EXCEPTIONS.md`](docs/CHECKOV_EXCEPTIONS.md). One of them: cross-region replication of audit logs would contradict the residency stance.

## Limits

- In the demo the agent and gateway run on a laptop, so only the model call is private. Production puts both in the VPC and reaches Entra ID through an egress proxy.
- Plan evidence shows design intent; the runtime snapshot shows deployed state. Neither is a compliance opinion.
- The Converse `requestMetadata` correlation ID: if your SDK or model rejects it, the Lambda retries without it and returns the Bedrock request ID to join logs on instead. Verify which applies in your account.
- Region pinning is enforced on the model service role, the endpoint policy and the validator, not account-wide: other principals could still call Bedrock over the public endpoint. Production adds an SCP.
- Not built here: Bedrock Guardrails, a multi-account landing zone, SIEM integration, account-wide SCPs.

## Built with Claude Code

Designed by Nachiket Joshi: the controls, the UK-only stance, the UNVERIFIED status, the
logging trade-off and the ADR decision. Built with Claude Code using separate build and test
agents: the test agent wrote its suite from [`docs/INTERFACE.md`](docs/INTERFACE.md) without
reading the implementation, and an independent reviewer's findings became contract amendment 1. Terraform syntax and security posture were checked with python-hcl2
and Checkov; run `terraform validate` and `terraform plan` yourself before applying.

## Related

- [mcp-agent-authz-gateway](https://github.com/nachieket/mcp-agent-authz-gateway): the MCP gateway that sits between the Claude agent and the bank's tools (identity, least privilege, four-eyes step-up, audit).

MIT licence.
