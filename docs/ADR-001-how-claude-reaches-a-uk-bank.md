# ADR-001: How Claude reaches Northbridge Bank

- Status: **Proposed** (decision owner: Northbridge CISO and DPO; fictional)
- Date: 10 Dec 2026. Every vendor fact below is dated and linked; cells marked **verify** must be
  checked against the vendor's current documentation before this is relied on.
- Not legal advice.

## Context

Northbridge Bank (fictional) is a UK bank with EU operations. It wants Claude for relationship
managers. The CISO's constraints: inference and stored data stay in approved regions; no public
internet path from the AI workload; customer-managed encryption for audit logs; every model
call attributable; and a recorded basis for any data leaving the UK.

## Options compared

| | Claude API (first party) | Amazon Bedrock | Google Vertex AI | Microsoft Foundry |
| --- | --- | --- | --- | --- |
| Where inference runs | `inference_geo`: `global` (default) or `us` ([Anthropic docs](https://platform.claude.com/docs/en/manage-claude/data-residency)) | Region of the endpoint, or the geography of a cross-region inference profile (`eu.*`, `global.*`). **Verify** which Claude models are offered in-region in eu-west-2 | Regional or multi-region endpoints. **Verify** current EU options | Global Standard or Data Zone Standard (US) ([Microsoft Learn](https://learn.microsoft.com/en-my/Azure/foundry/foundry-models/concepts/claude-models-hosting-comparison)) |
| Where stored data lives | Workspace geo: currently `us` only (same Anthropic page) | Customer's AWS account and region for logs it configures. **Verify** AWS's Bedrock data-handling terms | **Verify** | Anthropic acts as an independent data processor for prompts and outputs ([Microsoft Learn](https://learn.microsoft.com/en-my/Azure/foundry/responsible-ai/claude-models/data-privacy)) |
| Retention / ZDR | Zero data retention available by arrangement; data residency is ZDR-eligible (same Anthropic page) | **Verify** AWS's statement on prompt and output storage | **Verify** | **Verify** |
| Private connectivity | Public API endpoint | VPC interface endpoint for `bedrock-runtime` (this repo) | Private Service Connect. **Verify** for Claude models | Private endpoints for Foundry resources. **Verify** for Claude models |
| Commercial prerequisites | Anthropic account | AWS account; model access enabled in Bedrock | GCP project | EA or MCA-E subscription ([Microsoft Learn training](https://learn.microsoft.com/en-us/training/modules/claude-in-foundry/02-foundry)) |

## Decision

1. **Use Amazon Bedrock in eu-west-2 (London)**, reached over a VPC interface endpoint from
   private subnets with no internet route. The IAM policy only allows invocation through that
   endpoint (`aws:SourceVpce`) and only for exact, allowlisted model ARNs.
2. **UK-only stance by default** (`approved_regions = ["eu-west-2"]`) when the chosen Claude
   model is available in-region. If it is only offered through an `eu.*` cross-region profile,
   the EU-wide stance may be adopted **only with a recorded transfer assessment** naming the
   destination regions, and `approved_regions` is widened to exactly those regions.
   `global.*` profiles are never allowed (validator control LZ-04).
3. **Invocation logging on, prompt text off by default** (`log_prompt_text = false`). This is the
   audit-versus-minimisation trade-off: metadata gives attribution (who, when, which model, request
   ID) without creating a second store of customer data. Turning text logging on is a DPO
   decision with a stated purpose and retention period, not a default.
4. **Audit logs encrypted with a customer-managed KMS key**, CloudTrail with log-file validation,
   VPC flow logs, all in one private bucket with a retention period set from the bank's records policy.

## Consequences

- Good: no internet path from the workload; region pinning is enforced on the model service's
  IAM role, in the endpoint policy (models and the bank's own account only) and by the plan
  validator; evidence can be regenerated on every change and re-checked against the deployed account.
- Gap, stated plainly: that pinning is not account-wide. Other principals in the account could
  call Bedrock (including `global.*` profiles) over the public endpoint. Production adds an SCP
  denying Bedrock outside approved regions and profiles.
- Cost: interface endpoints bill per hour per AZ, which is why the demo uses one AZ and production uses two or three.
- Limit, stated plainly: **in the demo, the agent and the MCP gateway run on a laptop**, so only
  the model call is private. Production places both inside the VPC and reaches Entra ID through
  an egress proxy with an allowlist.
- Limit: Bedrock Guardrails are not deployed here (cut for time); they're a production option for content filtering.
- Open: Foundry does not offer an EU data zone for Claude as of the date above. Anthropic lists
  Foundry EU support as coming; re-check before any Azure-first design.

## Sources

See [`sources.md`](sources.md).
