# ADR-001: How Claude reaches Northbridge Bank

- Status: **Proposed** (decision owner: Northbridge CISO and DPO; fictional)
- Date: 10 Dec 2026. Vendor facts last checked 10 Dec 2026 against the linked pages. Cells still
  marked **verify** were not confirmed from public documentation; check them before relying on them.
  Model and profile availability also varies by account: `scripts/live-check.sh --discover` records it.
- Not legal advice.

## Context

Northbridge Bank (fictional) is a UK bank with EU operations. It wants Claude for relationship
managers. The CISO's constraints: inference and stored data stay in approved regions; no public
internet path from the AI workload; customer-managed encryption for audit logs; every model
call attributable; and a recorded basis for any data leaving the UK.

## Options compared

| | Claude API (first party) | Amazon Bedrock | Google Vertex AI | Microsoft Foundry |
| --- | --- | --- | --- | --- |
| Where inference runs | `inference_geo`: `global` (default) or `us` ([Anthropic docs](https://platform.claude.com/docs/en/manage-claude/data-residency)) | In-Region in eu-west-2 for current Claude models through an **application inference profile** copied from the London model ARN ([AWS blog](https://aws.amazon.com/blogs/machine-learning/enforcing-data-residency-with-single-region-claude-code-on-amazon-bedrock)); or a geographic profile (`eu.*`), whose requests stay within that geography's Regions ([AWS docs](https://docs.aws.amazon.com/bedrock/latest/userguide/cross-region-inference.html)). `global.*` routes to any commercial Region. Each profile's destinations: recorded per account by `scripts/live-check.sh --discover` | EU multi-region endpoint, or regional `europe-west1` (Belgium) and `europe-west4` (Netherlands) for Claude; London (`europe-west2`) is not listed for Claude processing ([Google docs](https://cloud.google.com/vertex-ai/generative-ai/docs/learn/data-residency), [Google blog](https://cloud.google.com/blog/products/ai-machine-learning/multi-region-endpoints-for-claude-available-on-vertex-ai)) | Global Standard, or US Data Zone Standard for models hosted on Azure; no EU data zone ([Anthropic docs](https://platform.claude.com/docs/build-with-claude/claude-in-microsoft-foundry)) |
| Where stored data lives | Workspace geo: currently `us` only (same Anthropic page) | Bedrock doesn't store or log prompts and completions, use them to train AWS models, or give them to third parties ([AWS docs](https://docs.aws.amazon.com/bedrock/latest/userguide/data-protection.html)). Logs the bank configures stay in its account and Region | Data at rest stays in the location the customer selected ([Google docs](https://cloud.google.com/vertex-ai/generative-ai/docs/learn/data-residency)) | Anthropic acts as an independent data processor for prompts and outputs ([Microsoft Learn](https://learn.microsoft.com/en-my/Azure/foundry/responsible-ai/claude-models/data-privacy)) |
| Retention / ZDR | Zero data retention available by arrangement; data residency is ZDR-eligible (same Anthropic page) | Retention modes: `none` (ZDR) is set through Bedrock Projects, which run on the `bedrock-mantle` endpoint; under `default`, some models may retain data for up to 30 days for trust and safety ([AWS security blog](https://aws.amazon.com/blogs/security/enforce-zero-data-retention-on-amazon-bedrock-with-bedrock-projects-and-service-control-policies/)). **Verify** which applies to the chosen model on `bedrock-runtime` | **Verify** | **Verify** |
| Private connectivity | Public API endpoint | VPC interface endpoint for `bedrock-runtime` (this repo) | Private Service Connect endpoint for Google APIs, shown working with Claude in Google's codelab ([codelab](https://codelabs.developers.google.com/codelabs/anthropic-on-vertexai-psc)); VPC Service Controls for exfiltration limits | Private endpoints for Foundry resources. **Verify** for Claude models |
| Commercial prerequisites | Anthropic account | AWS account; model access enabled in Bedrock | GCP project | EA or MCA-E subscription ([Microsoft Learn training](https://learn.microsoft.com/en-us/training/modules/claude-in-foundry/02-foundry)) |

## Decision

1. **Use Amazon Bedrock in eu-west-2 (London)**, reached over a VPC interface endpoint from
   private subnets with no internet route. The IAM policy only allows invocation through that
   endpoint (`aws:SourceVpce`) and only for exact, allowlisted model ARNs.
2. **UK-only stance by default** (`approved_regions = ["eu-west-2"]`) when the chosen Claude
   model is available in-region. In London that means an application inference profile copied
   from the eu-west-2 model ARN (`scripts/live-check.sh --create-profile`); the IAM policy allows
   both the profile and the model, and the runtime evidence confirms where the profile routes. If it is only offered through an `eu.*` cross-region profile,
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
