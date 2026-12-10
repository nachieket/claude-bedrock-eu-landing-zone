# Live test plan: the landing zone in a real AWS account

CI proves the Terraform, the validator and the Lambda against fixtures. This plan proves the
deployed system in a throwaway AWS account, in one sitting, then tears it down. Run it with
`scripts/live-check.sh`. Each run writes `docs/results/live-aws-<mode>-<date>.md` (account ID
replaced by AWS's example ID) and keeps raw evidence under `evidence/live/<date>/`, which is
git-ignored until you've reviewed it.

## Before the run

1. AWS CLI v2 signed in to the demo account (`aws sso login` or a profile), Terraform 1.6+, uv, jq.
2. `scripts/live-check.sh --discover` (read-only, free): lists the Claude models offered in
   eu-west-2, every Anthropic system profile with its destination Regions, and any existing
   application profiles. Use it to fill in the ADR's remaining "verify" cells for your account.
3. Pick the model. For the UK-only stance:
   `scripts/live-check.sh --create-profile <London model id>` creates an application inference
   profile and prints the `model_id` and `allowed_model_arns` lines for `terraform/terraform.tfvars`.
4. Optional, for the AccessDenied demo: choose a second real model ID that you leave **out** of
   `allowed_model_arns` and export it as `NB_DENIED_MODEL_ID`.

## The run (`scripts/live-check.sh`)

Apply and destroy always ask first (`--yes` skips the prompts). If the script stops after apply,
it reminds you to run `scripts/live-check.sh --destroy-only`.

| ID | What it proves | Pass means |
| --- | --- | --- |
| PRE-01..04 | Tools, credentials, tfvars filled in and git-ignored, Terraform 1.6+ | All present |
| OFF-01 | `make check`: lint, tests, validator on both fixtures | Green |
| BR-01..03 | What Claude your account can use in eu-west-2, and where each profile routes | Recorded |
| MD-01 | The application profile in `model_id` routes only to eu-west-2 | Single Region |
| MD-02 | `allowed_model_arns` holds the profile **and** the model it copies (IAM checks both) | No FAIL row |
| MD-03 | Your credentials can call the model (one tiny Converse call, before spending on apply) | Answer returned |
| PL-01 | `make plan`: the validator finds no FAIL in the real plan | UNVERIFIED allowed here |
| AP-01 | `terraform apply` | Applied |
| IV-01 | The Lambda in private subnets (no internet route) gets an answer from Claude | Text returned |
| IV-02 | A malformed correlation ID is refused before Bedrock is called | Error returned |
| IV-03 | A model not on the service's own allowlist is refused before Bedrock is called | Error returned |
| EV-01 | Read-only runtime snapshot, sanitised | File written |
| RT-01..08 | LZ-01..08 re-checked against the deployed account, application profile resolved | No FAIL; LZ-01 stays UNVERIFIED (routes aren't in the snapshot) |
| EV-02 | No account ID anywhere in the evidence files | None found |
| CT-01 | CloudTrail shows the Converse call arrived through **this** bedrock-runtime endpoint (`vpcEndpointId`) | IDs match |
| DN-01 | With a second model allowed by the Lambda but not by IAM, Bedrock refuses it | AccessDenied |
| DN-02 | That denial is in CloudTrail Event history (Converse is a management event) | Event found |
| DN-03 | `allowed_model_ids` restored | Re-applied |
| LG-01 | Invocation log objects land in the KMS-encrypted bucket | Objects found |
| DS-01 | `terraform destroy` leaves an empty state | Empty |

CloudTrail delivery can take 5 to 15 minutes; `NB_CT_WAIT` (default 900 seconds) caps the wait.
A late event is SKIP, not FAIL: check Event history afterwards.

## Not automated (do these by hand)

- Screenshot the CloudTrail event with `vpcEndpointId` and the AccessDenied event for the video.
- Read `evidence/live/<date>/runtime.json` before copying anything into `evidence/sample/`.
- Fill in ADR-001 from the `--discover` output and record which stance (UK-only or EU-wide) you chose.
- Check Cost Explorer the next day: interface endpoint hours and KMS should be the only charges.

## What this plan does not prove

- That nothing else in the account can reach Bedrock: it proves this workload's path.
- Retention behaviour on `bedrock-runtime` for the chosen model (see the ADR's retention row).
- Anything about the gateway: that is `mcp-agent-authz-gateway/docs/LIVE_TEST_PLAN.md`.
