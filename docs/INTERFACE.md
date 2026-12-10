# Interface contract (build and test roles)

Tests are written against this document, not implementation internals.

## Validator: `validator.validate`

- `evaluate(plan: dict, controls: dict | None = None) -> list[Result]`; `load_controls() -> dict`
  reads `validator/controls.yaml` (keys `approved_regions`, `controls`).
- `Result` fields: `control_id` (`"LZ-01"`…`"LZ-08"`, always all eight, in order), `title`,
  `status` (`"PASS" | "FAIL" | "UNVERIFIED"`), `findings: list[str]`, `checked: list[str]`,
  `relevant_to: list[str]` (copied from controls.yaml).
- `main(argv) -> int`: CLI `python -m validator.validate <plan.json> [--json] [--controls path]`.
  Returns 1 if any control is FAIL, else 0. `--json` prints a JSON list of results.
- Input is Terraform's `terraform show -json` format: resources under
  `planned_values.root_module.resources` and nested `child_modules[*].resources` (recursive),
  each with `address`, `mode`, `type`, `name`, `values`. Data sources (`mode: "data"`) are ignored.
  A value Terraform computes at apply time is simply absent from `values`.

### Control semantics

| ID | FAIL when | UNVERIFIED when |
| --- | --- | --- |
| LZ-01 | any `aws_internet_gateway`, `aws_egress_only_internet_gateway`, `aws_nat_gateway`, `aws_eip`; any `aws_subnet` with `map_public_ip_on_launch: true`; `aws_instance`/`aws_launch_template` with `associate_public_ip_address: true` (top level or in `network_interfaces[]`); an `aws_route` with `gateway_id` starting `igw-` or any `nat_gateway_id`; an `aws_route_table` inline `route` likewise | never |
| LZ-02 | no `aws_vpc_endpoint` whose `service_name` ends `.bedrock-runtime`; or such an endpoint is not `vpc_endpoint_type: "Interface"` or lacks `private_dns_enabled: true` | never |
| LZ-03 | an IAM `Allow` statement (in `aws_iam_role_policy.policy`, `aws_iam_policy.policy` or `aws_iam_role.inline_policy[].policy`, JSON strings) with any action starting `bedrock:` or equal to `*` has a resource containing `*`, an empty resource, or no `aws:SourceVpce` anywhere in its `Condition` | a policy-bearing resource has no `policy` value (computed), or no Bedrock Allow exists at all |
| LZ-04 | a Bedrock ARN (from those IAM Allow resources and from `aws_vpc_endpoint.policy` resources) contains `inference-profile/global.` or `:global.`, or its region (4th ARN field) is not in `approved_regions`, or it is an inference profile whose ID starts `us.`, `us-gov.`, `apac.`, `jp.`, `au.`, `ca.`, or `eu.` when `eu.` is not allowed; an `aws_lambda_function` `environment[0].variables.MODEL_ID` starting with one of those prefixes. `eu.` is allowed only when `approved_regions` has more than one region and all start `eu-` | no Bedrock ARNs and no `MODEL_ID` found |
| LZ-05 | an `aws_s3_bucket_server_side_encryption_configuration` default algorithm not `aws:kms`/`aws:kms:dsse`; fewer KMS encryption configs than `aws_s3_bucket`s; an `aws_kms_key` without `enable_key_rotation: true` | never |
| LZ-06 | no `aws_cloudtrail`; any trail without `enable_log_file_validation: true` | never |
| LZ-07 | no `aws_bedrock_model_invocation_logging_configuration`; or its `logging_config` has neither `s3_config` nor `cloudwatch_config` | never |
| LZ-08 | any `aws_s3_bucket_public_access_block` with one of the four settings not `true`; fewer complete blocks than buckets | never |

## Fixtures

`fixtures/plan-good.json` → all eight PASS, exit 0. `fixtures/plan-broken.json` → LZ-01, LZ-03,
LZ-04 FAIL, the rest PASS, exit 1. `fixtures/make_fixtures.py` regenerates both deterministically.

## Evidence: `validator.evidence`

- `build(plan_path: Path, runtime_path: Path | None = None) -> dict` with keys `generated_at`,
  `repo_commit`, `disclaimer`, `design_time` {`source`, `sha256` (of the plan file bytes),
  `terraform_version`, `results` (list of Result dicts)}, and `runtime` {`source`, `sha256`,
  `snapshot`} only when a runtime file is given.
- `to_markdown(report) -> str` contains every control ID with its status, the disclaimer text,
  and the phrase "design-time evidence only" when there is no runtime snapshot.
- The disclaimer contains "Not legal advice" and the word "relevant to"; the report never
  contains the word "compliant".
- `main(argv) -> int` writes `<out>/<UTC date>/report.json` and `report.md`; returns 1 if any FAIL.

## Runtime snapshot: `scripts/evidence_live.py`

- `sanitise(data, account_id) -> data` replaces every occurrence of `account_id` with `111122223333`.
- `snapshot(region, bucket, trail, session)` makes read-only calls only (describe/get/list) via
  `session.client(...)`. Testable with botocore `Stubber` or a fake session.

## Lambda: `lambda/model_service/handler.py`

- `handler(event, context=None) -> dict`. Rejects a missing, empty or >20,000-character prompt,
  and a `correlation_id` that does not fully match `[A-Za-z0-9-]{1,64}` (no trailing newline), returning `{"error": ...}` without calling Bedrock.
- Calls `bedrock-runtime` `converse` with `modelId` (event `model_id` or env `MODEL_ID`),
  `messages`, `inferenceConfig.maxTokens = 512` and `requestMetadata={"correlation_id": ...}`.
  If that raises `botocore.exceptions.ParamValidationError`, retries once without
  `requestMetadata` and returns `request_metadata_logged: false`.
- Returns `correlation_id`, `bedrock_request_id` (from `ResponseMetadata.RequestId`), `model_id`,
  `text` (concatenated text blocks), `usage`, `request_metadata_logged`.
- The module-level client is created lazily by `_bedrock()`; tests may monkeypatch `_bedrock`.
- `lambda` is a Python keyword, so load the handler by file path
  (`importlib.util.spec_from_file_location("handler", "lambda/model_service/handler.py")`).
