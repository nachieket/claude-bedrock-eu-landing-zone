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

## Amendment 1 (after the independent security review)

1. **LZ-01** also FAILs on: a route (in `aws_route`, `aws_route_table.route[]` or
   `aws_default_route_table.route[]`) to `0.0.0.0/0` or `::/0` via **any non-local target**
   (any `gateway_id` including `vgw-`, `transit_gateway_id`, `network_interface_id`,
   `nat_gateway_id`): a default route through a VPN gateway can still reach the internet on-premises; an `aws_lambda_function` with
   no `vpc_config` (or an empty one). Empty-string attributes count as unset.
2. **LZ-02** also FAILs when the bedrock-runtime endpoint `policy` is null/empty, has an Allow with
   action `*` or resource `*`, or has an Allow without an `aws:PrincipalAccount` or
   `aws:PrincipalOrgID` condition. A `policy` key absent from `values` (computed) → UNVERIFIED.
3. **LZ-03**: action matching is case-insensitive; any Allow using `NotAction` FAILs; `*` and
   `bedrock:*` count as Bedrock actions. `aws:SourceVpce` must appear under the `StringEquals`
   operator (not `...IfExists`, not `StringNot...`), and if the plan contains a bedrock-runtime
   endpoint with a known `id`, the condition value must equal it. Attachments
   (`aws_iam_role_policy_attachment`, `aws_iam_policy_attachment`, `aws_iam_user_policy_attachment`,
   `aws_iam_group_policy_attachment`) of `arn:aws:iam::aws:policy/AmazonBedrock*`,
   `AdministratorAccess` or `PowerUserAccess` FAIL.
4. **LZ-04**: `MODEL_ID` may be an ARN: any model reference containing `global.` FAILs, ARN regions
   must be approved, and an `application-inference-profile` ARN → UNVERIFIED (its routing isn't
   visible in the plan). `eu.*` profiles are allowed only if `controls.yaml` declares
   `eu_profile_destinations` (non-empty) and every one is in `approved_regions`; otherwise FAIL.
5. **LZ-05**: an encryption rule with `aws:kms` but `kms_master_key_id` null/empty FAILs (AWS-managed
   key, not customer-managed); key absent from `values` → UNVERIFIED. **LZ-05/LZ-08** match per bucket
   by name when every bucket and config has a known `bucket` value; otherwise fall back to counts.
6. **LZ-06**: a trail with `enable_logging: false` FAILs.
7. **CLI**: `--fail-on-unverified` makes UNVERIFIED exit 1 as well (used in CI and `make plan`).
8. **Synthetic fixtures** carry top-level `"northbridge_fixture": "synthetic"`; the evidence markdown
   then says "Synthetic fixture" near the top.
9. **Runtime evaluation**: `validator.runtime.evaluate_runtime(snapshot: dict) -> list[Result]` runs
   all eight controls on the snapshot. A control whose snapshot section is absent → UNVERIFIED
   (LZ-01 always; LZ-02 `bedrock_runtime_endpoints`; LZ-03 `model_service_role`; LZ-04 UNVERIFIED if either of those two is absent;
   LZ-05 and LZ-08 `log_bucket`; LZ-06 `trail`; LZ-07 `invocation_logging`). A section present but
   empty or null is evaluated (e.g. `invocation_logging: null` → LZ-07 FAIL). The evidence report's
   `runtime` section adds `results`; the markdown includes them and the full snapshot (no truncation).
   `snapshot(region, bucket, trail, session=None, role=None)` also captures, when `role` is given,
   the role's inline policies (`iam.list_role_policies`/`get_role_policy`) and attached policy ARNs
   (`iam.list_attached_role_policies`) under key `model_service_role`.
10. **Lambda**: an event `model_id` is honoured only if it is in env `ALLOWED_MODEL_IDS`
    (comma-separated; defaults to just `MODEL_ID`); otherwise `{"error": ...}` without calling Bedrock.

## Amendment 2 (after the re-review)

1. **`controls.yaml` gains** `bank_account_ids` (list), `bank_org_ids` (list) and `internal_cidrs`
   (default RFC 1918: `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`). The committed file lists the
   documentation account `111122223333`; deployers replace it with their own.
2. **Condition parsing, one rule everywhere.** A condition key only counts when it sits under
   `StringEquals` or `ForAllValues:StringEquals` (keys compared case-insensitively). `...IfExists`,
   `StringNot...`, `StringLike` and `ForAnyValue:...` never count.
3. **LZ-02**: each Allow in the bedrock-runtime endpoint policy needs `aws:PrincipalAccount` with every
   value in `bank_account_ids`, or `aws:PrincipalOrgID` with every value in `bank_org_ids`, under rule 2.
   Wrong account → FAIL. If both lists are empty → UNVERIFIED (nothing to compare against). Any `*` or
   `?` anywhere in a `Resource` → FAIL.
4. **LZ-03**: also inspects `aws_iam_role.managed_policy_arns` and
   `aws_iam_role_policy_attachments_exclusive.policy_arns`; the broad-policy rule applies to them. An
   attachment (any kind) of a policy ARN that is not AWS-managed (`arn:aws:iam::aws:policy/...`) and
   whose document is not available → UNVERIFIED. `?` counts as a wildcard like `*`.
5. **LZ-01 routes**: any route whose target is not `local` (any of `gateway_id`, `nat_gateway_id`,
   `egress_only_gateway_id`, `transit_gateway_id`, `network_interface_id`, `vpc_endpoint_id`,
   `core_network_arn`, `carrier_gateway_id`, `local_gateway_id`, `vpc_peering_connection_id`) FAILs
   unless its destination CIDR lies inside one of `internal_cidrs`. (So `0.0.0.0/1` + `128.0.0.0/1`
   via a TGW FAIL; `10.20.0.0/16` via a TGW passes.) A `destination_prefix_list_id` destination →
   UNVERIFIED.
6. **LZ-04**: every comma-separated entry of a Lambda's `ALLOWED_MODEL_IDS` is checked like `MODEL_ID`.
7. **Runtime**: `snapshot(..., role=...)` also fetches each attached policy's default version document
   (`iam.get_policy` and `iam.get_policy_version`) into `model_service_role.attached_policies`
   (`{arn: document}`); runtime LZ-03 evaluates those documents, and an attached ARN without a
   document → UNVERIFIED. `snapshot(..., vpc_id=...)` filters endpoints to that VPC.
8. **Clarifications**: a null, empty or statement-less attached document counts as unavailable
   (UNVERIFIED). If reading one attached policy fails, the snapshot records it with a null document
   and continues. Routes via an internet, egress-only or NAT gateway FAIL whatever their destination
   (the internal-CIDR exception applies to the other targets).

## Amendment 3 (10 Dec 2026, vendor check before the first live deploy)

Finding: in eu-west-2, current Claude models on `bedrock-runtime` are invoked in-Region through
an **application inference profile** created from the London foundation-model ARN, not through
the bare model ID ([AWS blog, single-Region Claude on Bedrock](https://aws.amazon.com/blogs/machine-learning/enforcing-data-residency-with-single-region-claude-code-on-amazon-bedrock)).
The plan can't show where such a profile routes, so LZ-04 stays UNVERIFIED on the plan. The
runtime snapshot now resolves it.

1. `scripts/evidence_live.py`
   - `referenced_application_profiles(data: dict) -> list[str]`: sorted, unique ARNs containing
     `application-inference-profile/` found anywhere in `Resource` values of the model-service role
     policies (`model_service_role.inline_policies` values and `attached_policies` values that are
     dicts) and of `bedrock_runtime_endpoints[*].policy`. Pure function.
   - `snapshot(...)` adds `inference_profiles`: always present; maps each such ARN to
     `{"type": <type>, "models": [<modelArn>, ...]}` from `bedrock.get_inference_profile`, or to
     `None` when it can't be read.
2. `validator/runtime.py` `snapshot_to_resources`: one Resource per readable profile, address
   `runtime.inference_profile[<arn>]`, type `aws_bedrock_inference_profile`, values
   `{"arn": <arn>, "models": [{"model_arn": <m>}, ...]}`. `None` entries produce nothing.
3. `validator/validate.py` LZ-04, for a reference containing `application-inference-profile/`:
   - The profile ARN's own region must be in `approved_regions` (FAIL otherwise), resolved or not.
   - If an `aws_bedrock_inference_profile` resource has the same `arn` and at least one model, each
     `model_arn` is checked exactly like any other reference (region, `global.`, never-allowed
     geographies, `eu.` rules). The reference is then resolved and does not make LZ-04 UNVERIFIED.
   - Otherwise (no matching resource, or no models) it stays UNVERIFIED as before.
4. Any Bedrock ARN reference with an empty Region field (for example the region-less
   `arn:aws:bedrock:::foundation-model/<id>` that a global profile resolves to) is a LZ-04 FAIL:
   it can be served from any Region. This applies to plan and runtime references alike.
