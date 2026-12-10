"""Generate sanitised Terraform plan fixtures in the `terraform show -json` format.

They mirror what this repo's Terraform plans: plan-good.json should pass every control;
plan-broken.json adds three realistic mistakes (an internet gateway, a wildcard Bedrock
permission and a global inference profile) and must fail LZ-01, LZ-03 and LZ-04.

All identifiers are fictional (AWS documentation account 111122223333; example IDs).
Regenerate after changing the Terraform: `uv run python fixtures/make_fixtures.py`.
A plan from your real account should replace plan-good.json only after `--sanitise`.
"""

from __future__ import annotations

import copy
import json
from pathlib import Path
from typing import Any

ACCOUNT = "111122223333"
REGION = "eu-west-2"
MODEL_ID = "example.anthropic-claude-model-v1:0"  # placeholder: use the real ID from your model check
MODEL_ARN = f"arn:aws:bedrock:{REGION}::foundation-model/{MODEL_ID}"
VPCE = "vpce-0123456789abcdef0"
BUCKET = f"northbridge-ai-audit-{ACCOUNT}-{REGION}"
TRAIL_ARN = f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/northbridge-ai-trail"
KMS_ARN = f"arn:aws:kms:{REGION}:{ACCOUNT}:key/00000000-0000-0000-0000-000000000000"


def res(module: str, rtype: str, name: str, values: dict[str, Any], index: int | None = None) -> dict[str, Any]:
    addr = f"{module}.{rtype}.{name}" + (f"[{index}]" if index is not None else "")
    r = {"address": addr, "mode": "managed", "type": rtype, "name": name, "values": values}
    if index is not None:
        r["index"] = index
    return r


def endpoint_policy() -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Sid": "InvokeAllowlistedModelsOnly",
                    "Effect": "Allow",
                    "Principal": "*",
                    "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
                    "Resource": [MODEL_ARN],
                    "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}},
                }
            ],
        }
    )


def role_policy(resource: Any = None, vpce_condition: bool = True) -> str:
    allow: dict[str, Any] = {
        "Sid": "InvokeAllowlistedModelsThroughPrivateEndpoint",
        "Effect": "Allow",
        "Action": ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        "Resource": resource if resource is not None else [MODEL_ARN],
    }
    if vpce_condition:
        allow["Condition"] = {"StringEquals": {"aws:SourceVpce": VPCE}}
    deny = {
        "Sid": "DenyBedrockOutsideApprovedRegions",
        "Effect": "Deny",
        "Action": "bedrock:*",
        "Resource": "*",
        "Condition": {"StringNotEquals": {"aws:RequestedRegion": [REGION]}},
    }
    return json.dumps({"Version": "2012-10-17", "Statement": [allow, deny]})


def good_plan() -> dict[str, Any]:
    net = "module.network"
    log = "module.logging"
    svc = "module.model_service"
    network = [
        res(
            net,
            "aws_vpc",
            "this",
            {"cidr_block": "10.40.0.0/24", "enable_dns_support": True, "enable_dns_hostnames": True},
        ),
        res(
            net,
            "aws_subnet",
            "private",
            {"cidr_block": "10.40.0.0/26", "availability_zone": "eu-west-2a", "map_public_ip_on_launch": False},
            0,
        ),
        res(net, "aws_route_table", "private", {"route": []}),
        res(net, "aws_default_security_group", "default", {"ingress": [], "egress": []}),
        res(net, "aws_flow_log", "vpc", {"traffic_type": "ALL", "log_destination_type": "s3"}),
        res(net, "aws_security_group", "endpoints", {"name": "northbridge-ai-endpoints"}),
        res(
            net,
            "aws_vpc_endpoint",
            "bedrock_runtime",
            {
                "id": VPCE,
                "service_name": f"com.amazonaws.{REGION}.bedrock-runtime",
                "vpc_endpoint_type": "Interface",
                "private_dns_enabled": True,
                "policy": endpoint_policy(),
            },
        ),
    ]
    logging = [
        res(log, "aws_kms_key", "logs", {"enable_key_rotation": True, "deletion_window_in_days": 7}),
        res(log, "aws_s3_bucket", "audit", {"bucket": BUCKET, "force_destroy": True}),
        res(
            log,
            "aws_s3_bucket_public_access_block",
            "audit",
            {
                "block_public_acls": True,
                "block_public_policy": True,
                "ignore_public_acls": True,
                "restrict_public_buckets": True,
            },
        ),
        res(
            log,
            "aws_s3_bucket_server_side_encryption_configuration",
            "audit",
            {
                "bucket": BUCKET,
                "rule": [
                    {
                        "apply_server_side_encryption_by_default": [
                            {"sse_algorithm": "aws:kms", "kms_master_key_id": KMS_ARN}
                        ],
                        "bucket_key_enabled": True,
                    }
                ],
            },
        ),
        res(
            log,
            "aws_s3_bucket_lifecycle_configuration",
            "audit",
            {"rule": [{"id": "audit-retention", "status": "Enabled", "expiration": [{"days": 30}]}]},
        ),
        res(
            log,
            "aws_cloudtrail",
            "this",
            {
                "name": "northbridge-ai-trail",
                "enable_log_file_validation": True,
                "is_multi_region_trail": True,
                "s3_key_prefix": "cloudtrail",
            },
        ),
        res(
            log,
            "aws_bedrock_model_invocation_logging_configuration",
            "this",
            {
                "logging_config": [
                    {
                        "text_data_delivery_enabled": False,
                        "image_data_delivery_enabled": False,
                        "embedding_data_delivery_enabled": False,
                        "s3_config": [{"bucket_name": BUCKET, "key_prefix": "bedrock"}],
                    }
                ]
            },
        ),
    ]
    service = [
        res(svc, "aws_iam_role", "model_service", {"name": "northbridge-ai-model-service"}),
        res(
            svc,
            "aws_iam_role_policy",
            "bedrock_invoke",
            {"name": "invoke-allowlisted-models-via-endpoint", "policy": role_policy()},
        ),
        res(
            svc,
            "aws_lambda_function",
            "model_service",
            {
                "function_name": "northbridge-ai-model-service",
                "runtime": "python3.12",
                "vpc_config": [
                    {"subnet_ids": ["subnet-0123456789abcdef0"], "security_group_ids": ["sg-0123456789abcdef0"]}
                ],
                "environment": [{"variables": {"MODEL_ID": MODEL_ID, "BEDROCK_REGION": REGION}}],
            },
        ),
    ]
    return {
        # Hand-built to mirror this repo's Terraform with every value resolved, as a second plan
        # after a first apply would show. Not the output of a real `terraform plan`.
        "northbridge_fixture": "synthetic",
        "format_version": "1.2",
        "terraform_version": "synthetic",
        "planned_values": {
            "root_module": {
                "child_modules": [
                    {"address": net, "resources": network},
                    {"address": log, "resources": logging},
                    {"address": svc, "resources": service},
                ]
            }
        },
    }


def broken_plan() -> dict[str, Any]:
    plan = copy.deepcopy(good_plan())
    mods = {m["address"]: m for m in plan["planned_values"]["root_module"]["child_modules"]}
    # Mistake 1 (LZ-01): someone adds an internet gateway "to debug".
    mods["module.network"]["resources"].append(res("module.network", "aws_internet_gateway", "debug", {}))
    # Mistake 2 (LZ-03): a wildcard Bedrock permission without the endpoint condition.
    for r in mods["module.model_service"]["resources"]:
        if r["type"] == "aws_iam_role_policy":
            r["values"]["policy"] = role_policy(resource="*", vpce_condition=False)
        # Mistake 3 (LZ-04): a global inference profile, which can route outside approved regions.
        if r["type"] == "aws_lambda_function":
            r["values"]["environment"][0]["variables"]["MODEL_ID"] = "global.example.anthropic-claude-model-v1:0"
    return plan


def main() -> None:
    here = Path(__file__).parent
    (here / "plan-good.json").write_text(json.dumps(good_plan(), indent=2) + "\n")
    (here / "plan-broken.json").write_text(json.dumps(broken_plan(), indent=2) + "\n")
    print("Wrote fixtures/plan-good.json and fixtures/plan-broken.json")


if __name__ == "__main__":
    main()
