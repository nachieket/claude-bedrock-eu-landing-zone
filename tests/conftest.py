"""Shared helpers: minimal `terraform show -json` plan builders and fixture loaders.

Written black-box against docs/INTERFACE.md.
"""

import copy
import json
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
FIXTURES = REPO / "fixtures"
PLAN_GOOD = FIXTURES / "plan-good.json"
PLAN_BROKEN = FIXTURES / "plan-broken.json"

CONTROL_IDS = [f"LZ-0{i}" for i in range(1, 9)]
ACCOUNT = "111122223333"
VPCE = "vpce-0123456789abcdef0"
GOOD_MODEL_ARN = "arn:aws:bedrock:eu-west-2::foundation-model/example.anthropic-claude-model-v1:0"


def res(rtype: str, name: str, values: dict | None = None, mode: str = "managed", module: str | None = None) -> dict:
    """One resource in planned_values shape."""
    address = f"{rtype}.{name}" if mode == "managed" else f"data.{rtype}.{name}"
    if module:
        address = f"{module}.{address}"
    return {"address": address, "mode": mode, "type": rtype, "name": name, "values": values or {}}


def plan(resources: list[dict] | None = None, child_modules: list[dict] | None = None) -> dict:
    root: dict = {"resources": list(resources or [])}
    if child_modules:
        root["child_modules"] = child_modules
    return {"format_version": "1.2", "terraform_version": "1.9.8", "planned_values": {"root_module": root}}


def module(address: str, resources: list[dict], child_modules: list[dict] | None = None) -> dict:
    m: dict = {"address": address, "resources": resources}
    if child_modules:
        m["child_modules"] = child_modules
    return m


def policy_json(statements: list[dict]) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": statements})


def bedrock_allow(resource=None, condition=True, action=None) -> dict:
    stmt = {
        "Effect": "Allow",
        "Action": action or ["bedrock:InvokeModel", "bedrock:InvokeModelWithResponseStream"],
        "Resource": [GOOD_MODEL_ARN] if resource is None else resource,
    }
    if condition:
        stmt["Condition"] = {"StringEquals": {"aws:SourceVpce": VPCE}}
    return stmt


DENY_STAR = {
    "Effect": "Deny",
    "Action": "bedrock:*",
    "Resource": "*",
    "Condition": {"StringNotEquals": {"aws:RequestedRegion": ["eu-west-2"]}},
}


def endpoint_policy(resources=None, condition=True, action=None) -> str:
    """Amendment 1: endpoint policy Allow scoped by aws:PrincipalAccount."""
    stmt = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": action or ["bedrock:InvokeModel"],
        "Resource": [GOOD_MODEL_ARN] if resources is None else resources,
    }
    if condition:
        stmt["Condition"] = {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}
    return policy_json([stmt])


KMS_KEY_ARN = f"arn:aws:kms:eu-west-2:{ACCOUNT}:key/11111111-2222-3333-4444-555555555555"


def sse(algorithm="aws:kms", key=KMS_KEY_ARN, bucket="audit", key_present=True) -> dict:
    default = {"sse_algorithm": algorithm}
    if key_present:
        default["kms_master_key_id"] = key
    values = {"rule": [{"apply_server_side_encryption_by_default": [default]}]}
    if bucket is not None:
        values["bucket"] = bucket
    return values


def pab(bucket="audit", **overrides) -> dict:
    values = {
        "block_public_acls": True,
        "block_public_policy": True,
        "ignore_public_acls": True,
        "restrict_public_buckets": True,
    }
    values.update(overrides)
    if bucket is not None:
        values["bucket"] = bucket
    return values


LAMBDA_VPC_CONFIG = [{"subnet_ids": ["subnet-0abc"], "security_group_ids": ["sg-0abc"]}]


def good_resources(
    *,
    iam_statements: list[dict] | None = None,
    model_id: str = "example.anthropic-claude-model-v1:0",
    endpoint_resources: list[str] | None = None,
) -> list[dict]:
    """A minimal flat resource list that should pass all eight controls."""
    statements = iam_statements if iam_statements is not None else [bedrock_allow(), DENY_STAR]
    ep_policy = endpoint_policy(endpoint_resources if endpoint_resources is not None else [GOOD_MODEL_ARN])
    return [
        res("aws_vpc", "this", {"cidr_block": "10.40.0.0/24"}),
        res("aws_subnet", "private", {"map_public_ip_on_launch": False}),
        res("aws_route_table", "private", {"route": []}),
        res(
            "aws_vpc_endpoint",
            "bedrock_runtime",
            {
                "service_name": "com.amazonaws.eu-west-2.bedrock-runtime",
                "vpc_endpoint_type": "Interface",
                "private_dns_enabled": True,
                "policy": ep_policy,
            },
        ),
        res("aws_kms_key", "logs", {"enable_key_rotation": True}),
        res("aws_s3_bucket", "audit", {"bucket": "audit"}),
        res("aws_s3_bucket_public_access_block", "audit", pab()),
        res("aws_s3_bucket_server_side_encryption_configuration", "audit", sse()),
        res("aws_cloudtrail", "this", {"enable_log_file_validation": True, "enable_logging": True}),
        res(
            "aws_bedrock_model_invocation_logging_configuration",
            "this",
            {"logging_config": [{"s3_config": [{"bucket_name": "audit", "key_prefix": "bedrock"}]}]},
        ),
        res("aws_iam_role_policy", "bedrock_invoke", {"policy": policy_json(statements)}),
        res(
            "aws_lambda_function",
            "svc",
            {"environment": [{"variables": {"MODEL_ID": model_id}}], "vpc_config": copy.deepcopy(LAMBDA_VPC_CONFIG)},
        ),
    ]


def replace(resources: list[dict], rtype: str, values: dict | None = None, remove: bool = False) -> list[dict]:
    """Return a copy with every resource of rtype updated (values merged) or removed."""
    out = []
    for r in copy.deepcopy(resources):
        if r["type"] == rtype:
            if remove:
                continue
            r["values"].update(values or {})
        out.append(r)
    return out


def load_plan(path: Path) -> dict:
    return json.loads(path.read_text())


@pytest.fixture
def good_plan() -> dict:
    return load_plan(PLAN_GOOD)


@pytest.fixture
def broken_plan() -> dict:
    return load_plan(PLAN_BROKEN)
