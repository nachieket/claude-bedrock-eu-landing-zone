"""Per-control PASS / FAIL / UNVERIFIED tests for validator.validate, from docs/INTERFACE.md."""

import copy
import json

import pytest
import yaml

from tests.conftest import (
    ACCOUNT,
    CONTROL_IDS,
    DENY_STAR,
    GOOD_MODEL_ARN,
    REPO,
    VPCE,
    bedrock_allow,
    good_resources,
    module,
    plan,
    policy_json,
    replace,
    res,
)
from validator import validate


def run(resources=None, controls=None, child_modules=None):
    return validate.evaluate(plan(resources, child_modules), controls)


def status(results, cid):
    by_id = {r.control_id: r for r in results}
    return by_id[cid].status


def assert_only(results, cid, expected):
    """cid has expected status; every other control is PASS (isolates the mutation)."""
    got = {r.control_id: r.status for r in results}
    assert got[cid] == expected, f"{cid}: {got[cid]} findings={_findings(results, cid)}"
    others = {k: v for k, v in got.items() if k != cid and v != "PASS"}
    assert not others, f"unexpected non-PASS controls: {others}"


def _findings(results, cid):
    return next(r.findings for r in results if r.control_id == cid)


def eu_wide_controls():
    c = copy.deepcopy(validate.load_controls())
    c["approved_regions"] = ["eu-west-1", "eu-west-2", "eu-west-3"]
    return c


def profile_arn(profile_id, region="eu-west-2"):
    return f"arn:aws:bedrock:{region}:{ACCOUNT}:inference-profile/{profile_id}"


# ---------------------------------------------------------------- shape


def test_load_controls_has_expected_keys():
    c = validate.load_controls()
    assert c["approved_regions"] == ["eu-west-2"]
    assert sorted(c["controls"]) == CONTROL_IDS


def test_baseline_minimal_plan_all_pass():
    results = run(good_resources())
    assert [r.control_id for r in results] == CONTROL_IDS
    assert all(r.status == "PASS" for r in results), [(r.control_id, r.status, r.findings) for r in results]


@pytest.mark.parametrize(
    "resources",
    [[], good_resources(), [res("aws_internet_gateway", "x")]],
    ids=["empty", "good", "igw-only"],
)
def test_always_eight_results_in_order(resources):
    results = run(resources)
    assert [r.control_id for r in results] == CONTROL_IDS
    for r in results:
        assert r.status in {"PASS", "FAIL", "UNVERIFIED"}
        assert isinstance(r.title, str) and r.title
        assert isinstance(r.findings, list)
        assert isinstance(r.checked, list)
        assert isinstance(r.relevant_to, list)


def test_relevant_to_and_title_copied_from_controls_yaml():
    raw = yaml.safe_load((REPO / "validator" / "controls.yaml").read_text())
    results = run(good_resources())
    for r in results:
        assert r.relevant_to == raw["controls"][r.control_id]["relevant_to"]
        assert r.title == raw["controls"][r.control_id]["title"]


def test_empty_plan_without_child_modules_key():
    p = {"planned_values": {"root_module": {}}}
    results = validate.evaluate(p)
    assert [r.control_id for r in results] == CONTROL_IDS


# ---------------------------------------------------------------- walking / data sources


def test_nested_child_modules_are_walked_for_pass():
    inner = module("module.a.module.b", good_resources()[6:])
    outer = module("module.a", good_resources()[:6], child_modules=[inner])
    results = run([], child_modules=[outer])
    assert all(r.status == "PASS" for r in results), [(r.control_id, r.status, r.findings) for r in results]


def test_nested_child_module_igw_detected():
    deep = module(
        "module.a.module.b.module.c", [res("aws_internet_gateway", "hidden", module="module.a.module.b.module.c")]
    )
    mid = module("module.a.module.b", [], child_modules=[deep])
    top = module("module.a", [], child_modules=[mid])
    results = run(good_resources(), child_modules=[top])
    assert_only(results, "LZ-01", "FAIL")


def test_data_sources_ignored_for_fail():
    resources = good_resources() + [
        res("aws_internet_gateway", "existing", mode="data"),
        res("aws_eip", "existing", mode="data"),
        res("aws_kms_key", "aws_managed", {"enable_key_rotation": False}, mode="data"),
        res("aws_s3_bucket", "other", {"bucket": "other"}, mode="data"),
        res(
            "aws_iam_policy",
            "admin",
            {"policy": policy_json([{"Effect": "Allow", "Action": "*", "Resource": "*"}])},
            mode="data",
        ),
    ]
    results = run(resources)
    assert all(r.status == "PASS" for r in results), [(r.control_id, r.status, r.findings) for r in results]


def test_data_sources_ignored_for_presence():
    resources = replace(good_resources(), "aws_cloudtrail", remove=True)
    resources.append(res("aws_cloudtrail", "org", {"enable_log_file_validation": True}, mode="data"))
    assert status(run(resources), "LZ-06") == "FAIL"


# ---------------------------------------------------------------- LZ-01


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_internet_gateway", "igw"),
        res("aws_egress_only_internet_gateway", "eigw"),
        res("aws_nat_gateway", "nat"),
        res("aws_eip", "eip"),
        res("aws_subnet", "public", {"map_public_ip_on_launch": True}),
        res("aws_instance", "vm", {"associate_public_ip_address": True}),
        res("aws_launch_template", "lt", {"associate_public_ip_address": True}),
        res("aws_route", "default", {"destination_cidr_block": "0.0.0.0/0", "gateway_id": "igw-0abc"}),
        res("aws_route", "nat", {"destination_cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-0abc"}),
        res("aws_route_table", "pub", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0abc"}]}),
        res("aws_route_table", "natrt", {"route": [{"cidr_block": "0.0.0.0/0", "nat_gateway_id": "nat-0abc"}]}),
    ],
    ids=lambda r: f"{r['type']}.{r['name']}",
)
def test_lz01_fail(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "FAIL")


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_instance", "vm", {"associate_public_ip_address": False}),
        res("aws_route", "vgw", {"destination_cidr_block": "10.0.0.0/8", "gateway_id": "vgw-0abc"}),
        res("aws_route_table", "tgw", {"route": [{"cidr_block": "10.0.0.0/8", "transit_gateway_id": "tgw-0abc"}]}),
    ],
    ids=lambda r: f"{r['type']}.{r['name']}",
)
def test_lz01_pass_non_internet(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "PASS")


def test_lz01_route_table_route_with_empty_nat_gateway_id_passes():
    # Real `terraform show -json` emits every route attribute, unset ones as "".
    route = {"cidr_block": "10.0.0.0/8", "gateway_id": "vgw-0abc", "nat_gateway_id": "", "transit_gateway_id": ""}
    assert_only(run(good_resources() + [res("aws_route_table", "vpn", {"route": [route]})]), "LZ-01", "PASS")


def test_lz01_findings_populated_on_fail():
    results = run(good_resources() + [res("aws_internet_gateway", "igw")])
    assert _findings(results, "LZ-01")


# ---------------------------------------------------------------- LZ-02


def test_lz02_pass():
    assert status(run(good_resources()), "LZ-02") == "PASS"


@pytest.mark.parametrize(
    "mutation",
    [
        {"remove": True},
        {"values": {"vpc_endpoint_type": "Gateway"}},
        {"values": {"private_dns_enabled": False}},
        {"values": {"service_name": "com.amazonaws.eu-west-2.bedrock"}},
        {"values": {"service_name": "com.amazonaws.eu-west-2.bedrock-runtime-fips"}},
    ],
    ids=["missing", "gateway-type", "private-dns-false", "control-plane-service", "suffix-not-exact"],
)
def test_lz02_fail(mutation):
    resources = replace(good_resources(), "aws_vpc_endpoint", mutation.get("values"), mutation.get("remove", False))
    assert status(run(resources), "LZ-02") == "FAIL"


def test_lz02_fail_private_dns_absent():
    resources = good_resources()
    ep = next(r for r in resources if r["type"] == "aws_vpc_endpoint")
    del ep["values"]["private_dns_enabled"]
    assert status(run(resources), "LZ-02") == "FAIL"


# ---------------------------------------------------------------- LZ-03


def test_lz03_pass_with_deny_star_statement():
    # good_resources already includes a Deny with Resource "*"; it must not cause failure.
    assert_only(run(good_resources(iam_statements=[bedrock_allow(), DENY_STAR])), "LZ-03", "PASS")


def test_lz03_deny_only_star_does_not_fail():
    stmts = [bedrock_allow(), {"Effect": "Deny", "Action": "*", "Resource": "*"}]
    assert status(run(good_resources(iam_statements=stmts)), "LZ-03") == "PASS"


@pytest.mark.parametrize(
    "stmt",
    [
        bedrock_allow(resource="*"),
        bedrock_allow(resource=["arn:aws:bedrock:eu-west-2::foundation-model/*"]),
        bedrock_allow(resource=[]),
        bedrock_allow(resource=""),
        bedrock_allow(condition=False),
        bedrock_allow(action="*", resource="*"),
        bedrock_allow(action="bedrock:*", resource="*"),
    ],
    ids=[
        "resource-star",
        "resource-wildcard-arn",
        "resource-empty-list",
        "resource-empty-string",
        "no-sourcevpce",
        "action-star",
        "bedrock-star",
    ],
)
def test_lz03_fail(stmt):
    results = run(good_resources(iam_statements=[stmt]))
    assert status(results, "LZ-03") == "FAIL"


def test_lz03_resource_key_missing_fails():
    stmt = bedrock_allow()
    del stmt["Resource"]
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "FAIL"


def test_lz03_condition_other_key_without_sourcevpce_fails():
    stmt = bedrock_allow(condition=False)
    stmt["Condition"] = {"StringEquals": {"aws:SourceVpc": "vpc-0abc"}}
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "FAIL"


def test_lz03_sourcevpce_under_any_operator_passes():
    stmt = bedrock_allow(condition=False)
    stmt["Condition"] = {"StringEqualsIfExists": {"aws:SourceVpce": [VPCE]}}
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "PASS"


def test_lz03_single_statement_object_not_list():
    # IAM allows Statement to be a single object rather than a list.
    policy = json.dumps({"Version": "2012-10-17", "Statement": bedrock_allow(resource="*")})
    resources = replace(good_resources(), "aws_iam_role_policy", {"policy": policy})
    assert status(run(resources), "LZ-03") == "FAIL"


def test_lz03_fail_via_aws_iam_policy():
    resources = good_resources() + [
        res("aws_iam_policy", "extra", {"policy": policy_json([bedrock_allow(resource="*")])})
    ]
    assert status(run(resources), "LZ-03") == "FAIL"


def test_lz03_fail_via_role_inline_policy():
    role = res(
        "aws_iam_role",
        "r",
        {"name": "r", "inline_policy": [{"name": "p", "policy": policy_json([bedrock_allow(condition=False)])}]},
    )
    assert status(run(good_resources() + [role]), "LZ-03") == "FAIL"


def test_lz03_pass_via_role_inline_policy_only():
    resources = replace(good_resources(), "aws_iam_role_policy", remove=True)
    resources.append(
        res(
            "aws_iam_role",
            "r",
            {"name": "r", "inline_policy": [{"name": "p", "policy": policy_json([bedrock_allow()])}]},
        )
    )
    assert status(run(resources), "LZ-03") == "PASS"


def test_lz03_unverified_policy_value_absent():
    resources = replace(good_resources(), "aws_iam_role_policy", remove=True)
    resources.append(res("aws_iam_role_policy", "computed", {"name": "computed"}))
    assert status(run(resources), "LZ-03") == "UNVERIFIED"


def test_lz03_unverified_no_bedrock_allow():
    stmts = [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}]
    assert status(run(good_resources(iam_statements=stmts)), "LZ-03") == "UNVERIFIED"


def test_lz03_unverified_no_iam_at_all():
    resources = replace(good_resources(), "aws_iam_role_policy", remove=True)
    assert status(run(resources), "LZ-03") == "UNVERIFIED"


def test_lz03_non_bedrock_wildcard_allow_ignored():
    stmts = [bedrock_allow(), {"Effect": "Allow", "Action": "logs:PutLogEvents", "Resource": "*"}]
    assert status(run(good_resources(iam_statements=stmts)), "LZ-03") == "PASS"


# ---------------------------------------------------------------- LZ-04


def test_lz04_pass():
    assert status(run(good_resources()), "LZ-04") == "PASS"


@pytest.mark.parametrize(
    "arn",
    [
        profile_arn("global.example.anthropic-claude-model-v1:0"),
        "arn:aws:bedrock:eu-west-2::foundation-model/x:global.example",
        "arn:aws:bedrock:eu-west-1::foundation-model/example.anthropic-claude-model-v1:0",
        "arn:aws:bedrock:us-east-1::foundation-model/example.anthropic-claude-model-v1:0",
        profile_arn("us.example.anthropic-claude-model-v1:0"),
        profile_arn("us-gov.example.anthropic-claude-model-v1:0"),
        profile_arn("apac.example.anthropic-claude-model-v1:0"),
        profile_arn("jp.example.anthropic-claude-model-v1:0"),
        profile_arn("au.example.anthropic-claude-model-v1:0"),
        profile_arn("ca.example.anthropic-claude-model-v1:0"),
        profile_arn("eu.example.anthropic-claude-model-v1:0"),
    ],
    ids=[
        "global-profile",
        "colon-global",
        "eu-west-1",
        "us-east-1",
        "us",
        "us-gov",
        "apac",
        "jp",
        "au",
        "ca",
        "eu-single-region",
    ],
)
def test_lz04_fail_iam_arn(arn):
    stmt = bedrock_allow(resource=[arn])
    results = run(good_resources(iam_statements=[stmt], endpoint_resources=[GOOD_MODEL_ARN]))
    assert status(results, "LZ-04") == "FAIL"


def test_lz04_fail_endpoint_policy_arn():
    bad = "arn:aws:bedrock:us-east-1::foundation-model/example.anthropic-claude-model-v1:0"
    assert_only(run(good_resources(endpoint_resources=[bad])), "LZ-04", "FAIL")


@pytest.mark.parametrize(
    "model_id",
    [
        "global.example.anthropic-claude-model-v1:0",
        "us.example.anthropic-claude-model-v1:0",
        "apac.example.m",
        "eu.example.m",
    ],
)
def test_lz04_fail_lambda_model_id(model_id):
    assert_only(run(good_resources(model_id=model_id)), "LZ-04", "FAIL")


def test_lz04_eu_profile_allowed_with_eu_wide_regions():
    arn = profile_arn("eu.example.anthropic-claude-model-v1:0")
    resources = good_resources(
        iam_statements=[bedrock_allow(resource=[arn])], model_id="eu.example.anthropic-claude-model-v1:0"
    )
    assert status(run(resources), "LZ-04") == "FAIL"
    assert status(run(resources, controls=eu_wide_controls()), "LZ-04") == "PASS"


def test_lz04_eu_not_allowed_if_any_region_non_eu():
    c = eu_wide_controls()
    c["approved_regions"] = ["eu-west-2", "us-east-1"]
    arn = profile_arn("eu.example.anthropic-claude-model-v1:0")
    resources = good_resources(iam_statements=[bedrock_allow(resource=[arn])])
    assert status(run(resources, controls=c), "LZ-04") == "FAIL"


def test_lz04_global_still_fails_under_eu_wide():
    resources = good_resources(model_id="global.example.anthropic-claude-model-v1:0")
    assert status(run(resources, controls=eu_wide_controls()), "LZ-04") == "FAIL"


def test_lz04_region_in_eu_wide_list_passes():
    arn = "arn:aws:bedrock:eu-west-3::foundation-model/example.anthropic-claude-model-v1:0"
    resources = good_resources(iam_statements=[bedrock_allow(resource=[arn])])
    assert status(run(resources), "LZ-04") == "FAIL"
    assert status(run(resources, controls=eu_wide_controls()), "LZ-04") == "PASS"


def test_lz04_unverified_no_references():
    resources = good_resources(
        iam_statements=[{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "arn:aws:s3:::b/*"}],
        endpoint_resources=[],
    )
    resources = [r for r in resources if r["type"] != "aws_lambda_function"]
    for r in resources:
        if r["type"] == "aws_vpc_endpoint":
            del r["values"]["policy"]
    assert status(run(resources), "LZ-04") == "UNVERIFIED"


def test_lz04_deny_statement_arns_not_judged():
    deny = {"Effect": "Deny", "Action": "bedrock:*", "Resource": "arn:aws:bedrock:us-east-1::foundation-model/*"}
    assert status(run(good_resources(iam_statements=[bedrock_allow(), deny])), "LZ-04") == "PASS"


# ---------------------------------------------------------------- LZ-05


def test_lz05_pass_dsse():
    resources = replace(
        good_resources(),
        "aws_s3_bucket_server_side_encryption_configuration",
        {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms:dsse"}]}]},
    )
    assert_only(run(resources), "LZ-05", "PASS")


@pytest.mark.parametrize(
    "case",
    ["aes256", "missing-config", "extra-bucket", "rotation-false", "rotation-absent"],
)
def test_lz05_fail(case):
    resources = good_resources()
    if case == "aes256":
        resources = replace(
            resources,
            "aws_s3_bucket_server_side_encryption_configuration",
            {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "AES256"}]}]},
        )
    elif case == "missing-config":
        resources = replace(resources, "aws_s3_bucket_server_side_encryption_configuration", remove=True)
    elif case == "extra-bucket":
        resources.append(res("aws_s3_bucket", "second", {"bucket": "second"}))
    elif case == "rotation-false":
        resources = replace(resources, "aws_kms_key", {"enable_key_rotation": False})
    elif case == "rotation-absent":
        resources = replace(resources, "aws_kms_key", remove=True) + [res("aws_kms_key", "k", {})]
    assert status(run(resources), "LZ-05") == "FAIL"


# ---------------------------------------------------------------- LZ-06


def test_lz06_pass():
    assert status(run(good_resources()), "LZ-06") == "PASS"


@pytest.mark.parametrize("case", ["missing", "false", "absent", "second-trail-false"])
def test_lz06_fail(case):
    resources = good_resources()
    if case == "missing":
        resources = replace(resources, "aws_cloudtrail", remove=True)
    elif case == "false":
        resources = replace(resources, "aws_cloudtrail", {"enable_log_file_validation": False})
    elif case == "absent":
        resources = replace(resources, "aws_cloudtrail", remove=True) + [res("aws_cloudtrail", "t", {})]
    else:
        resources.append(res("aws_cloudtrail", "t2", {"enable_log_file_validation": False}))
    assert_only(run(resources), "LZ-06", "FAIL")


# ---------------------------------------------------------------- LZ-07


def test_lz07_pass_cloudwatch_only():
    resources = replace(
        good_resources(),
        "aws_bedrock_model_invocation_logging_configuration",
        {"logging_config": [{"cloudwatch_config": [{"log_group_name": "lg", "role_arn": "arn:aws:iam::1:role/r"}]}]},
    )
    assert status(run(resources), "LZ-07") == "PASS"


@pytest.mark.parametrize("case", ["missing", "neither", "empty-lists"])
def test_lz07_fail(case):
    rtype = "aws_bedrock_model_invocation_logging_configuration"
    if case == "missing":
        resources = replace(good_resources(), rtype, remove=True)
    elif case == "neither":
        resources = replace(good_resources(), rtype, {"logging_config": [{"text_data_delivery_enabled": False}]})
    else:
        resources = replace(good_resources(), rtype, {"logging_config": [{"s3_config": [], "cloudwatch_config": []}]})
    assert_only(run(resources), "LZ-07", "FAIL")


# ---------------------------------------------------------------- LZ-08


def test_lz08_pass():
    assert status(run(good_resources()), "LZ-08") == "PASS"


@pytest.mark.parametrize(
    "setting", ["block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"]
)
def test_lz08_fail_one_setting_false(setting):
    resources = replace(good_resources(), "aws_s3_bucket_public_access_block", {setting: False})
    assert_only(run(resources), "LZ-08", "FAIL")


def test_lz08_fail_setting_absent():
    resources = good_resources()
    pab = next(r for r in resources if r["type"] == "aws_s3_bucket_public_access_block")
    del pab["values"]["restrict_public_buckets"]
    assert_only(run(resources), "LZ-08", "FAIL")


def test_lz08_fail_fewer_blocks_than_buckets():
    resources = good_resources() + [
        res("aws_s3_bucket", "second", {"bucket": "second"}),
        res(
            "aws_s3_bucket_server_side_encryption_configuration",
            "second",
            {"rule": [{"apply_server_side_encryption_by_default": [{"sse_algorithm": "aws:kms"}]}]},
        ),
    ]
    assert_only(run(resources), "LZ-08", "FAIL")
