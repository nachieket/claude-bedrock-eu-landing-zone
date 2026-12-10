"""Amendment 1 (docs/INTERFACE.md), validator items 1-7: PASS and FAIL cases for each new rule."""

import copy
import json

import pytest

from tests.conftest import (
    ACCOUNT,
    DENY_STAR,
    GOOD_MODEL_ARN,
    PLAN_GOOD,
    VPCE,
    bedrock_allow,
    endpoint_policy,
    good_resources,
    pab,
    plan,
    policy_json,
    replace,
    res,
    sse,
)
from validator import validate


def run(resources, controls=None):
    return validate.evaluate(plan(resources), controls)


def status(results, cid):
    return {r.control_id: r.status for r in results}[cid]


def assert_only(results, cid, expected):
    got = {r.control_id: r.status for r in results}
    assert got[cid] == expected, f"{cid}: {got[cid]} findings={[r.findings for r in results if r.control_id == cid]}"
    others = {k: v for k, v in got.items() if k != cid and v != "PASS"}
    assert not others, f"unexpected non-PASS controls: {others}"


def controls_with(**overrides):
    c = copy.deepcopy(validate.load_controls())
    c.update(overrides)
    return c


def with_endpoint(resources, **values):
    """Set values on the bedrock-runtime endpoint; a value of ... deletes the key."""
    out = copy.deepcopy(resources)
    for r in out:
        if r["type"] == "aws_vpc_endpoint":
            for k, v in values.items():
                if v is ...:
                    r["values"].pop(k, None)
                else:
                    r["values"][k] = v
    return out


def profile_arn(profile_id, region="eu-west-2"):
    return f"arn:aws:bedrock:{region}:{ACCOUNT}:inference-profile/{profile_id}"


def test_baseline_still_all_pass():
    results = run(good_resources())
    assert all(r.status == "PASS" for r in results), [(r.control_id, r.status, r.findings) for r in results]


# ---------------------------------------------------------------- 1. LZ-01


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_route", "tgw", {"destination_cidr_block": "0.0.0.0/0", "transit_gateway_id": "tgw-0abc"}),
        res("aws_route", "eni", {"destination_cidr_block": "0.0.0.0/0", "network_interface_id": "eni-0abc"}),
        res("aws_route", "v6igw", {"destination_ipv6_cidr_block": "::/0", "gateway_id": "igw-0abc"}),
        res("aws_route", "v6tgw", {"destination_ipv6_cidr_block": "::/0", "transit_gateway_id": "tgw-0abc"}),
        res("aws_route_table", "tgw", {"route": [{"cidr_block": "0.0.0.0/0", "transit_gateway_id": "tgw-0abc"}]}),
        res("aws_route_table", "eni", {"route": [{"cidr_block": "0.0.0.0/0", "network_interface_id": "eni-0abc"}]}),
        res("aws_route_table", "v6", {"route": [{"ipv6_cidr_block": "::/0", "transit_gateway_id": "tgw-0abc"}]}),
        res(
            "aws_default_route_table",
            "default",
            {"route": [{"cidr_block": "0.0.0.0/0", "transit_gateway_id": "tgw-0abc", "gateway_id": ""}]},
        ),
        res("aws_default_route_table", "igw", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "igw-0abc"}]}),
        res("aws_default_route_table", "nat", {"route": [{"cidr_block": "10.1.0.0/16", "nat_gateway_id": "nat-0a"}]}),
        res(
            "aws_route",
            "vgw-default-route",
            {
                "destination_cidr_block": "0.0.0.0/0",
                "gateway_id": "vgw-0abc",
                "nat_gateway_id": "",
                "transit_gateway_id": "",
            },
        ),
        res("aws_route", "v6vgw", {"destination_ipv6_cidr_block": "::/0", "gateway_id": "vgw-0abc"}),
        res("aws_route_table", "vgw", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "vgw-0abc"}]}),
        res("aws_default_route_table", "vgw", {"route": [{"cidr_block": "0.0.0.0/0", "gateway_id": "vgw-0abc"}]}),
    ],
    ids=lambda r: f"{r['type']}.{r['name']}",
)
def test_lz01_default_route_via_other_targets_fails(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "FAIL")


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_route", "tgw-private", {"destination_cidr_block": "10.0.0.0/8", "transit_gateway_id": "tgw-0abc"}),
        res("aws_route", "eni-private", {"destination_cidr_block": "10.0.0.0/8", "network_interface_id": "eni-0abc"}),
        res(
            "aws_default_route_table",
            "default",
            {
                "route": [
                    {
                        "cidr_block": "10.0.0.0/8",
                        "transit_gateway_id": "tgw-0abc",
                        "gateway_id": "",
                        "nat_gateway_id": "",
                        "network_interface_id": "",
                    }
                ]
            },
        ),
        res("aws_default_route_table", "empty", {"route": []}),
    ],
    ids=lambda r: f"{r['type']}.{r['name']}",
)
def test_lz01_private_routes_and_empty_strings_pass(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "PASS")


@pytest.mark.parametrize("vpc_config", [..., None, [], [{}]], ids=["absent", "null", "empty-list", "empty-block"])
def test_lz01_lambda_without_vpc_config_fails(vpc_config):
    resources = good_resources()
    fn = next(r for r in resources if r["type"] == "aws_lambda_function")
    if vpc_config is ...:
        del fn["values"]["vpc_config"]
    else:
        fn["values"]["vpc_config"] = vpc_config
    assert_only(run(resources), "LZ-01", "FAIL")


def test_lz01_lambda_with_vpc_config_passes():
    assert status(run(good_resources()), "LZ-01") == "PASS"


# ---------------------------------------------------------------- 2. LZ-02 endpoint policy


@pytest.mark.parametrize(
    "policy",
    [
        None,
        "",
        endpoint_policy(resources="*"),
        endpoint_policy(action="*"),
        endpoint_policy(condition=False),
        policy_json([{"Effect": "Allow", "Principal": "*", "Action": "*", "Resource": "*"}]),
    ],
    ids=["null", "empty-string", "resource-star", "action-star", "no-principal-account", "allow-all"],
)
def test_lz02_endpoint_policy_fails(policy):
    assert status(run(with_endpoint(good_resources(), policy=policy)), "LZ-02") == "FAIL"


def test_lz02_endpoint_policy_absent_is_unverified():
    assert status(run(with_endpoint(good_resources(), policy=...)), "LZ-02") == "UNVERIFIED"


def test_lz02_principal_org_id_accepted():
    stmt = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["bedrock:InvokeModel"],
        "Resource": [GOOD_MODEL_ARN],
        "Condition": {"StringEquals": {"aws:PrincipalOrgID": "o-abc123"}},
    }
    # Amendment 2: the org must be declared in bank_org_ids.
    c = controls_with(bank_org_ids=["o-abc123"])
    assert status(run(with_endpoint(good_resources(), policy=policy_json([stmt])), c), "LZ-02") == "PASS"


def test_lz02_principal_account_passes():
    assert status(run(good_resources()), "LZ-02") == "PASS"


def test_lz02_deny_star_in_endpoint_policy_ok():
    stmts = json.loads(endpoint_policy())["Statement"] + [
        {"Effect": "Deny", "Principal": "*", "Action": "*", "Resource": "*"}
    ]
    assert status(run(with_endpoint(good_resources(), policy=policy_json(stmts))), "LZ-02") == "PASS"


# ---------------------------------------------------------------- 3. LZ-03


@pytest.mark.parametrize(
    "stmt",
    [
        bedrock_allow(action="Bedrock:*", resource="*"),
        bedrock_allow(action="BEDROCK:InvokeModel", resource="*"),
        bedrock_allow(action=["Bedrock:InvokeModel"], condition=False),
        bedrock_allow(action="bedrock:*", resource="*"),
        bedrock_allow(action="*", resource="*"),
    ],
    ids=["Bedrock-star", "BEDROCK-invoke", "mixed-case-no-vpce", "bedrock-star", "star"],
)
def test_lz03_case_insensitive_and_wildcard_actions_fail(stmt):
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "FAIL"


def test_lz03_mixed_case_action_with_exact_arn_and_vpce_passes():
    stmt = bedrock_allow(action=["Bedrock:InvokeModel"])
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "PASS"


@pytest.mark.parametrize(
    "stmt",
    [
        {"Effect": "Allow", "NotAction": "iam:*", "Resource": [GOOD_MODEL_ARN]},
        {
            "Effect": "Allow",
            "NotAction": ["s3:*"],
            "Resource": [GOOD_MODEL_ARN],
            "Condition": {"StringEquals": {"aws:SourceVpce": VPCE}},
        },
    ],
    ids=["notaction-iam", "notaction-with-vpce"],
)
def test_lz03_notaction_allow_fails(stmt):
    assert status(run(good_resources(iam_statements=[bedrock_allow(), stmt])), "LZ-03") == "FAIL"


def test_lz03_notaction_deny_does_not_fail():
    deny = {"Effect": "Deny", "NotAction": "bedrock:InvokeModel", "Resource": "*"}
    assert status(run(good_resources(iam_statements=[bedrock_allow(), deny])), "LZ-03") == "PASS"


@pytest.mark.parametrize(
    "operator",
    ["StringEqualsIfExists", "StringNotEquals", "StringNotEqualsIfExists", "StringLike", "ForAnyValue:StringEquals"],
)
def test_lz03_sourcevpce_wrong_operator_fails(operator):
    stmt = bedrock_allow(condition=False)
    stmt["Condition"] = {operator: {"aws:SourceVpce": VPCE}}
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "FAIL"


def test_lz03_sourcevpce_string_equals_passes():
    assert status(run(good_resources(iam_statements=[bedrock_allow()])), "LZ-03") == "PASS"


def test_lz03_sourcevpce_must_match_known_endpoint_id():
    resources = with_endpoint(good_resources(), id="vpce-0fffffffffffffff0")
    assert status(run(resources), "LZ-03") == "FAIL"


def test_lz03_sourcevpce_matching_known_endpoint_id_passes():
    resources = with_endpoint(good_resources(), id=VPCE)
    assert status(run(resources), "LZ-03") == "PASS"


def test_lz03_endpoint_id_unknown_any_vpce_value_passes():
    # id computed at apply (absent): the value cannot be compared, so StringEquals is enough.
    resources = with_endpoint(good_resources(), id=...)
    assert status(run(resources), "LZ-03") == "PASS"


ATTACH_TYPES = [
    ("aws_iam_role_policy_attachment", {"role": "r"}),
    ("aws_iam_policy_attachment", {"name": "a", "roles": ["r"]}),
    ("aws_iam_user_policy_attachment", {"user": "u"}),
    ("aws_iam_group_policy_attachment", {"group": "g"}),
]
BAD_ARNS = [
    "arn:aws:iam::aws:policy/AmazonBedrockFullAccess",
    "arn:aws:iam::aws:policy/AmazonBedrockReadOnly",
    "arn:aws:iam::aws:policy/AdministratorAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess",
]


@pytest.mark.parametrize("rtype,base", ATTACH_TYPES, ids=[t for t, _ in ATTACH_TYPES])
@pytest.mark.parametrize("arn", BAD_ARNS, ids=lambda a: a.rsplit("/", 1)[-1])
def test_lz03_broad_managed_policy_attachment_fails(rtype, base, arn):
    attach = res(rtype, "broad", dict(base, policy_arn=arn))
    assert status(run(good_resources() + [attach]), "LZ-03") == "FAIL"


@pytest.mark.parametrize("rtype,base", ATTACH_TYPES, ids=[t for t, _ in ATTACH_TYPES])
def test_lz03_harmless_attachment_passes(rtype, base):
    arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
    attach = res(rtype, "vpc", dict(base, policy_arn=arn))
    assert status(run(good_resources() + [attach]), "LZ-03") == "PASS"


def test_lz03_broad_attachment_fails_even_without_bedrock_allow():
    resources = replace(good_resources(), "aws_iam_role_policy", remove=True)
    resources.append(
        res(
            "aws_iam_role_policy_attachment",
            "x",
            {"role": "r", "policy_arn": "arn:aws:iam::aws:policy/AmazonBedrockFullAccess"},
        )
    )
    assert status(run(resources), "LZ-03") == "FAIL"


def test_lz03_attachment_in_data_mode_ignored():
    d = res(
        "aws_iam_role_policy_attachment",
        "x",
        {"policy_arn": "arn:aws:iam::aws:policy/AdministratorAccess"},
        mode="data",
    )
    assert status(run(good_resources() + [d]), "LZ-03") == "PASS"


def test_lz03_deny_star_still_ignored():
    assert status(run(good_resources(iam_statements=[bedrock_allow(), DENY_STAR])), "LZ-03") == "PASS"


# ---------------------------------------------------------------- 4. LZ-04


@pytest.mark.parametrize(
    "model_id",
    [
        profile_arn("global.example.anthropic-claude-model-v1:0"),
        "arn:aws:bedrock:eu-west-1::foundation-model/example.anthropic-claude-model-v1:0",
        "arn:aws:bedrock:us-east-1::foundation-model/example.anthropic-claude-model-v1:0",
        profile_arn("us.example.anthropic-claude-model-v1:0"),
    ],
    ids=["global-profile-arn", "eu-west-1-arn", "us-east-1-arn", "us-profile-arn"],
)
def test_lz04_model_id_arn_fails(model_id):
    assert_only(run(good_resources(model_id=model_id)), "LZ-04", "FAIL")


def test_lz04_model_id_arn_in_approved_region_passes():
    assert status(run(good_resources(model_id=GOOD_MODEL_ARN)), "LZ-04") == "PASS"


def test_lz04_global_anywhere_fails():
    assert status(run(good_resources(model_id="example.global.anthropic-model-v1:0")), "LZ-04") == "FAIL"


APP_PROFILE = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/abc123def456"


def test_lz04_application_inference_profile_in_iam_is_unverified():
    resources = good_resources(iam_statements=[bedrock_allow(resource=[APP_PROFILE])])
    assert status(run(resources), "LZ-04") == "UNVERIFIED"


def test_lz04_application_inference_profile_model_id_is_unverified():
    assert status(run(good_resources(model_id=APP_PROFILE)), "LZ-04") == "UNVERIFIED"


EU_ARN = profile_arn("eu.example.anthropic-claude-model-v1:0")
EU_REGIONS = ["eu-west-1", "eu-west-2", "eu-west-3"]


def _eu_resources():
    return good_resources(
        iam_statements=[bedrock_allow(resource=[EU_ARN])], model_id="eu.example.anthropic-claude-model-v1:0"
    )


def test_lz04_eu_profile_without_declared_destinations_fails():
    # EU-wide approved regions are no longer enough on their own.
    c = copy.deepcopy(validate.load_controls())
    c["approved_regions"] = EU_REGIONS
    c.pop("eu_profile_destinations", None)
    assert status(run(_eu_resources(), c), "LZ-04") == "FAIL"


def test_lz04_eu_profile_with_empty_destinations_fails():
    assert (
        status(run(_eu_resources(), controls_with(approved_regions=EU_REGIONS, eu_profile_destinations=[])), "LZ-04")
        == "FAIL"
    )


def test_lz04_eu_profile_with_declared_approved_destinations_passes():
    c = controls_with(approved_regions=EU_REGIONS, eu_profile_destinations=EU_REGIONS)
    assert status(run(_eu_resources(), c), "LZ-04") == "PASS"


def test_lz04_eu_profile_with_destination_outside_approved_fails():
    c = controls_with(approved_regions=["eu-west-2"], eu_profile_destinations=["eu-west-2", "eu-central-1"])
    assert status(run(_eu_resources(), c), "LZ-04") == "FAIL"


def test_lz04_eu_profile_default_controls_fails():
    assert status(run(_eu_resources()), "LZ-04") == "FAIL"


# ---------------------------------------------------------------- 5. LZ-05 / LZ-08


@pytest.mark.parametrize("key", [None, ""], ids=["null", "empty"])
def test_lz05_aws_managed_kms_key_fails(key):
    resources = replace(good_resources(), "aws_s3_bucket_server_side_encryption_configuration", sse(key=key))
    assert_only(run(resources), "LZ-05", "FAIL")


def test_lz05_kms_key_absent_is_unverified():
    resources = replace(good_resources(), "aws_s3_bucket_server_side_encryption_configuration", remove=True)
    resources.append(res("aws_s3_bucket_server_side_encryption_configuration", "audit", sse(key_present=False)))
    assert_only(run(resources), "LZ-05", "UNVERIFIED")


def test_lz05_customer_managed_key_passes():
    assert status(run(good_resources()), "LZ-05") == "PASS"


def _two_buckets():
    return replace(good_resources(), "aws_s3_bucket", remove=True) + [
        res("aws_s3_bucket", "a", {"bucket": "bucket-a"}),
        res("aws_s3_bucket", "b", {"bucket": "bucket-b"}),
    ]


def _without(resources, *rtypes):
    return [r for r in resources if r["type"] not in rtypes]


SSE_T = "aws_s3_bucket_server_side_encryption_configuration"
PAB_T = "aws_s3_bucket_public_access_block"


def test_lz05_per_bucket_two_configs_for_one_bucket_fails():
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a1", sse(bucket="bucket-a")),
        res(SSE_T, "a2", sse(bucket="bucket-a")),
        res(PAB_T, "a", pab(bucket="bucket-a")),
        res(PAB_T, "b", pab(bucket="bucket-b")),
    ]
    assert_only(run(resources), "LZ-05", "FAIL")


def test_lz08_per_bucket_two_blocks_for_one_bucket_fails():
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a", sse(bucket="bucket-a")),
        res(SSE_T, "b", sse(bucket="bucket-b")),
        res(PAB_T, "a1", pab(bucket="bucket-a")),
        res(PAB_T, "a2", pab(bucket="bucket-a")),
    ]
    assert_only(run(resources), "LZ-08", "FAIL")


def test_lz05_lz08_per_bucket_matched_passes():
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a", sse(bucket="bucket-a")),
        res(SSE_T, "b", sse(bucket="bucket-b")),
        res(PAB_T, "a", pab(bucket="bucket-a")),
        res(PAB_T, "b", pab(bucket="bucket-b")),
    ]
    results = run(resources)
    assert status(results, "LZ-05") == "PASS"
    assert status(results, "LZ-08") == "PASS"


def test_lz05_per_bucket_one_bucket_unencrypted_fails():
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a", sse(bucket="bucket-a")),
        res(SSE_T, "b", sse("AES256", key_present=False, bucket="bucket-b")),
        res(PAB_T, "a", pab(bucket="bucket-a")),
        res(PAB_T, "b", pab(bucket="bucket-b")),
    ]
    assert_only(run(resources), "LZ-05", "FAIL")


def test_lz05_lz08_fall_back_to_counts_when_bucket_unknown():
    # Config bucket values computed (absent): count matching applies, and counts are equal.
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a", sse(bucket=None)),
        res(SSE_T, "b", sse(bucket=None)),
        res(PAB_T, "a", pab(bucket=None)),
        res(PAB_T, "b", pab(bucket=None)),
    ]
    results = run(resources)
    assert status(results, "LZ-05") == "PASS"
    assert status(results, "LZ-08") == "PASS"


def test_lz05_lz08_fall_back_to_counts_fails_when_short():
    resources = _without(_two_buckets(), SSE_T, PAB_T) + [
        res(SSE_T, "a", sse(bucket=None)),
        res(PAB_T, "a", pab(bucket=None)),
    ]
    results = run(resources)
    assert status(results, "LZ-05") == "FAIL"
    assert status(results, "LZ-08") == "FAIL"


# ---------------------------------------------------------------- 6. LZ-06


def test_lz06_logging_disabled_fails():
    assert_only(run(replace(good_resources(), "aws_cloudtrail", {"enable_logging": False})), "LZ-06", "FAIL")


def test_lz06_logging_enabled_passes():
    assert status(run(replace(good_resources(), "aws_cloudtrail", {"enable_logging": True})), "LZ-06") == "PASS"


# ---------------------------------------------------------------- 7. CLI --fail-on-unverified


@pytest.fixture
def unverified_plan_path(tmp_path):
    resources = replace(good_resources(), "aws_iam_role_policy", remove=True)
    resources.append(res("aws_iam_role_policy", "computed", {"name": "computed"}))
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(plan(resources)))
    statuses = {r.control_id: r.status for r in validate.evaluate(plan(resources))}
    assert "UNVERIFIED" in statuses.values() and "FAIL" not in statuses.values(), statuses
    return p


def test_cli_unverified_exit_0_by_default(unverified_plan_path):
    assert validate.main([str(unverified_plan_path)]) == 0


def test_cli_fail_on_unverified_exit_1(unverified_plan_path):
    assert validate.main([str(unverified_plan_path), "--fail-on-unverified"]) == 1


def test_cli_fail_on_unverified_good_plan_exit_0():
    assert validate.main([str(PLAN_GOOD), "--fail-on-unverified"]) == 0


def test_cli_fail_on_unverified_with_json(unverified_plan_path, capsys):
    assert validate.main([str(unverified_plan_path), "--json", "--fail-on-unverified"]) == 1
    assert len(json.loads(capsys.readouterr().out)) == 8
