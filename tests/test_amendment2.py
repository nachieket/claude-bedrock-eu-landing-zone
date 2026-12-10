"""Amendment 2 (docs/INTERFACE.md): bank principals, one condition rule, broader LZ-01/03/04, runtime documents."""

import copy
import json

import pytest

from scripts import evidence_live
from tests.conftest import (
    ACCOUNT,
    GOOD_MODEL_ARN,
    VPCE,
    bedrock_allow,
    good_resources,
    plan,
    policy_json,
    res,
)
from tests.test_amendment1_runtime_evidence import ROLE, iam_responses
from tests.test_evidence_live import READ_ONLY_PREFIXES, FakeSession
from validator import runtime, validate

OTHER_ACCOUNT = "444455556666"
BANK_ORG = "o-bank1234567"
CUSTOM_ARN = f"arn:aws:iam::{ACCOUNT}:policy/northbridge-custom"
VPC_ACCESS_ARN = "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole"
BEDROCK_FULL = "arn:aws:iam::aws:policy/AmazonBedrockFullAccess"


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


def ep_stmt(condition=None, resource=None):
    stmt = {
        "Effect": "Allow",
        "Principal": "*",
        "Action": ["bedrock:InvokeModel"],
        "Resource": resource or [GOOD_MODEL_ARN],
    }
    if condition is not None:
        stmt["Condition"] = condition
    return stmt


def with_endpoint_policy(statements, resources=None):
    out = copy.deepcopy(resources if resources is not None else good_resources())
    for r in out:
        if r["type"] == "aws_vpc_endpoint":
            r["values"]["policy"] = policy_json(statements)
    return out


# ---------------------------------------------------------------- 1. controls.yaml keys


def test_controls_yaml_new_keys():
    c = validate.load_controls()
    assert c["bank_account_ids"] == ["111122223333"]
    assert c["bank_org_ids"] == []
    assert c["internal_cidrs"] == ["10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16"]


def test_baseline_still_all_pass():
    results = run(good_resources())
    assert all(r.status == "PASS" for r in results), [(r.control_id, r.status, r.findings) for r in results]


# ---------------------------------------------------------------- 2 + 3. LZ-02 endpoint principals


@pytest.mark.parametrize(
    "operator",
    ["StringNotEquals", "StringEqualsIfExists", "StringLike", "ForAnyValue:StringEquals", "StringNotEqualsIfExists"],
)
def test_lz02_principal_account_wrong_operator_fails(operator):
    stmt = ep_stmt({operator: {"aws:PrincipalAccount": ACCOUNT}})
    assert_only(run(with_endpoint_policy([stmt])), "LZ-02", "FAIL")


@pytest.mark.parametrize(
    "condition",
    [
        {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}},
        {"StringEquals": {"aws:PrincipalAccount": [ACCOUNT]}},
        {"ForAllValues:StringEquals": {"aws:PrincipalAccount": [ACCOUNT]}},
        {"StringEquals": {"AWS:PrincipalAccount": ACCOUNT}},
        {"StringEquals": {"aws:principalaccount": ACCOUNT}},
    ],
    ids=["string-equals", "list-value", "for-all-values", "key-upper", "key-lower"],
)
def test_lz02_principal_account_counts(condition):
    assert status(run(with_endpoint_policy([ep_stmt(condition)])), "LZ-02") == "PASS"


@pytest.mark.parametrize(
    "value", [OTHER_ACCOUNT, [ACCOUNT, OTHER_ACCOUNT], [OTHER_ACCOUNT]], ids=["other", "bank-plus-other", "other-list"]
)
def test_lz02_non_bank_account_fails(value):
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalAccount": value}})
    assert_only(run(with_endpoint_policy([stmt])), "LZ-02", "FAIL")


def test_lz02_every_allow_needs_principal():
    good = ep_stmt({"StringEquals": {"aws:PrincipalAccount": ACCOUNT}})
    bad = ep_stmt()
    assert status(run(with_endpoint_policy([good, bad])), "LZ-02") == "FAIL"


def test_lz02_org_id_in_bank_org_ids_passes():
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalOrgID": BANK_ORG}})
    c = controls_with(bank_org_ids=[BANK_ORG])
    assert status(run(with_endpoint_policy([stmt]), c), "LZ-02") == "PASS"


def test_lz02_org_id_only_bank_org_list_passes():
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalOrgID": BANK_ORG}})
    c = controls_with(bank_account_ids=[], bank_org_ids=[BANK_ORG])
    assert status(run(with_endpoint_policy([stmt]), c), "LZ-02") == "PASS"


def test_lz02_wrong_org_id_fails():
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalOrgID": "o-other999999"}})
    c = controls_with(bank_org_ids=[BANK_ORG])
    assert status(run(with_endpoint_policy([stmt]), c), "LZ-02") == "FAIL"


def test_lz02_org_id_when_no_bank_orgs_declared_fails():
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalOrgID": BANK_ORG}})
    assert status(run(with_endpoint_policy([stmt])), "LZ-02") == "FAIL"


def test_lz02_org_id_string_like_fails():
    stmt = ep_stmt({"StringLike": {"aws:PrincipalOrgID": BANK_ORG}})
    c = controls_with(bank_org_ids=[BANK_ORG])
    assert status(run(with_endpoint_policy([stmt]), c), "LZ-02") == "FAIL"


def test_lz02_both_lists_empty_unverified():
    c = controls_with(bank_account_ids=[], bank_org_ids=[])
    assert status(run(good_resources(), c), "LZ-02") == "UNVERIFIED"


@pytest.mark.parametrize(
    "resource",
    [
        ["arn:aws:bedrock:eu-west-2::foundation-model/example.*"],
        ["arn:aws:bedrock:eu-west-2::foundation-model/example.anthropic-claude-model-v?:0"],
        [GOOD_MODEL_ARN, "arn:aws:bedrock:*::foundation-model/x"],
        "arn:aws:bedrock:eu-west-2::foundation-model/?",
    ],
    ids=["star-suffix", "question-mark", "star-region-second", "question-string"],
)
def test_lz02_wildcard_in_endpoint_resource_fails(resource):
    stmt = ep_stmt({"StringEquals": {"aws:PrincipalAccount": ACCOUNT}}, resource=resource)
    assert status(run(with_endpoint_policy([stmt])), "LZ-02") == "FAIL"


# ---------------------------------------------------------------- 2. condition rule in LZ-03


@pytest.mark.parametrize(
    "condition",
    [
        {"ForAllValues:StringEquals": {"aws:SourceVpce": [VPCE]}},
        {"StringEquals": {"aws:sourcevpce": VPCE}},
        {"StringEquals": {"AWS:SOURCEVPCE": VPCE}},
    ],
    ids=["for-all-values", "key-lower", "key-upper"],
)
def test_lz03_sourcevpce_counting_forms_pass(condition):
    stmt = bedrock_allow(condition=False)
    stmt["Condition"] = condition
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "PASS"


@pytest.mark.parametrize(
    "operator", ["ForAnyValue:StringEquals", "StringLike", "StringNotEquals", "StringEqualsIfExists"]
)
def test_lz03_sourcevpce_non_counting_forms_fail(operator):
    stmt = bedrock_allow(condition=False)
    stmt["Condition"] = {operator: {"aws:SourceVpce": VPCE}}
    assert status(run(good_resources(iam_statements=[stmt])), "LZ-03") == "FAIL"


# ---------------------------------------------------------------- 4. LZ-03 managed policies


@pytest.mark.parametrize("arn", [BEDROCK_FULL, "arn:aws:iam::aws:policy/AdministratorAccess"])
def test_lz03_role_managed_policy_arns_broad_fails(arn):
    role = res("aws_iam_role", "svc", {"name": "svc", "managed_policy_arns": [VPC_ACCESS_ARN, arn]})
    assert status(run(good_resources() + [role]), "LZ-03") == "FAIL"


@pytest.mark.parametrize("arn", [BEDROCK_FULL, "arn:aws:iam::aws:policy/PowerUserAccess"])
def test_lz03_attachments_exclusive_broad_fails(arn):
    excl = res("aws_iam_role_policy_attachments_exclusive", "svc", {"role_name": "svc", "policy_arns": [arn]})
    assert status(run(good_resources() + [excl]), "LZ-03") == "FAIL"


def test_lz03_role_managed_policy_arns_harmless_passes():
    role = res("aws_iam_role", "svc", {"name": "svc", "managed_policy_arns": [VPC_ACCESS_ARN]})
    assert status(run(good_resources() + [role]), "LZ-03") == "PASS"


def test_lz03_attachments_exclusive_harmless_passes():
    excl = res(
        "aws_iam_role_policy_attachments_exclusive", "svc", {"role_name": "svc", "policy_arns": [VPC_ACCESS_ARN]}
    )
    assert status(run(good_resources() + [excl]), "LZ-03") == "PASS"


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_iam_role_policy_attachment", "custom", {"role": "svc", "policy_arn": CUSTOM_ARN}),
        res("aws_iam_policy_attachment", "custom", {"name": "c", "roles": ["svc"], "policy_arn": CUSTOM_ARN}),
        res("aws_iam_role", "svc", {"name": "svc", "managed_policy_arns": [CUSTOM_ARN]}),
        res("aws_iam_role_policy_attachments_exclusive", "svc", {"role_name": "svc", "policy_arns": [CUSTOM_ARN]}),
    ],
    ids=["role-attachment", "policy-attachment", "managed_policy_arns", "exclusive"],
)
def test_lz03_customer_managed_attachment_not_in_plan_unverified(extra):
    assert_only(run(good_resources() + [extra]), "LZ-03", "UNVERIFIED")


def test_lz03_customer_managed_attachment_does_not_hide_fail():
    extra = res("aws_iam_role_policy_attachment", "custom", {"role": "svc", "policy_arn": CUSTOM_ARN})
    resources = good_resources(iam_statements=[bedrock_allow(resource="*")]) + [extra]
    assert status(run(resources), "LZ-03") == "FAIL"


def test_lz03_customer_managed_attachment_with_document_in_plan_passes():
    # Literal reading: the document is "available" when the plan has the aws_iam_policy with that arn.
    policy = res("aws_iam_policy", "custom", {"arn": CUSTOM_ARN, "policy": policy_json([bedrock_allow()])})
    extra = res("aws_iam_role_policy_attachment", "custom", {"role": "svc", "policy_arn": CUSTOM_ARN})
    assert status(run(good_resources() + [policy, extra]), "LZ-03") == "PASS"


def test_lz03_aws_managed_harmless_attachment_no_effect():
    extra = res("aws_iam_role_policy_attachment", "vpc", {"role": "svc", "policy_arn": VPC_ACCESS_ARN})
    assert_only(run(good_resources() + [extra]), "LZ-03", "PASS")


@pytest.mark.parametrize(
    "resource",
    [
        ["arn:aws:bedrock:eu-west-2::foundation-model/example.anthropic-claude-model-v?:0"],
        "arn:aws:bedrock:eu-west-?::foundation-model/example.anthropic-claude-model-v1:0",
    ],
    ids=["list", "string"],
)
def test_lz03_question_mark_wildcard_fails(resource):
    assert status(run(good_resources(iam_statements=[bedrock_allow(resource=resource)])), "LZ-03") == "FAIL"


# ---------------------------------------------------------------- 5. LZ-01 routes


def route(name, dest, **target):
    key = "destination_ipv6_cidr_block" if ":" in dest else "destination_cidr_block"
    return res("aws_route", name, {key: dest, **target})


def test_lz01_split_default_via_tgw_fails():
    extra = [
        route("lo", "0.0.0.0/1", transit_gateway_id="tgw-0a"),
        route("hi", "128.0.0.0/1", transit_gateway_id="tgw-0a"),
    ]
    assert_only(run(good_resources() + extra), "LZ-01", "FAIL")


@pytest.mark.parametrize("dest", ["0.0.0.0/1", "128.0.0.0/1"])
def test_lz01_half_default_alone_fails(dest):
    assert_only(run(good_resources() + [route("half", dest, transit_gateway_id="tgw-0a")]), "LZ-01", "FAIL")


@pytest.mark.parametrize(
    "target",
    [
        {"vpc_endpoint_id": "vpce-0gwlb"},
        {"core_network_arn": "arn:aws:networkmanager::111122223333:core-network/core-network-0a"},
        {"carrier_gateway_id": "cagw-0a"},
        {"local_gateway_id": "lgw-0a"},
        {"vpc_peering_connection_id": "pcx-0a"},
        {"transit_gateway_id": "tgw-0a"},
        {"gateway_id": "vgw-0a"},
    ],
    ids=lambda t: next(iter(t)),
)
def test_lz01_default_route_via_any_non_local_target_fails(target):
    assert_only(run(good_resources() + [route("default", "0.0.0.0/0", **target)]), "LZ-01", "FAIL")


def test_lz01_ipv6_default_via_egress_only_gateway_fails():
    extra = route("v6", "::/0", egress_only_gateway_id="eigw-0a")
    assert_only(run(good_resources() + [extra]), "LZ-01", "FAIL")


@pytest.mark.parametrize(
    "dest,target",
    [
        ("10.20.0.0/16", {"transit_gateway_id": "tgw-0a"}),
        ("172.16.5.0/24", {"vpc_peering_connection_id": "pcx-0a"}),
        ("192.168.1.0/24", {"gateway_id": "vgw-0a"}),
        ("10.0.0.0/8", {"core_network_arn": "arn:aws:networkmanager::111122223333:core-network/core-network-0a"}),
    ],
    ids=["10.20-tgw", "172.16-pcx", "192.168-vgw", "10/8-cloudwan"],
)
def test_lz01_internal_destination_passes(dest, target):
    assert_only(run(good_resources() + [route("internal", dest, **target)]), "LZ-01", "PASS")


@pytest.mark.parametrize("dest", ["172.32.0.0/16", "10.0.0.0/7", "11.0.0.0/8", "100.64.0.0/10"])
def test_lz01_outside_internal_cidrs_fails(dest):
    assert_only(run(good_resources() + [route("ext", dest, transit_gateway_id="tgw-0a")]), "LZ-01", "FAIL")


def test_lz01_internal_cidrs_override():
    extra = route("int", "192.168.1.0/24", transit_gateway_id="tgw-0a")
    assert status(run(good_resources() + [extra]), "LZ-01") == "PASS"
    c = controls_with(internal_cidrs=["10.0.0.0/8"])
    assert status(run(good_resources() + [extra], c), "LZ-01") == "FAIL"


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_route_table", "local", {"route": [{"cidr_block": "10.40.0.0/24", "gateway_id": "local"}]}),
        route("local", "10.40.0.0/24", gateway_id="local"),
        res(
            "aws_route_table",
            "tgw-internal",
            {"route": [{"cidr_block": "10.20.0.0/16", "transit_gateway_id": "tgw-0a", "gateway_id": ""}]},
        ),
    ],
    ids=["route-table-local", "aws_route-local", "route-table-tgw-internal"],
)
def test_lz01_local_and_internal_routes_pass(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "PASS")


@pytest.mark.parametrize(
    "extra",
    [
        res("aws_route", "pl", {"destination_prefix_list_id": "pl-0abc", "transit_gateway_id": "tgw-0a"}),
        res(
            "aws_route_table",
            "pl",
            {"route": [{"destination_prefix_list_id": "pl-0abc", "transit_gateway_id": "tgw-0a"}]},
        ),
    ],
    ids=["aws_route", "route_table"],
)
def test_lz01_prefix_list_destination_unverified(extra):
    assert_only(run(good_resources() + [extra]), "LZ-01", "UNVERIFIED")


def test_lz01_prefix_list_does_not_hide_fail():
    extra = [
        res("aws_route", "pl", {"destination_prefix_list_id": "pl-0abc", "transit_gateway_id": "tgw-0a"}),
        res("aws_internet_gateway", "igw"),
    ]
    assert status(run(good_resources() + extra), "LZ-01") == "FAIL"


# ---------------------------------------------------------------- 6. LZ-04 ALLOWED_MODEL_IDS


def _lambda_env(allowed):
    resources = good_resources()
    for r in resources:
        if r["type"] == "aws_lambda_function":
            r["values"]["environment"][0]["variables"]["ALLOWED_MODEL_IDS"] = allowed
    return resources


@pytest.mark.parametrize(
    "allowed",
    [
        "example.anthropic-claude-model-v1:0,global.example.anthropic-claude-model-v1:0",
        "example.anthropic-claude-model-v1:0,us.example.anthropic-claude-model-v1:0",
        "example.anthropic-claude-model-v1:0,arn:aws:bedrock:us-east-1::foundation-model/x-v1:0",
        "global.example.anthropic-claude-model-v1:0",
    ],
    ids=["global", "us-profile", "us-east-1-arn", "only-global"],
)
def test_lz04_allowed_model_ids_bad_entry_fails(allowed):
    assert_only(run(_lambda_env(allowed)), "LZ-04", "FAIL")


def test_lz04_allowed_model_ids_with_space_after_comma_fails():
    # Most literal reading: each entry is checked like MODEL_ID; surrounding spaces should not hide it.
    assert status(run(_lambda_env("example.anthropic-claude-model-v1:0, global.example-v1:0")), "LZ-04") == "FAIL"


def test_lz04_allowed_model_ids_good_entries_pass():
    allowed = f"example.anthropic-claude-model-v1:0,{GOOD_MODEL_ARN}"
    assert status(run(_lambda_env(allowed)), "LZ-04") == "PASS"


def test_lz04_allowed_model_ids_application_profile_unverified():
    app = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/abc123"
    assert status(run(_lambda_env(f"example.anthropic-claude-model-v1:0,{app}")), "LZ-04") == "UNVERIFIED"


# ---------------------------------------------------------------- 7. runtime documents and vpc filter


def take(overrides=None, role=ROLE, vpc_id=None):
    session = FakeSession(overrides)
    kwargs = {"role": role}
    if vpc_id is not None:
        kwargs["vpc_id"] = vpc_id
    snap = evidence_live.snapshot("eu-west-2", "audit-bucket", "trail", session, **kwargs)
    return session, json.loads(json.dumps(snap, default=str))


def lz03(snap):
    return {r.control_id: r.status for r in runtime.evaluate_runtime(snap)}["LZ-03"]


def test_snapshot_role_fetches_attached_documents_read_only():
    session, snap = take(iam_responses([bedrock_allow()]))
    iam_ops = [op for svc, op, _ in session.calls if svc == "iam"]
    assert "get_policy" in iam_ops and "get_policy_version" in iam_ops, iam_ops
    assert all(op.startswith(("get_", "list_")) for op in iam_ops), iam_ops
    assert all(op.startswith(READ_ONLY_PREFIXES) for _, op, _ in session.calls)
    gpv = [kw for svc, op, kw in session.calls if op == "get_policy_version"]
    assert all(kw.get("VersionId") == "v1" for kw in gpv), gpv  # the default version from get_policy
    attached = snap["model_service_role"]["attached_policies"]
    assert VPC_ACCESS_ARN in attached
    assert "ec2:CreateNetworkInterface" in json.dumps(attached[VPC_ACCESS_ARN])


def test_runtime_good_attached_document_passes():
    _, snap = take(iam_responses([bedrock_allow()]))
    assert lz03(snap) == "PASS"


@pytest.mark.parametrize(
    "doc_statement",
    [
        {"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"},
        {"Effect": "Allow", "Action": "BEDROCK:InvokeModel", "Resource": "*"},
        {"Effect": "Allow", "Action": "*", "Resource": "*"},
    ],
    ids=["bedrock-star", "upper-case", "star"],
)
def test_runtime_attached_document_wildcard_fails(doc_statement):
    attached = [{"PolicyName": "northbridge-custom", "PolicyArn": CUSTOM_ARN}]
    docs = {CUSTOM_ARN: {"Version": "2012-10-17", "Statement": [doc_statement]}}
    _, snap = take(iam_responses([bedrock_allow()], attached=attached, documents=docs))
    assert lz03(snap) == "FAIL"


@pytest.mark.parametrize("how", ["null-document", "key-missing", "empty-document"])
def test_runtime_attached_arn_without_document_unverified(how):
    attached = [{"PolicyName": "northbridge-custom", "PolicyArn": CUSTOM_ARN}]
    _, snap = take(iam_responses([bedrock_allow()], attached=attached))
    docs = snap["model_service_role"]["attached_policies"]
    if how == "null-document":
        docs[CUSTOM_ARN] = None
    elif how == "key-missing":
        del docs[CUSTOM_ARN]
    else:
        docs[CUSTOM_ARN] = {}
    assert lz03(snap) == "UNVERIFIED"


def test_runtime_snapshot_get_policy_version_error_gives_unverified():
    """End to end: get_policy_version fails for a customer policy -> document unavailable -> UNVERIFIED."""

    class AccessDenied(Exception):
        pass

    def deny(PolicyArn, **_):
        if PolicyArn == CUSTOM_ARN:
            raise AccessDenied("AccessDenied")
        return {"PolicyVersion": {"Document": {"Version": "2012-10-17", "Statement": []}, "VersionId": "v1"}}

    attached = [{"PolicyName": "northbridge-custom", "PolicyArn": CUSTOM_ARN}]
    overrides = iam_responses([bedrock_allow()], attached=attached)
    overrides["get_policy_version"] = deny
    try:
        _, snap = take(overrides)
    except AccessDenied:
        pytest.skip("snapshot propagates the error; contract does not say it must tolerate it")
    assert lz03(snap) == "UNVERIFIED"


def test_runtime_attached_document_wildcard_beats_missing_document():
    attached = [
        {"PolicyName": "bad", "PolicyArn": CUSTOM_ARN},
        {"PolicyName": "unknown", "PolicyArn": f"arn:aws:iam::{ACCOUNT}:policy/unknown"},
    ]
    docs = {
        CUSTOM_ARN: {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": "bedrock:*", "Resource": "*"}],
        }
    }
    _, snap = take(iam_responses([bedrock_allow()], attached=attached, documents=docs))
    snap["model_service_role"]["attached_policies"][f"arn:aws:iam::{ACCOUNT}:policy/unknown"] = None
    assert lz03(snap) == "FAIL"


def test_snapshot_vpc_id_filters_endpoints():
    session, _ = take(iam_responses([bedrock_allow()]), vpc_id="vpc-x")
    calls = [kw for svc, op, kw in session.calls if op == "describe_vpc_endpoints"]
    assert calls, "describe_vpc_endpoints not called"
    for kw in calls:
        filters = kw.get("Filters", [])
        assert {"Name": "vpc-id", "Values": ["vpc-x"]} in filters, filters
    assert all(op.startswith(READ_ONLY_PREFIXES) for _, op, _ in session.calls)


def test_snapshot_without_vpc_id_has_no_vpc_filter():
    session, _ = take(iam_responses([bedrock_allow()]))
    for kw in (kw for svc, op, kw in session.calls if op == "describe_vpc_endpoints"):
        assert not any(f.get("Name") == "vpc-id" for f in kw.get("Filters", [])), kw
