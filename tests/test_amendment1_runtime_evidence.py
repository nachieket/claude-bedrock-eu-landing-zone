"""Amendment 1 items 8-9: synthetic fixture marker, runtime evaluation, role capture, evidence runtime results."""

import json

import pytest

from scripts import evidence_live
from tests.conftest import ACCOUNT, CONTROL_IDS, GOOD_MODEL_ARN, PLAN_BROKEN, PLAN_GOOD, VPCE, bedrock_allow
from tests.test_evidence_live import READ_ONLY_PREFIXES, FakeSession
from validator import evidence

ROLE = "northbridge-ai-model-service"

ENDPOINT_POLICY = json.dumps(
    {
        "Version": "2012-10-17",
        "Statement": [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["bedrock:InvokeModel"],
                "Resource": [GOOD_MODEL_ARN],
                "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}},
            }
        ],
    }
)


VPC_ACCESS_DOC = {
    "Version": "2012-10-17",
    "Statement": [
        {
            "Effect": "Allow",
            "Action": ["ec2:CreateNetworkInterface", "ec2:DescribeNetworkInterfaces", "ec2:DeleteNetworkInterface"],
            "Resource": "*",
        }
    ],
}


def iam_responses(statements, attached=None, documents=None):
    attached = attached or [
        {
            "PolicyName": "AWSLambdaVPCAccessExecutionRole",
            "PolicyArn": "arn:aws:iam::aws:policy/service-role/AWSLambdaVPCAccessExecutionRole",
        }
    ]
    return {
        "list_role_policies": {"PolicyNames": ["invoke"], "IsTruncated": False},
        "get_role_policy": {
            "RoleName": ROLE,
            "PolicyName": "invoke",
            "PolicyDocument": {"Version": "2012-10-17", "Statement": statements},
        },
        "list_attached_role_policies": {"AttachedPolicies": attached, "IsTruncated": False},
        # Amendment 2 item 7: default-version documents of attached policies.
        "get_policy": lambda PolicyArn, **_: {
            "Policy": {"Arn": PolicyArn, "PolicyName": PolicyArn.rsplit("/", 1)[-1], "DefaultVersionId": "v1"}
        },
        "get_policy_version": lambda PolicyArn, VersionId="v1", **_: {
            "PolicyVersion": {
                "Document": (documents or {}).get(PolicyArn, VPC_ACCESS_DOC),
                "VersionId": VersionId,
                "IsDefaultVersion": True,
            }
        },
        "describe_vpc_endpoints": {
            "VpcEndpoints": [
                {
                    "VpcEndpointId": VPCE,
                    "ServiceName": "com.amazonaws.eu-west-2.bedrock-runtime",
                    "VpcEndpointType": "Interface",
                    "PrivateDnsEnabled": True,
                    "State": "available",
                    "PolicyDocument": ENDPOINT_POLICY,
                }
            ]
        },
    }


def take(overrides=None, role=ROLE):
    session = FakeSession(overrides)
    snap = evidence_live.snapshot("eu-west-2", "audit-bucket", "trail", session, role=role)
    return session, json.loads(json.dumps(snap, default=str))


def statuses(results):
    return {r.control_id: r.status for r in results}


@pytest.fixture
def runtime_mod():
    from validator import runtime

    return runtime


# ---------------------------------------------------------------- 8. synthetic fixtures


@pytest.mark.parametrize("path", [PLAN_GOOD, PLAN_BROKEN])
def test_fixtures_marked_synthetic(path):
    assert json.loads(path.read_text()).get("northbridge_fixture") == "synthetic"


@pytest.mark.parametrize("path", [PLAN_GOOD, PLAN_BROKEN])
def test_markdown_says_synthetic_fixture_near_top(path):
    md = evidence.to_markdown(evidence.build(path))
    head = "\n".join(md.splitlines()[:10])
    assert "Synthetic fixture" in head, head


def test_markdown_no_synthetic_banner_for_real_plan(tmp_path):
    data = json.loads(PLAN_GOOD.read_text())
    data.pop("northbridge_fixture", None)
    p = tmp_path / "plan.json"
    p.write_text(json.dumps(data))
    assert "Synthetic fixture" not in evidence.to_markdown(evidence.build(p))


# ---------------------------------------------------------------- 9a. snapshot role capture


def test_snapshot_role_calls_only_read_iam_methods():
    session, snap = take(iam_responses([bedrock_allow()]))
    iam_ops = [op for svc, op, _ in session.calls if svc == "iam"]
    assert iam_ops, "no IAM calls made with role given"
    assert all(op.startswith(("list_", "get_")) for op in iam_ops), iam_ops
    called = set(iam_ops) | {kw.get("op") for svc, op, kw in session.calls if svc == "iam" and op == "get_paginator"}
    assert {"list_role_policies", "get_role_policy", "list_attached_role_policies"} <= called, called
    for svc, op, kw in session.calls:
        # Role-scoped calls carry RoleName; get_policy/get_policy_version (Amendment 2) take PolicyArn.
        if svc == "iam" and op in {"list_role_policies", "get_role_policy", "list_attached_role_policies"}:
            assert kw.get("RoleName") == ROLE, (op, kw)
    all_ops = [op for _, op, _ in session.calls]
    assert all(op.startswith(READ_ONLY_PREFIXES) for op in all_ops), all_ops
    assert "model_service_role" in snap


def test_snapshot_role_content_captured():
    _, snap = take(iam_responses([bedrock_allow()]))
    text = json.dumps(snap["model_service_role"])
    assert "AWSLambdaVPCAccessExecutionRole" in text
    assert "aws:SourceVpce" in text


def test_snapshot_without_role_makes_no_iam_calls():
    session, snap = take(role=None)
    assert not [c for c in session.calls if c[0] == "iam"]
    assert not snap.get("model_service_role")


def test_snapshot_role_is_keyword_with_session_positional():
    session = FakeSession(iam_responses([bedrock_allow()]))
    snap = evidence_live.snapshot("eu-west-2", "audit-bucket", "trail", session, ROLE)
    assert "model_service_role" in snap


# ---------------------------------------------------------------- 9b. evaluate_runtime


def test_evaluate_runtime_empty_snapshot_all_unverified(runtime_mod):
    """Nothing captured, so no control may claim PASS or FAIL (CLAUDE.md: never a false PASS)."""
    results = runtime_mod.evaluate_runtime({})
    assert [r.control_id for r in results] == CONTROL_IDS
    assert set(statuses(results).values()) == {"UNVERIFIED"}, statuses(results)


def test_evaluate_runtime_eight_results_from_real_snapshot(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    results = runtime_mod.evaluate_runtime(snap)
    assert [r.control_id for r in results] == CONTROL_IDS
    for r in results:
        assert r.status in {"PASS", "FAIL", "UNVERIFIED"}
        assert isinstance(r.findings, list)


def test_evaluate_runtime_no_role_lz03_unverified(runtime_mod):
    _, snap = take(role=None)
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-03"] == "UNVERIFIED"


def test_evaluate_runtime_good_role_lz03_pass(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-03"] == "PASS"


@pytest.mark.parametrize(
    "statements",
    [
        [bedrock_allow(resource="*")],
        [bedrock_allow(action="bedrock:*", resource="*")],
        [bedrock_allow(condition=False)],
    ],
    ids=["resource-star", "bedrock-star", "no-vpce"],
)
def test_evaluate_runtime_wildcard_role_policy_lz03_fail(runtime_mod, statements):
    _, snap = take(iam_responses(statements))
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-03"] == "FAIL"


def test_evaluate_runtime_bedrock_full_access_attached_lz03_fail(runtime_mod):
    attached = [
        {"PolicyName": "AmazonBedrockFullAccess", "PolicyArn": "arn:aws:iam::aws:policy/AmazonBedrockFullAccess"}
    ]
    _, snap = take(iam_responses([bedrock_allow()], attached=attached))
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-03"] == "FAIL"


def test_evaluate_runtime_trail_validation_off_lz06_fail(runtime_mod):
    trail = {
        "Name": "trail",
        "TrailARN": f"arn:aws:cloudtrail:eu-west-2:{ACCOUNT}:trail/trail",
        "LogFileValidationEnabled": False,
        "IsMultiRegionTrail": True,
        "S3BucketName": "audit-bucket",
    }
    overrides = iam_responses([bedrock_allow()])
    overrides.update({"describe_trails": {"trailList": [trail]}, "get_trail": {"Trail": trail}})
    _, snap = take(overrides)
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-06"] == "FAIL"


def test_evaluate_runtime_trail_validation_on_lz06_pass(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-06"] == "PASS"


# ---------------------------------------------------------------- 9c. evidence runtime section


@pytest.fixture
def runtime_file(tmp_path):
    _, snap = take(iam_responses([bedrock_allow()]))
    snap["log_bucket"] = dict(snap.get("log_bucket") or {}, long_marker="Z" * 5000 + "END-OF-LONG-VALUE")
    p = tmp_path / "runtime.json"
    p.write_text(json.dumps(snap))
    return p, snap


def test_evidence_runtime_has_results(runtime_file):
    path, _ = runtime_file
    rt = evidence.build(PLAN_GOOD, path)["runtime"]
    assert [r["control_id"] for r in rt["results"]] == CONTROL_IDS
    assert all(isinstance(r, dict) and r["status"] in {"PASS", "FAIL", "UNVERIFIED"} for r in rt["results"])


def test_evidence_markdown_includes_runtime_results_and_full_snapshot(runtime_file):
    path, _ = runtime_file
    md = evidence.to_markdown(evidence.build(PLAN_GOOD, path))
    for cid in CONTROL_IDS:
        assert md.count(cid) >= 2, f"{cid} appears fewer than twice (design-time + runtime)"
    assert "Z" * 5000 + "END-OF-LONG-VALUE" in md, "snapshot truncated in markdown"
    assert "compliant" not in md.lower()


# ---------------------------------------------------------------- 9d. absent vs null sections (item 9 mapping)


def test_evaluate_runtime_invocation_logging_null_is_fail(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    snap["invocation_logging"] = None
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-07"] == "FAIL"


def test_evaluate_runtime_invocation_logging_absent_is_unverified(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    del snap["invocation_logging"]
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-07"] == "UNVERIFIED"


def test_evaluate_runtime_invocation_logging_captured_passes(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-07"] == "PASS"


@pytest.mark.parametrize(
    "section,controls",
    [
        ("bedrock_runtime_endpoints", ["LZ-02"]),
        ("model_service_role", ["LZ-03"]),
        ("log_bucket", ["LZ-05", "LZ-08"]),
        ("trail", ["LZ-06"]),
        ("invocation_logging", ["LZ-07"]),
    ],
)
def test_evaluate_runtime_absent_section_unverified(runtime_mod, section, controls):
    _, snap = take(iam_responses([bedrock_allow()]))
    snap.pop(section, None)
    got = statuses(runtime_mod.evaluate_runtime(snap))
    assert all(got[c] == "UNVERIFIED" for c in controls), got
    assert got["LZ-01"] == "UNVERIFIED"


def test_evaluate_runtime_lz04_both_sections_absent_unverified(runtime_mod):
    _, snap = take(iam_responses([bedrock_allow()]))
    snap.pop("bedrock_runtime_endpoints")
    snap.pop("model_service_role")
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-04"] == "UNVERIFIED"


@pytest.mark.parametrize("section", ["bedrock_runtime_endpoints", "model_service_role"])
def test_evaluate_runtime_lz04_one_section_absent_unverified(runtime_mod, section):
    """Stricter reading of "LZ-04 both of those": a PASS needs both sections captured."""
    _, snap = take(iam_responses([bedrock_allow()]))
    snap.pop(section)
    assert statuses(runtime_mod.evaluate_runtime(snap))["LZ-04"] == "UNVERIFIED"
