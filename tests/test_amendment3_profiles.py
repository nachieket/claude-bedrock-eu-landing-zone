"""Amendment 3 (docs/INTERFACE.md): application inference profiles resolved from the runtime snapshot.

Black-box against the contract. No network: snapshot() runs against tests.test_evidence_live.FakeSession.
"""

import copy
import json

import pytest
from botocore.exceptions import ClientError

from scripts import evidence_live
from tests.conftest import ACCOUNT, GOOD_MODEL_ARN, VPCE, bedrock_allow, good_resources, plan, res
from tests.test_amendment1_runtime_evidence import ROLE, iam_responses
from tests.test_evidence_live import READ_ONLY_PREFIXES, FakeSession
from validator import validate

APP_OK = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/londonok01"
APP_UNREADABLE = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/denied0002"
APP_IRELAND = f"arn:aws:bedrock:eu-west-1:{ACCOUNT}:application-inference-profile/ireland003"

FM_LONDON = GOOD_MODEL_ARN
FM_LONDON_2 = "arn:aws:bedrock:eu-west-2::foundation-model/example.anthropic-claude-other-v2:0"
FM_IRELAND = "arn:aws:bedrock:eu-west-1::foundation-model/example.anthropic-claude-model-v1:0"
FM_US = "arn:aws:bedrock:us-east-1::foundation-model/example.anthropic-claude-model-v1:0"
FM_REGIONLESS = "arn:aws:bedrock:::foundation-model/example.anthropic-claude-model-v1:0"
GLOBAL_PROFILE = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:inference-profile/global.example.anthropic-claude-model-v1:0"
EU_PROFILE = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:inference-profile/eu.example.anthropic-claude-model-v1:0"
US_PROFILE = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:inference-profile/us.example.anthropic-claude-model-v1:0"

PROFILE_MODELS = {APP_OK: [FM_LONDON, FM_LONDON_2]}


def _doc(statements):
    return {"Version": "2012-10-17", "Statement": statements}


def _endpoint_policy(resources):
    return _doc(
        [
            {
                "Effect": "Allow",
                "Principal": "*",
                "Action": ["bedrock:InvokeModel"],
                "Resource": resources,
                "Condition": {"StringEquals": {"aws:PrincipalAccount": ACCOUNT}},
            }
        ]
    )


def get_inference_profile(inferenceProfileIdentifier=None, **_):  # noqa: N803 - boto3 parameter name
    """Fake bedrock.get_inference_profile: readable for PROFILE_MODELS keys, AccessDenied otherwise."""
    arn = inferenceProfileIdentifier
    if arn in PROFILE_MODELS:
        return {
            "inferenceProfileName": arn.rsplit("/", 1)[-1],
            "inferenceProfileArn": arn,
            "inferenceProfileId": arn.rsplit("/", 1)[-1],
            "status": "ACTIVE",
            "type": "APPLICATION",
            "models": [{"modelArn": m} for m in PROFILE_MODELS[arn]],
        }
    raise ClientError({"Error": {"Code": "AccessDeniedException", "Message": "denied"}}, "GetInferenceProfile")


def overrides(role_resources, endpoint_resources):
    o = iam_responses([bedrock_allow(resource=role_resources)])
    o["describe_vpc_endpoints"]["VpcEndpoints"][0]["PolicyDocument"] = json.dumps(_endpoint_policy(endpoint_resources))
    o["get_inference_profile"] = get_inference_profile
    return o


def take(role_resources=None, endpoint_resources=None, role=ROLE):
    session = FakeSession(
        overrides(role_resources or [FM_LONDON], endpoint_resources or [FM_LONDON]),
    )
    snap = evidence_live.snapshot("eu-west-2", "audit-bucket", "trail", session, role=role)
    return session, json.loads(json.dumps(snap, default=str))


def statuses(results):
    return {r.control_id: r.status for r in results}


def runtime_lz04(snap, controls=None):
    from validator import runtime

    results = runtime.evaluate_runtime(snap, controls) if controls else runtime.evaluate_runtime(snap)
    got = statuses(results)
    findings = [r.findings for r in results if r.control_id == "LZ-04"]
    return got, findings


def app_snapshot(app=APP_OK, models=None, *, readable=True):
    """A snapshot whose role and endpoint policies reference `app`; inference_profiles set by hand."""
    _, snap = take([app], [app])
    snap["inference_profiles"] = {
        app: (
            {"type": "APPLICATION", "models": list(models if models is not None else [FM_LONDON])} if readable else None
        )
    }
    return snap


# ---------------------------------------------------------------- 1. referenced_application_profiles


def test_referenced_profiles_from_inline_attached_and_endpoint():
    a_inline = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/inline01"
    a_attached = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/attached01"
    a_endpoint = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/endpoint01"
    data = {
        "model_service_role": {
            "inline_policies": {
                "invoke": _doc(
                    [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [a_inline, FM_LONDON]}]
                )
            },
            "attached_policy_arns": ["arn:aws:iam::111122223333:policy/custom"],
            "attached_policies": {
                "arn:aws:iam::111122223333:policy/custom": _doc(
                    [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": a_attached}]
                )
            },
        },
        "bedrock_runtime_endpoints": [{"id": VPCE, "policy": _endpoint_policy([a_endpoint, GLOBAL_PROFILE])}],
    }
    assert evidence_live.referenced_application_profiles(data) == sorted([a_inline, a_attached, a_endpoint])


def test_referenced_profiles_ignores_foundation_models_and_system_profiles():
    data = {
        "model_service_role": {
            "inline_policies": {
                "p": _doc(
                    [
                        {
                            "Effect": "Allow",
                            "Action": "bedrock:InvokeModel",
                            "Resource": [FM_LONDON, FM_US, EU_PROFILE, GLOBAL_PROFILE, US_PROFILE, FM_REGIONLESS],
                        }
                    ]
                )
            }
        },
        "bedrock_runtime_endpoints": [{"policy": _endpoint_policy([FM_LONDON, EU_PROFILE])}],
    }
    assert evidence_live.referenced_application_profiles(data) == []


def test_referenced_profiles_deduplicated_and_sorted():
    b = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/bbbb"
    a = f"arn:aws:bedrock:eu-west-2:{ACCOUNT}:application-inference-profile/aaaa"
    stmt = {"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": [b, a, b]}
    data = {
        "model_service_role": {
            "inline_policies": {"one": _doc([stmt]), "two": _doc([stmt])},
            "attached_policies": {"arn:aws:iam::111122223333:policy/x": _doc([stmt])},
        },
        "bedrock_runtime_endpoints": [{"policy": _endpoint_policy([a])}, {"policy": _endpoint_policy([b])}],
    }
    assert evidence_live.referenced_application_profiles(data) == [a, b]


def test_referenced_profiles_single_statement_and_string_resource():
    data = {
        "model_service_role": {
            "inline_policies": {
                "p": {"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "x", "Resource": APP_OK}}
            }
        }
    }
    assert evidence_live.referenced_application_profiles(data) == [APP_OK]


@pytest.mark.parametrize(
    "data",
    [
        {},
        {"model_service_role": None},
        {"model_service_role": {}},
        {"model_service_role": {"inline_policies": {}, "attached_policies": {}}},
        {"bedrock_runtime_endpoints": []},
        {"bedrock_runtime_endpoints": [{"id": VPCE, "policy": {}}]},
        {"bedrock_runtime_endpoints": [{"id": VPCE}]},
        {"model_service_role": {"attached_policies": {"arn:aws:iam::aws:policy/X": None}}},
    ],
    ids=[
        "empty",
        "role-none",
        "role-empty",
        "role-empty-sections",
        "no-endpoints",
        "endpoint-empty-policy",
        "endpoint-no-policy",
        "attached-none",
    ],
)
def test_referenced_profiles_tolerates_missing_sections(data):
    assert evidence_live.referenced_application_profiles(data) == []


def test_referenced_profiles_ignores_non_dict_attached_documents():
    """Contract: only attached_policies values that are dicts are inspected; None/str must not crash."""
    data = {
        "model_service_role": {
            "attached_policies": {
                "arn:aws:iam::111122223333:policy/none": None,
                "arn:aws:iam::111122223333:policy/str": json.dumps(
                    _doc([{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": APP_IRELAND}])
                ),
                "arn:aws:iam::111122223333:policy/dict": _doc(
                    [{"Effect": "Allow", "Action": "bedrock:InvokeModel", "Resource": APP_OK}]
                ),
            }
        }
    }
    assert evidence_live.referenced_application_profiles(data) == [APP_OK]


def test_referenced_profiles_is_pure():
    data = {"bedrock_runtime_endpoints": [{"policy": _endpoint_policy([APP_OK])}]}
    before = copy.deepcopy(data)
    evidence_live.referenced_application_profiles(data)
    assert data == before


# ---------------------------------------------------------------- 1b. snapshot() inference_profiles


def test_snapshot_inference_profiles_always_present_and_empty_without_app_profiles():
    session, snap = take()
    assert snap["inference_profiles"] == {}
    assert not [c for c in session.calls if c[1] == "get_inference_profile"]


def test_snapshot_inference_profiles_present_without_role():
    _, snap = take(role=None)
    assert snap["inference_profiles"] == {}


def test_snapshot_resolves_readable_and_marks_unreadable_none():
    session, snap = take([APP_OK], [APP_UNREADABLE])
    assert snap["inference_profiles"] == {
        APP_OK: {"type": "APPLICATION", "models": [FM_LONDON, FM_LONDON_2]},
        APP_UNREADABLE: None,
    }
    calls = [(svc, kw) for svc, op, kw in session.calls if op == "get_inference_profile"]
    assert {kw.get("inferenceProfileIdentifier") for _, kw in calls} == {APP_OK, APP_UNREADABLE}
    assert {svc for svc, _ in calls} == {"bedrock"}
    assert all(op.startswith(READ_ONLY_PREFIXES) for _, op, _ in session.calls)


def test_snapshot_endpoint_only_reference_resolved_without_role():
    _, snap = take(endpoint_resources=[APP_OK], role=None)
    assert snap["inference_profiles"] == {APP_OK: {"type": "APPLICATION", "models": [FM_LONDON, FM_LONDON_2]}}


# ---------------------------------------------------------------- 2. snapshot_to_resources


def test_snapshot_to_resources_emits_profile_resources():
    from validator import runtime

    snap = {
        "inference_profiles": {
            APP_OK: {"type": "APPLICATION", "models": [FM_LONDON, FM_LONDON_2]},
            APP_UNREADABLE: None,
        }
    }
    got = [r for r in runtime.snapshot_to_resources(snap) if r.type == "aws_bedrock_inference_profile"]
    assert len(got) == 1, got
    (r,) = got
    assert r.address == f"runtime.inference_profile[{APP_OK}]"
    assert r.values == {"arn": APP_OK, "models": [{"model_arn": FM_LONDON}, {"model_arn": FM_LONDON_2}]}
    assert not any(APP_UNREADABLE in x.address for x in runtime.snapshot_to_resources(snap))


def test_snapshot_to_resources_readable_profile_with_no_models():
    from validator import runtime

    snap = {"inference_profiles": {APP_OK: {"type": "APPLICATION", "models": []}}}
    got = [r for r in runtime.snapshot_to_resources(snap) if r.type == "aws_bedrock_inference_profile"]
    assert [(r.address, r.values) for r in got] == [
        (f"runtime.inference_profile[{APP_OK}]", {"arn": APP_OK, "models": []})
    ]


@pytest.mark.parametrize("profiles", [{}, None], ids=["empty", "null"])
def test_snapshot_to_resources_no_profiles(profiles):
    from validator import runtime

    rs = runtime.snapshot_to_resources({"inference_profiles": profiles})
    assert not [r for r in rs if r.type == "aws_bedrock_inference_profile"]
    assert not [r for r in runtime.snapshot_to_resources({}) if r.type == "aws_bedrock_inference_profile"]


# ---------------------------------------------------------------- 3. LZ-04 at runtime


def test_runtime_full_flow_resolved_london_profile_passes():
    """Snapshot via the fake session, then evaluate: everything the profile routes to is in eu-west-2."""
    _, snap = take([APP_OK], [APP_OK])
    got, findings = runtime_lz04(snap)
    assert got["LZ-02"] == "PASS" and got["LZ-03"] == "PASS", got
    assert got["LZ-04"] == "PASS", findings


def test_runtime_full_flow_unreadable_profile_unverified():
    _, snap = take([APP_UNREADABLE], [APP_UNREADABLE])
    got, findings = runtime_lz04(snap)
    assert got["LZ-04"] == "UNVERIFIED", findings


@pytest.mark.parametrize(
    "models",
    [[FM_LONDON], [FM_LONDON, FM_LONDON_2]],
    ids=["one-model", "two-models"],
)
def test_runtime_resolved_profile_in_approved_region_passes(models):
    got, findings = runtime_lz04(app_snapshot(models=models))
    assert got["LZ-04"] == "PASS", findings


@pytest.mark.parametrize(
    "models",
    [
        [FM_US],
        [FM_IRELAND],
        [FM_LONDON, FM_US],
        [GLOBAL_PROFILE],
        ["arn:aws:bedrock:eu-west-2::foundation-model/global.example.anthropic-claude-model-v1:0"],
        [US_PROFILE],
        [EU_PROFILE],  # eu.* not allowed: eu_profile_destinations is empty in the committed controls
        [FM_LONDON, FM_REGIONLESS],  # item 4: region-less ARN can be served from any Region
        [FM_REGIONLESS],
    ],
    ids=[
        "us-east-1",
        "eu-west-1-not-approved",
        "mixed-one-bad",
        "global-profile",
        "global-model-id",
        "us-profile",
        "eu-profile-not-allowed",
        "london-plus-regionless",
        "regionless-only",
    ],
)
def test_runtime_resolved_profile_bad_destination_fails(models):
    got, findings = runtime_lz04(app_snapshot(models=models))
    assert got["LZ-04"] == "FAIL", findings


def test_runtime_unresolved_none_entry_unverified():
    got, findings = runtime_lz04(app_snapshot(readable=False))
    assert got["LZ-04"] == "UNVERIFIED", findings


def test_runtime_inference_profiles_key_missing_unverified():
    snap = app_snapshot()
    del snap["inference_profiles"]
    got, findings = runtime_lz04(snap)
    assert got["LZ-04"] == "UNVERIFIED", findings


def test_runtime_profile_not_in_snapshot_map_unverified():
    snap = app_snapshot()
    snap["inference_profiles"] = {APP_UNREADABLE: {"type": "APPLICATION", "models": [FM_LONDON]}}
    got, findings = runtime_lz04(snap)
    assert got["LZ-04"] == "UNVERIFIED", findings


def test_runtime_resolved_with_empty_models_unverified():
    got, findings = runtime_lz04(app_snapshot(models=[]))
    assert got["LZ-04"] == "UNVERIFIED", findings


def test_runtime_one_resolved_one_unresolved_unverified():
    _, snap = take([APP_OK], [APP_UNREADABLE])
    assert snap["inference_profiles"][APP_UNREADABLE] is None
    got, findings = runtime_lz04(snap)
    assert got["LZ-04"] == "UNVERIFIED", findings


def test_runtime_bad_resolution_beats_unresolved():
    snap = app_snapshot(models=[FM_US])
    snap["inference_profiles"][APP_UNREADABLE] = None
    snap["model_service_role"]["inline_policies"]["extra"] = _doc([bedrock_allow(resource=[APP_UNREADABLE])])
    got, findings = runtime_lz04(snap)
    assert got["LZ-04"] == "FAIL", findings


@pytest.mark.parametrize("readable", [False, True], ids=["unresolved", "resolved-to-london"])
def test_runtime_profile_arn_outside_approved_region_fails(readable):
    got, findings = runtime_lz04(app_snapshot(app=APP_IRELAND, models=[FM_LONDON], readable=readable))
    assert got["LZ-04"] == "FAIL", findings


def test_runtime_eu_profile_allowed_when_destinations_approved():
    """eu.* rules apply to resolved models: allowed when eu_profile_destinations are all approved."""
    controls = copy.deepcopy(validate.load_controls())
    controls["approved_regions"] = ["eu-west-1", "eu-west-2", "eu-west-3"]
    controls["eu_profile_destinations"] = ["eu-west-1", "eu-west-2", "eu-west-3"]
    got, findings = runtime_lz04(app_snapshot(models=[EU_PROFILE]), controls)
    assert got["LZ-04"] == "PASS", findings


# ---------------------------------------------------------------- 4. plan path unchanged (+ item 4)


def _plan_lz04(resources):
    results = validate.evaluate(plan(resources))
    return {r.control_id: r.status for r in results}["LZ-04"], [r.findings for r in results if r.control_id == "LZ-04"]


def test_plan_app_profile_without_profile_resource_unverified():
    st, findings = _plan_lz04(good_resources(iam_statements=[bedrock_allow(resource=[APP_OK])]))
    assert st == "UNVERIFIED", findings


def test_plan_app_profile_with_non_matching_profile_resource_unverified():
    resources = good_resources(iam_statements=[bedrock_allow(resource=[APP_OK])])
    resources.append(
        res(
            "aws_bedrock_inference_profile",
            "other",
            {"arn": APP_UNREADABLE, "models": [{"model_arn": FM_LONDON}]},
        )
    )
    st, findings = _plan_lz04(resources)
    assert st == "UNVERIFIED", findings


def test_plan_app_profile_with_computed_arn_unverified():
    """In a real plan the profile's arn and models are computed at apply time, so absent."""
    resources = good_resources(iam_statements=[bedrock_allow(resource=[APP_OK])])
    resources.append(res("aws_bedrock_inference_profile", "london", {"name": "london"}))
    st, findings = _plan_lz04(resources)
    assert st == "UNVERIFIED", findings


def test_plan_app_profile_outside_approved_region_fails():
    st, findings = _plan_lz04(good_resources(iam_statements=[bedrock_allow(resource=[APP_IRELAND])]))
    assert st == "FAIL", findings


def test_plan_regionless_foundation_model_in_role_policy_fails():
    st, findings = _plan_lz04(good_resources(iam_statements=[bedrock_allow(resource=[FM_REGIONLESS])]))
    assert st == "FAIL", findings


def test_plan_regionless_model_id_arn_fails():
    st, findings = _plan_lz04(good_resources(model_id=FM_REGIONLESS))
    assert st == "FAIL", findings
