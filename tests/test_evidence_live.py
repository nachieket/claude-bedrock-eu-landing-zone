"""Runtime snapshot (scripts/evidence_live.py) with a fake boto3 session. No network."""

import json

import pytest

from scripts import evidence_live

REAL_ACCOUNT = "123456789012"
SAFE = "111122223333"
READ_ONLY_PREFIXES = ("describe_", "get_", "list_")

CANNED = {
    "get_caller_identity": {"Account": REAL_ACCOUNT, "Arn": f"arn:aws:iam::{REAL_ACCOUNT}:user/x", "UserId": "AIDAX"},
    "describe_vpc_endpoints": {
        "VpcEndpoints": [
            {
                "VpcEndpointId": "vpce-0123456789abcdef0",
                "ServiceName": "com.amazonaws.eu-west-2.bedrock-runtime",
                "VpcEndpointType": "Interface",
                "PrivateDnsEnabled": True,
                "State": "available",
                "OwnerId": REAL_ACCOUNT,
            }
        ]
    },
    "get_model_invocation_logging_configuration": {
        "loggingConfig": {
            "s3Config": {"bucketName": "audit-bucket", "keyPrefix": "bedrock"},
            "textDataDeliveryEnabled": False,
        }
    },
    "describe_trails": {
        "trailList": [
            {
                "Name": "trail",
                "TrailARN": f"arn:aws:cloudtrail:eu-west-2:{REAL_ACCOUNT}:trail/trail",
                "LogFileValidationEnabled": True,
                "IsMultiRegionTrail": True,
                "S3BucketName": "audit-bucket",
            }
        ]
    },
    "get_trail": {
        "Trail": {
            "Name": "trail",
            "TrailARN": f"arn:aws:cloudtrail:eu-west-2:{REAL_ACCOUNT}:trail/trail",
            "LogFileValidationEnabled": True,
            "IsMultiRegionTrail": True,
            "S3BucketName": "audit-bucket",
        }
    },
    "get_trail_status": {"IsLogging": True},
    "get_event_selectors": {"EventSelectors": [], "AdvancedEventSelectors": []},
    "get_bucket_encryption": {
        "ServerSideEncryptionConfiguration": {
            "Rules": [
                {
                    "ApplyServerSideEncryptionByDefault": {
                        "SSEAlgorithm": "aws:kms",
                        "KMSMasterKeyID": f"arn:aws:kms:eu-west-2:{REAL_ACCOUNT}:key/abcd",
                    },
                    "BucketKeyEnabled": True,
                }
            ]
        }
    },
    "get_public_access_block": {
        "PublicAccessBlockConfiguration": {
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        }
    },
    "get_bucket_versioning": {"Status": "Enabled"},
    "get_bucket_location": {"LocationConstraint": "eu-west-2"},
    "get_bucket_policy": {"Policy": "{}"},
    "get_bucket_ownership_controls": {"OwnershipControls": {"Rules": [{"ObjectOwnership": "BucketOwnerEnforced"}]}},
    "get_bucket_lifecycle_configuration": {"Rules": []},
    "describe_key": {"KeyMetadata": {"KeyId": "abcd", "Arn": f"arn:aws:kms:eu-west-2:{REAL_ACCOUNT}:key/abcd"}},
    "get_key_rotation_status": {"KeyRotationEnabled": True},
}


class _Exceptions:
    def __getattr__(self, name):
        return type(name, (Exception,), {})


class FakePaginator:
    def __init__(self, client, op):
        self.client, self.op = client, op

    def paginate(self, **kwargs):
        yield self.client._call(self.op, kwargs)


class FakeClient:
    def __init__(self, service, calls, responses):
        self.service = service
        self.calls = calls
        self.responses = responses
        self.exceptions = _Exceptions()

    def _call(self, op, kwargs):
        self.calls.append((self.service, op, kwargs))
        resp = self.responses.get(op, {})
        if callable(resp):
            resp = resp(**kwargs)
        return json.loads(json.dumps(resp))

    def get_paginator(self, op):
        self.calls.append((self.service, "get_paginator", {"op": op}))
        return FakePaginator(self, op)

    def __getattr__(self, op):
        if op.startswith("_"):
            raise AttributeError(op)

        def method(**kwargs):
            return self._call(op, kwargs)

        return method


class FakeSession:
    def __init__(self, overrides: dict | None = None):
        self.responses = {**CANNED, **(overrides or {})}
        self.calls: list = []
        self.clients: list = []
        self.region_name = "eu-west-2"

    def client(self, service, *args, **kwargs):
        self.clients.append(service)
        return FakeClient(service, self.calls, self.responses)


# ---------------------------------------------------------------- sanitise


def test_sanitise_nested():
    data = {
        "a": f"arn:aws:iam::{REAL_ACCOUNT}:role/x",
        "b": [REAL_ACCOUNT, {"c": f"prefix-{REAL_ACCOUNT}-suffix", "d": [[f"{REAL_ACCOUNT}{REAL_ACCOUNT}"]]}],
        "n": 5,
        "t": True,
        "z": None,
    }
    out = evidence_live.sanitise(data, REAL_ACCOUNT)
    assert REAL_ACCOUNT not in json.dumps(out)
    assert out["a"] == f"arn:aws:iam::{SAFE}:role/x"
    assert out["b"][0] == SAFE
    assert out["b"][1]["c"] == f"prefix-{SAFE}-suffix"
    assert out["b"][1]["d"][0][0] == SAFE + SAFE
    assert out["n"] == 5 and out["t"] is True and out["z"] is None


def test_sanitise_plain_string():
    assert evidence_live.sanitise(f"x{REAL_ACCOUNT}y", REAL_ACCOUNT) == f"x{SAFE}y"


def test_sanitise_dict_keys():
    # Most literal reading of "every occurrence": keys too.
    out = evidence_live.sanitise({REAL_ACCOUNT: "v"}, REAL_ACCOUNT)
    assert REAL_ACCOUNT not in json.dumps(out)


# ---------------------------------------------------------------- snapshot


@pytest.fixture
def snap():
    session = FakeSession()
    out = evidence_live.snapshot("eu-west-2", "audit-bucket", "trail", session)
    return session, out


def test_snapshot_read_only_calls(snap):
    session, _ = snap
    assert session.calls, "snapshot made no client calls"
    bad = [(svc, op) for svc, op, _ in session.calls if not op.startswith(READ_ONLY_PREFIXES)]
    assert not bad, f"non read-only calls: {bad}"


def test_snapshot_top_level_keys(snap):
    _, out = snap
    expected = {
        "captured_at",
        "account_id",
        "region",
        "bedrock_runtime_endpoints",
        "invocation_logging",
        "trail",
        "log_bucket",
    }
    assert expected <= set(out), expected - set(out)
    assert out["region"] == "eu-west-2"
    json.dumps(out, default=str)


def test_snapshot_uses_session_clients(snap):
    session, _ = snap
    assert session.clients, "snapshot must create clients via session.client(...)"
