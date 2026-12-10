"""Read-only runtime snapshot of the deployed landing zone, for the evidence pack.

Run during the apply window with credentials for the demo account:

    uv run python scripts/evidence_live.py --region eu-west-2 --bucket <log bucket> \
        --trail northbridge-ai-trail --role northbridge-ai-model-service \\
        --out evidence/runtime.json --sanitise

Only Describe/Get/List calls are made. --sanitise replaces the account ID with AWS's
documentation example (111122223333) so the file can be committed.
"""

from __future__ import annotations

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

EXAMPLE_ACCOUNT = "111122223333"


def role_policies(iam: Any, role: str) -> dict[str, Any]:
    inline = {
        name: iam.get_role_policy(RoleName=role, PolicyName=name)["PolicyDocument"]
        for name in iam.list_role_policies(RoleName=role)["PolicyNames"]
    }
    attached = [p["PolicyArn"] for p in iam.list_attached_role_policies(RoleName=role)["AttachedPolicies"]]
    documents: dict[str, Any] = {}
    for arn in attached:
        try:
            version = iam.get_policy(PolicyArn=arn)["Policy"]["DefaultVersionId"]
            documents[arn] = iam.get_policy_version(PolicyArn=arn, VersionId=version)["PolicyVersion"]["Document"]
        except Exception:  # e.g. AccessDenied on one policy: record it as unread (UNVERIFIED), keep going
            documents[arn] = None
    return {
        "role_name": role,
        "inline_policies": inline,
        "attached_policy_arns": attached,
        "attached_policies": documents,
    }


_APP_PROFILE = "application-inference-profile/"


def _resources(doc: Any) -> list[str]:
    if not isinstance(doc, dict):
        return []
    out: list[str] = []
    statements = doc.get("Statement")
    for st in statements if isinstance(statements, list) else [statements]:
        if isinstance(st, dict):
            res = st.get("Resource")
            out += [str(r) for r in (res if isinstance(res, list) else [res]) if r]
    return out


def referenced_application_profiles(data: dict[str, Any]) -> list[str]:
    """Application inference profile ARNs named in the role or endpoint policies."""
    docs: list[Any] = []
    role = data.get("model_service_role") or {}
    docs += list((role.get("inline_policies") or {}).values())
    docs += [d for d in (role.get("attached_policies") or {}).values() if isinstance(d, dict)]
    docs += [e.get("policy") for e in data.get("bedrock_runtime_endpoints") or []]
    return sorted({r for d in docs for r in _resources(d) if _APP_PROFILE in r})


def describe_profiles(bedrock: Any, arns: list[str]) -> dict[str, Any]:
    profiles: dict[str, Any] = {}
    for arn in arns:
        try:
            p = bedrock.get_inference_profile(inferenceProfileIdentifier=arn)
            profiles[arn] = {"type": p.get("type"), "models": [m["modelArn"] for m in p.get("models", [])]}
        except Exception:  # unreadable: recorded as None, so LZ-04 stays UNVERIFIED for it
            profiles[arn] = None
    return profiles


def snapshot(
    region: str,
    bucket: str,
    trail: str,
    session: Any = None,
    role: str | None = None,
    vpc_id: str | None = None,
) -> dict[str, Any]:
    import boto3

    s = session or boto3.Session(region_name=region)
    ec2, s3, ct, kms = s.client("ec2"), s.client("s3"), s.client("cloudtrail"), s.client("kms")
    bedrock = s.client("bedrock")

    filters = [{"Name": "service-name", "Values": [f"com.amazonaws.{region}.bedrock-runtime"]}]
    if vpc_id:
        filters.append({"Name": "vpc-id", "Values": [vpc_id]})
    endpoints = ec2.describe_vpc_endpoints(Filters=filters)["VpcEndpoints"]
    encryption = s3.get_bucket_encryption(Bucket=bucket)["ServerSideEncryptionConfiguration"]
    key_ids = [
        r["ApplyServerSideEncryptionByDefault"].get("KMSMasterKeyID")
        for r in encryption["Rules"]
        if r.get("ApplyServerSideEncryptionByDefault", {}).get("KMSMasterKeyID")
    ]
    trails = ct.describe_trails(trailNameList=[trail])["trailList"]
    data: dict[str, Any] = {
        "captured_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "account_id": s.client("sts").get_caller_identity()["Account"],
        "region": region,
        "bedrock_runtime_endpoints": [
            {
                "id": e["VpcEndpointId"],
                "type": e["VpcEndpointType"],
                "private_dns": e.get("PrivateDnsEnabled"),
                "state": e.get("State"),
                "policy": json.loads(e.get("PolicyDocument") or "{}"),
            }
            for e in endpoints
        ],
        "invocation_logging": bedrock.get_model_invocation_logging_configuration().get("loggingConfig"),
        "trail": [
            {
                "name": t["Name"],
                "log_file_validation": t.get("LogFileValidationEnabled"),
                "multi_region": t.get("IsMultiRegionTrail"),
                "logging": ct.get_trail_status(Name=t["TrailARN"]).get("IsLogging"),
            }
            for t in trails
        ],
        "log_bucket": {
            "name": bucket,
            "public_access_block": s3.get_public_access_block(Bucket=bucket)["PublicAccessBlockConfiguration"],
            "encryption": encryption,
            "kms_rotation": {k: kms.get_key_rotation_status(KeyId=k).get("KeyRotationEnabled") for k in key_ids},
        },
    }
    if role:
        data["model_service_role"] = role_policies(s.client("iam"), role)
    data["inference_profiles"] = describe_profiles(bedrock, referenced_application_profiles(data))
    return data


def sanitise(data: Any, account_id: str) -> Any:
    text = json.dumps(data, default=str).replace(account_id, EXAMPLE_ACCOUNT)
    return json.loads(text)


def main() -> None:  # pragma: no cover - needs AWS credentials
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--region", default="eu-west-2")
    p.add_argument("--bucket", required=True)
    p.add_argument("--trail", default="northbridge-ai-trail")
    p.add_argument("--role", default="northbridge-ai-model-service", help="model service IAM role name")
    p.add_argument("--vpc-id", help="only evaluate endpoints in the workload VPC")
    p.add_argument("--out", type=Path, default=Path("evidence/runtime.json"))
    p.add_argument("--sanitise", action="store_true")
    a = p.parse_args()
    data = snapshot(a.region, a.bucket, a.trail, role=a.role, vpc_id=a.vpc_id)
    if a.sanitise:
        data = sanitise(data, data["account_id"])
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(data, indent=2, default=str) + "\n")
    print(f"Runtime snapshot written to {a.out}")


if __name__ == "__main__":  # pragma: no cover
    main()
