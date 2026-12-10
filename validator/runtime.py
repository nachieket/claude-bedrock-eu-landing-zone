"""Evaluate controls LZ-01..LZ-08 against a runtime snapshot from scripts/evidence_live.py.

The snapshot is mapped into the same resource shape the plan validator uses, so the same
checks run on deployed state. Anything the snapshot doesn't capture is reported as
UNVERIFIED rather than passed. This closes the gap where a first plan leaves LZ-03
UNVERIFIED because the endpoint ID is only known after apply.
"""

from __future__ import annotations

import json
from typing import Any

from .validate import CHECKS, Resource, Result, load_controls


def _policy_text(doc: Any) -> str:
    return doc if isinstance(doc, str) else json.dumps(doc or {})


def snapshot_to_resources(snap: dict[str, Any]) -> list[Resource]:
    region = snap.get("region", "")
    rs: list[Resource] = []
    for i, e in enumerate(snap.get("bedrock_runtime_endpoints") or []):
        values: dict[str, Any] = {
            "id": e.get("id"),
            "service_name": f"com.amazonaws.{region}.bedrock-runtime",
            "vpc_endpoint_type": e.get("type"),
            "private_dns_enabled": e.get("private_dns"),
            "policy": _policy_text(e.get("policy")) if e.get("policy") else None,
        }
        rs.append(Resource(f"runtime.vpc_endpoint[{i}]", "aws_vpc_endpoint", values))

    logging = snap.get("invocation_logging")
    if logging:
        s3 = logging.get("s3Config") or {}
        cw = logging.get("cloudWatchConfig") or {}
        lc: dict[str, Any] = {
            "s3_config": [{"bucket_name": s3.get("bucketName")}] if s3.get("bucketName") else [],
            "cloudwatch_config": [{"log_group_name": cw.get("logGroupName")}] if cw.get("logGroupName") else [],
        }
        rs.append(
            Resource(
                "runtime.invocation_logging",
                "aws_bedrock_model_invocation_logging_configuration",
                {"logging_config": [lc]},
            )
        )

    for i, t in enumerate(snap.get("trail") or []):
        rs.append(
            Resource(
                f"runtime.trail[{i}]",
                "aws_cloudtrail",
                {"enable_log_file_validation": t.get("log_file_validation"), "enable_logging": t.get("logging")},
            )
        )

    bucket = snap.get("log_bucket") or {}
    name = bucket.get("name") or "log-bucket"
    if bucket:
        rs.append(Resource("runtime.log_bucket", "aws_s3_bucket", {"bucket": name}))
        pab = bucket.get("public_access_block") or {}
        rs.append(
            Resource(
                "runtime.log_bucket.public_access_block",
                "aws_s3_bucket_public_access_block",
                {
                    "bucket": name,
                    "block_public_acls": pab.get("BlockPublicAcls"),
                    "block_public_policy": pab.get("BlockPublicPolicy"),
                    "ignore_public_acls": pab.get("IgnorePublicAcls"),
                    "restrict_public_buckets": pab.get("RestrictPublicBuckets"),
                },
            )
        )
        for j, rule in enumerate((bucket.get("encryption") or {}).get("Rules") or []):
            default = rule.get("ApplyServerSideEncryptionByDefault") or {}
            rs.append(
                Resource(
                    f"runtime.log_bucket.encryption[{j}]",
                    "aws_s3_bucket_server_side_encryption_configuration",
                    {
                        "bucket": name,
                        "rule": [
                            {
                                "apply_server_side_encryption_by_default": [
                                    {
                                        "sse_algorithm": default.get("SSEAlgorithm"),
                                        "kms_master_key_id": default.get("KMSMasterKeyID"),
                                    }
                                ]
                            }
                        ],
                    },
                )
            )
        for key_id, enabled in (bucket.get("kms_rotation") or {}).items():
            rs.append(Resource(f"runtime.kms_key[{key_id}]", "aws_kms_key", {"enable_key_rotation": enabled}))

    role = snap.get("model_service_role") or {}
    for pname, doc in (role.get("inline_policies") or {}).items():
        rs.append(Resource(f"runtime.role_policy[{pname}]", "aws_iam_role_policy", {"policy": _policy_text(doc)}))
    documents = role.get("attached_policies") or {}
    for arn in role.get("attached_policy_arns") or []:
        rs.append(Resource(f"runtime.role_attachment[{arn}]", "aws_iam_role_policy_attachment", {"policy_arn": arn}))
        doc = documents.get(arn)
        # A null, empty or statement-less document was not really read: leave it unavailable.
        if isinstance(doc, str) and doc.strip():
            try:
                doc = json.loads(doc)
            except ValueError:
                doc = None
        if isinstance(doc, dict) and doc.get("Statement"):
            rs.append(
                Resource(
                    f"runtime.attached_policy[{arn}]",
                    "aws_iam_policy",
                    {"arn": arn, "policy": _policy_text(documents[arn])},
                )
            )
    for arn, profile in (snap.get("inference_profiles") or {}).items():
        if isinstance(profile, dict):
            models = [{"model_arn": m} for m in profile.get("models") or []]
            rs.append(
                Resource(
                    f"runtime.inference_profile[{arn}]",
                    "aws_bedrock_inference_profile",
                    {"arn": arn, "models": models},
                )
            )
    return rs


def evaluate_runtime(snap: dict[str, Any], controls: dict[str, Any] | None = None) -> list[Result]:
    controls = controls or load_controls()
    resources = snapshot_to_resources(snap)
    not_captured = {"LZ-01": "Network routes and Lambda placement are not captured in the runtime snapshot"}
    if not snap.get("model_service_role"):
        not_captured["LZ-03"] = "Model service role policies were not captured (run evidence_live.py with --role)"
    # A section that is absent from the snapshot was not captured: never let it pass by default.
    # (A section that is present but empty, e.g. invocation_logging = None, is a real finding.)
    if "bedrock_runtime_endpoints" not in snap:
        not_captured["LZ-02"] = "bedrock-runtime endpoints were not captured"
    if "bedrock_runtime_endpoints" not in snap or not snap.get("model_service_role"):
        # Model references live in both places; seeing only one could miss a global.* ARN.
        not_captured["LZ-04"] = "Endpoint policies and role policies must both be captured to judge regions"
    if not snap.get("log_bucket"):
        not_captured["LZ-05"] = "Log bucket encryption and keys were not captured"
        not_captured["LZ-08"] = "Log bucket public access settings were not captured"
    if "trail" not in snap:
        not_captured["LZ-06"] = "CloudTrail status was not captured"
    if "invocation_logging" not in snap:
        not_captured["LZ-07"] = "Bedrock invocation logging configuration was not captured"
    results = []
    for cid, fn in CHECKS.items():
        meta = controls["controls"][cid]
        if cid in not_captured:
            status, findings, checked = "UNVERIFIED", [not_captured[cid]], []
        else:
            status, findings, checked = fn(resources, controls)
        results.append(Result(cid, meta["title"], status, findings, checked, list(meta.get("relevant_to", []))))
    return results
