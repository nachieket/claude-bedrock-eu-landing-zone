"""Check a Terraform plan (``terraform show -json``) against controls LZ-01 to LZ-08.

Each control returns PASS, FAIL or UNVERIFIED. UNVERIFIED means the plan does not
contain the value yet (Terraform computes it at apply time); the runtime snapshot from
``scripts/evidence_live.py`` covers those. Exit code 1 if any control FAILs.
"""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

Status = Literal["PASS", "FAIL", "UNVERIFIED"]
CONTROLS_PATH = Path(__file__).with_name("controls.yaml")
BEDROCK_ACTION_PREFIXES = ("bedrock:", "*")
PROFILE_GEOS_NEVER_ALLOWED = ("global.", "us.", "us-gov.", "apac.", "jp.", "au.", "ca.")


@dataclass
class Resource:
    address: str
    type: str
    values: dict[str, Any]


@dataclass
class Result:
    control_id: str
    title: str
    status: Status
    findings: list[str] = field(default_factory=list)
    checked: list[str] = field(default_factory=list)
    relevant_to: list[str] = field(default_factory=list)


def iter_resources(module: dict[str, Any]) -> Iterator[Resource]:
    for r in module.get("resources", []):
        if r.get("mode", "managed") == "managed":
            yield Resource(r["address"], r["type"], r.get("values") or {})
    for child in module.get("child_modules", []):
        yield from iter_resources(child)


def load_resources(plan: dict[str, Any]) -> list[Resource]:
    root = (plan.get("planned_values") or {}).get("root_module") or {}
    return list(iter_resources(root))


def of_type(resources: list[Resource], *types: str) -> list[Resource]:
    return [r for r in resources if r.type in types]


def _first(block: Any) -> dict[str, Any]:
    if isinstance(block, list):
        return block[0] if block else {}
    return block or {}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


# ---------------------------------------------------------------------------- checks
def lz01(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    findings: list[str] = []
    for r in of_type(rs, "aws_internet_gateway", "aws_egress_only_internet_gateway", "aws_nat_gateway", "aws_eip"):
        findings.append(f"{r.address}: {r.type} gives the workload a path to the internet")
    for r in of_type(rs, "aws_subnet"):
        if r.values.get("map_public_ip_on_launch") is True:
            findings.append(f"{r.address}: map_public_ip_on_launch is true")
    for r in of_type(rs, "aws_instance", "aws_launch_template"):
        interfaces = _as_list(r.values.get("network_interfaces"))
        if r.values.get("associate_public_ip_address") is True or any(
            str(i.get("associate_public_ip_address")).lower() == "true" for i in interfaces if isinstance(i, dict)
        ):
            findings.append(f"{r.address}: associates a public IP")
    for r in of_type(rs, "aws_route"):
        if str(r.values.get("gateway_id") or "").startswith("igw-") or r.values.get("nat_gateway_id"):
            findings.append(f"{r.address}: route to an internet or NAT gateway")
    for r in of_type(rs, "aws_route_table"):
        for route in _as_list(r.values.get("route")):
            if str(route.get("gateway_id") or "").startswith("igw-") or route.get("nat_gateway_id"):
                findings.append(f"{r.address}: inline route to an internet or NAT gateway")
    checked = [r.address for r in of_type(rs, "aws_vpc", "aws_subnet", "aws_route_table", "aws_route")]
    return ("FAIL" if findings else "PASS"), findings, checked


def lz02(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    eps = [
        r for r in of_type(rs, "aws_vpc_endpoint") if str(r.values.get("service_name", "")).endswith(".bedrock-runtime")
    ]
    if not eps:
        return "FAIL", ["No bedrock-runtime VPC endpoint in the plan"], []
    findings = []
    for r in eps:
        if r.values.get("vpc_endpoint_type") != "Interface":
            findings.append(f"{r.address}: endpoint type is not Interface")
        if r.values.get("private_dns_enabled") is not True:
            findings.append(f"{r.address}: private DNS is not enabled, so SDK calls would bypass the endpoint")
    return ("FAIL" if findings else "PASS"), findings, [r.address for r in eps]


def _policy_documents(rs: list[Resource]) -> Iterator[tuple[str, dict[str, Any] | None]]:
    for r in of_type(rs, "aws_iam_role_policy", "aws_iam_policy"):
        raw = r.values.get("policy")
        yield r.address, (json.loads(raw) if isinstance(raw, str) else None)
    for r in of_type(rs, "aws_iam_role"):
        for inline in _as_list(r.values.get("inline_policy")):
            raw = inline.get("policy") if isinstance(inline, dict) else None
            if raw:
                yield f"{r.address} (inline)", json.loads(raw)


def _bedrock_allows(doc: dict[str, Any]) -> list[dict[str, Any]]:
    out = []
    for st in _as_list(doc.get("Statement")):
        if st.get("Effect") != "Allow":
            continue
        actions = [str(a) for a in _as_list(st.get("Action"))]
        if any(a.startswith(BEDROCK_ACTION_PREFIXES) for a in actions):
            out.append(st)
    return out


def lz03(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    findings: list[str] = []
    unknown: list[str] = []
    checked: list[str] = []
    found_allow = False
    for address, doc in _policy_documents(rs):
        if doc is None:
            unknown.append(f"{address}: policy is computed at apply time; check the runtime snapshot")
            continue
        for st in _bedrock_allows(doc):
            found_allow = True
            checked.append(address)
            sid = st.get("Sid", "(no Sid)")
            resources = [str(x) for x in _as_list(st.get("Resource"))]
            if not resources or any("*" in x or not x.strip() for x in resources):
                findings.append(f"{address} {sid}: Bedrock Allow uses a wildcard or empty resource")
            conditions = json.dumps(st.get("Condition") or {})
            if "aws:SourceVpce" not in conditions:
                findings.append(
                    f"{address} {sid}: Bedrock Allow does not require the private endpoint (aws:SourceVpce)"
                )
    if findings:
        return "FAIL", findings + unknown, checked
    if unknown or not found_allow:
        return "UNVERIFIED", unknown or ["No Bedrock Allow statement found in the plan"], checked
    return "PASS", [], checked


def _arn_region(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 and parts[0] == "arn" else None


def lz04(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    approved = set(cfg.get("approved_regions") or [])
    eu_profiles_ok = len(approved) > 1 and all(r.startswith("eu-") for r in approved)
    findings: list[str] = []
    checked: list[str] = []
    arns: list[tuple[str, str]] = []

    for address, doc in _policy_documents(rs):
        for st in _bedrock_allows(doc or {}):
            arns += [(address, str(x)) for x in _as_list(st.get("Resource"))]
    for r in of_type(rs, "aws_vpc_endpoint"):
        raw = r.values.get("policy")
        if isinstance(raw, str) and raw:
            for st in _as_list(json.loads(raw).get("Statement")):
                arns += [(r.address, str(x)) for x in _as_list(st.get("Resource")) if str(x).startswith("arn:")]
    model_ids: list[tuple[str, str]] = []
    for r in of_type(rs, "aws_lambda_function"):
        env = _first(r.values.get("environment")).get("variables") or {}
        if "MODEL_ID" in env:
            model_ids.append((r.address, str(env["MODEL_ID"])))

    for address, arn in arns:
        checked.append(address)
        if "inference-profile/global." in arn or ":global." in arn:
            findings.append(f"{address}: global inference profile {arn} can route anywhere")
            continue
        region = _arn_region(arn)
        if region and region not in approved:
            findings.append(f"{address}: {arn} is in {region}, outside approved regions {sorted(approved)}")
        profile = arn.split("inference-profile/")[-1] if "inference-profile/" in arn else ""
        if profile.startswith(PROFILE_GEOS_NEVER_ALLOWED) or (profile.startswith("eu.") and not eu_profiles_ok):
            findings.append(f"{address}: inference profile {profile} routes beyond the approved regions")
    for address, model_id in model_ids:
        checked.append(address)
        if model_id.startswith(PROFILE_GEOS_NEVER_ALLOWED) or (model_id.startswith("eu.") and not eu_profiles_ok):
            findings.append(f"{address}: MODEL_ID {model_id} is a cross-region profile outside the approved stance")
    if not arns and not model_ids:
        return "UNVERIFIED", ["No Bedrock model references found in the plan"], []
    return ("FAIL" if findings else "PASS"), findings, sorted(set(checked))


def lz05(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    findings: list[str] = []
    buckets = of_type(rs, "aws_s3_bucket")
    sse = of_type(rs, "aws_s3_bucket_server_side_encryption_configuration")
    kms_sse = 0
    for r in sse:
        default = _first(_first(r.values.get("rule")).get("apply_server_side_encryption_by_default"))
        if default.get("sse_algorithm") in ("aws:kms", "aws:kms:dsse"):
            kms_sse += 1
        else:
            findings.append(f"{r.address}: bucket encryption is {default.get('sse_algorithm')!r}, not a KMS key")
    if len(buckets) > kms_sse:
        findings.append(f"{len(buckets)} bucket(s) but only {kms_sse} KMS encryption configuration(s)")
    keys = of_type(rs, "aws_kms_key")
    for r in keys:
        if r.values.get("enable_key_rotation") is not True:
            findings.append(f"{r.address}: key rotation is not enabled")
    checked = [r.address for r in buckets + sse + keys]
    return ("FAIL" if findings else "PASS"), findings, checked


def lz06(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    trails = of_type(rs, "aws_cloudtrail")
    if not trails:
        return "FAIL", ["No CloudTrail trail in the plan"], []
    findings = [
        f"{r.address}: log-file validation is off"
        for r in trails
        if r.values.get("enable_log_file_validation") is not True
    ]
    return ("FAIL" if findings else "PASS"), findings, [r.address for r in trails]


def lz07(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    confs = of_type(rs, "aws_bedrock_model_invocation_logging_configuration")
    if not confs:
        return "FAIL", ["Bedrock model invocation logging is not configured"], []
    findings = []
    for r in confs:
        lc = _first(r.values.get("logging_config"))
        if not _first(lc.get("s3_config")) and not _first(lc.get("cloudwatch_config")):
            findings.append(f"{r.address}: no log destination configured")
    return ("FAIL" if findings else "PASS"), findings, [r.address for r in confs]


def lz08(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    buckets = of_type(rs, "aws_s3_bucket")
    blocks = of_type(rs, "aws_s3_bucket_public_access_block")
    keys = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    findings = [f"{r.address}: {k} is not true" for r in blocks for k in keys if r.values.get(k) is not True]
    complete = sum(1 for r in blocks if all(r.values.get(k) is True for k in keys))
    if len(buckets) > complete:
        findings.append(f"{len(buckets)} bucket(s) but only {complete} complete public access block(s)")
    return ("FAIL" if findings else "PASS"), findings, [r.address for r in buckets + blocks]


CHECKS = {
    "LZ-01": lz01,
    "LZ-02": lz02,
    "LZ-03": lz03,
    "LZ-04": lz04,
    "LZ-05": lz05,
    "LZ-06": lz06,
    "LZ-07": lz07,
    "LZ-08": lz08,
}


def load_controls(path: Path = CONTROLS_PATH) -> dict[str, Any]:
    return yaml.safe_load(path.read_text())


def evaluate(plan: dict[str, Any], controls: dict[str, Any] | None = None) -> list[Result]:
    controls = controls or load_controls()
    resources = load_resources(plan)
    results = []
    for cid, fn in CHECKS.items():
        meta = controls["controls"][cid]
        status, findings, checked = fn(resources, controls)
        results.append(Result(cid, meta["title"], status, findings, checked, list(meta.get("relevant_to", []))))
    return results


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("plan", type=Path, help="output of: terraform show -json tfplan > plan.json")
    parser.add_argument("--controls", type=Path, default=CONTROLS_PATH)
    parser.add_argument("--json", action="store_true", help="print results as JSON")
    args = parser.parse_args(argv)

    results = evaluate(json.loads(args.plan.read_text()), load_controls(args.controls))
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            print(f"{r.control_id}  {r.status:<10}  {r.title}")
            for f in r.findings:
                print(f"           - {f}")
    return 1 if any(r.status == "FAIL" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
