"""Check a Terraform plan (``terraform show -json``) against controls LZ-01 to LZ-08.

Each control returns PASS, FAIL or UNVERIFIED. UNVERIFIED means the plan does not
contain the value yet (Terraform computes it at apply time); the runtime snapshot from
``scripts/evidence_live.py`` covers those. Exit code 1 if any control FAILs.
"""

from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from collections.abc import Iterator
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Literal

import yaml

Status = Literal["PASS", "FAIL", "UNVERIFIED"]
CONTROLS_PATH = Path(__file__).with_name("controls.yaml")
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


# ---------------------------------------------------------------------------- helpers
OPEN_ROUTES = ("0.0.0.0/0", "::/0")
BROAD_MANAGED_POLICIES = ("arn:aws:iam::aws:policy/AdministratorAccess", "arn:aws:iam::aws:policy/PowerUserAccess")
ATTACHMENT_TYPES = (
    "aws_iam_role_policy_attachment",
    "aws_iam_policy_attachment",
    "aws_iam_user_policy_attachment",
    "aws_iam_group_policy_attachment",
)


POSITIVE_OPERATORS = ("stringequals", "forallvalues:stringequals")
ROUTE_TARGETS = (
    "gateway_id",
    "nat_gateway_id",
    "egress_only_gateway_id",
    "transit_gateway_id",
    "network_interface_id",
    "vpc_endpoint_id",
    "core_network_arn",
    "carrier_gateway_id",
    "local_gateway_id",
    "vpc_peering_connection_id",
)


def condition_values(st: dict[str, Any], key: str) -> list[str] | None:
    """Values of `key` under a positive equality operator only (StringEquals or
    ForAllValues:StringEquals). None if the key is absent or only under another operator."""
    found: list[str] | None = None
    for operator, block in (st.get("Condition") or {}).items():
        if str(operator).lower() not in POSITIVE_OPERATORS or not isinstance(block, dict):
            continue
        for k, value in block.items():
            if str(k).lower() == key.lower():
                found = (found or []) + [str(v) for v in _as_list(value)]
    return found


def _wild(text: str) -> bool:
    return "*" in text or "?" in text


def _set(value: Any) -> bool:
    """Terraform plans emit "" for unset string attributes; treat that as unset."""
    return value not in (None, "", [], {})


def _route_findings(address: str, route: dict[str, Any], cfg: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(findings, unknown) for one route: any non-local target must stay inside internal_cidrs."""
    targets = [t for t in ROUTE_TARGETS if _set(route.get(t)) and str(route.get(t)) != "local"]
    if not targets:
        return [], []
    # Internet and NAT gateways are a path out whatever the destination.
    if (
        str(route.get("gateway_id") or "").startswith("igw-")
        or _set(route.get("nat_gateway_id"))
        or _set(route.get("egress_only_gateway_id"))
    ):
        return [f"{address}: route to an internet, egress-only or NAT gateway"], []
    dest = next(
        (
            str(route[k])
            for k in ("destination_cidr_block", "cidr_block", "destination_ipv6_cidr_block", "ipv6_cidr_block")
            if _set(route.get(k))
        ),
        "",
    )
    if not dest:
        if _set(route.get("destination_prefix_list_id")):
            return [], [f"{address}: route to a prefix list via {targets[0]}; its CIDRs aren't in the plan"]
        return [], []
    internal = [ipaddress.ip_network(c) for c in cfg.get("internal_cidrs") or ()]
    try:
        net = ipaddress.ip_network(dest, strict=False)
    except ValueError:
        return [], [f"{address}: route destination {dest!r} is not a CIDR"]
    if any(net.version == i.version and net.subnet_of(i) for i in internal):
        return [], []
    return [f"{address}: route to {dest} via {targets[0]} leaves the private network"], []


def _load_policy(raw: Any) -> dict[str, Any] | None:
    return json.loads(raw) if isinstance(raw, str) and raw.strip() else None


def _actions(st: dict[str, Any]) -> list[str]:
    return [str(a).lower() for a in _as_list(st.get("Action"))]


def _is_bedrock_capable(st: dict[str, Any]) -> bool:
    if "NotAction" in st:
        return True
    return any(a == "*" or a.startswith("bedrock:") for a in _actions(st))


def _endpoint_ids(rs: list[Resource]) -> set[str]:
    return {
        str(r.values["id"])
        for r in of_type(rs, "aws_vpc_endpoint")
        if str(r.values.get("service_name", "")).endswith(".bedrock-runtime") and _set(r.values.get("id"))
    }


def _bucket_names(rs: list[Resource], rtype: str) -> list[str | None]:
    return [str(r.values["bucket"]) if _set(r.values.get("bucket")) else None for r in of_type(rs, rtype)]


def _per_bucket_gaps(rs: list[Resource], good_configs: list[Resource], what: str) -> list[str]:
    """Match configs to buckets by name when all names are known, else fall back to counts."""
    buckets = _bucket_names(rs, "aws_s3_bucket")
    config_names = [str(r.values["bucket"]) if _set(r.values.get("bucket")) else None for r in good_configs]
    if buckets and None not in buckets and None not in config_names:
        missing = sorted(set(buckets) - set(config_names))
        return [f"bucket {b} has no {what}" for b in missing]
    if len(buckets) > len(good_configs):
        return [f"{len(buckets)} bucket(s) but only {len(good_configs)} {what}(s)"]
    return []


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
    unknown: list[str] = []
    for r in of_type(rs, "aws_route"):
        f, u = _route_findings(r.address, r.values, cfg)
        findings += f
        unknown += u
    for r in of_type(rs, "aws_route_table", "aws_default_route_table"):
        for route in _as_list(r.values.get("route")):
            if isinstance(route, dict):
                f, u = _route_findings(f"{r.address} (inline)", route, cfg)
                findings += f
                unknown += u
    for r in of_type(rs, "aws_lambda_function"):
        vpc = _first(r.values.get("vpc_config"))
        if not _set(vpc.get("subnet_ids")) and "subnet_ids" not in vpc and not vpc:
            findings.append(f"{r.address}: Lambda has no vpc_config, so it runs outside the private network")
        elif "subnet_ids" in vpc and vpc.get("subnet_ids") in ([], None):
            findings.append(f"{r.address}: Lambda vpc_config has no subnets")
    checked = [
        r.address
        for r in of_type(
            rs,
            "aws_vpc",
            "aws_subnet",
            "aws_route_table",
            "aws_default_route_table",
            "aws_route",
            "aws_lambda_function",
        )
    ]
    if findings:
        return "FAIL", findings + unknown, checked
    return ("UNVERIFIED" if unknown else "PASS"), unknown, checked


def lz02(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    eps = [
        r for r in of_type(rs, "aws_vpc_endpoint") if str(r.values.get("service_name", "")).endswith(".bedrock-runtime")
    ]
    if not eps:
        return "FAIL", ["No bedrock-runtime VPC endpoint in the plan"], []
    findings: list[str] = []
    unknown: list[str] = []
    for r in eps:
        if r.values.get("vpc_endpoint_type") != "Interface":
            findings.append(f"{r.address}: endpoint type is not Interface")
        if r.values.get("private_dns_enabled") is not True:
            findings.append(f"{r.address}: private DNS is not enabled, so SDK calls would bypass the endpoint")
        if "policy" not in r.values:
            unknown.append(f"{r.address}: endpoint policy is computed at apply time")
            continue
        doc = _load_policy(r.values.get("policy"))
        if doc is None:
            findings.append(f"{r.address}: no endpoint policy, so any principal can use the endpoint for anything")
            continue
        for st in _as_list(doc.get("Statement")):
            if st.get("Effect") != "Allow":
                continue
            sid = st.get("Sid", "(no Sid)")
            if "*" in _actions(st) or "NotAction" in st:
                findings.append(f"{r.address} {sid}: endpoint policy allows every action")
            if any(_wild(str(x)) for x in _as_list(st.get("Resource"))) or "NotResource" in st:
                findings.append(f"{r.address} {sid}: endpoint policy uses a wildcard resource")
            accounts = condition_values(st, "aws:PrincipalAccount")
            orgs = condition_values(st, "aws:PrincipalOrgID")
            bank_accounts = {str(a) for a in cfg.get("bank_account_ids") or ()}
            bank_orgs = {str(o) for o in cfg.get("bank_org_ids") or ()}
            if accounts is None and orgs is None:
                findings.append(
                    f"{r.address} {sid}: endpoint policy does not restrict callers to the bank's account or org "
                    "(aws:PrincipalAccount or aws:PrincipalOrgID under StringEquals)"
                )
            elif not bank_accounts and not bank_orgs:
                unknown.append(f"{r.address} {sid}: no bank_account_ids or bank_org_ids declared to compare against")
            elif (accounts is not None and not set(accounts) <= bank_accounts) or (
                orgs is not None and not set(orgs) <= bank_orgs
            ):
                findings.append(f"{r.address} {sid}: endpoint policy admits principals outside the bank")
            elif (accounts is not None and not accounts) or (orgs is not None and not orgs):
                findings.append(f"{r.address} {sid}: empty principal restriction")
    if findings:
        return "FAIL", findings + unknown, [r.address for r in eps]
    if unknown:
        return "UNVERIFIED", unknown, [r.address for r in eps]
    return "PASS", [], [r.address for r in eps]


def _policy_documents(rs: list[Resource]) -> Iterator[tuple[str, dict[str, Any] | None]]:
    for r in of_type(rs, "aws_iam_role_policy", "aws_iam_policy"):
        yield r.address, (_load_policy(r.values["policy"]) if "policy" in r.values else None)
    for r in of_type(rs, "aws_iam_role"):
        for inline in _as_list(r.values.get("inline_policy")):
            raw = inline.get("policy") if isinstance(inline, dict) else None
            if raw:
                yield f"{r.address} (inline)", _load_policy(raw)


def _bedrock_allows(doc: dict[str, Any]) -> list[dict[str, Any]]:
    return [st for st in _as_list(doc.get("Statement")) if st.get("Effect") == "Allow" and _is_bedrock_capable(st)]


def _sourcevpce_values(st: dict[str, Any]) -> list[str] | None:
    return condition_values(st, "aws:SourceVpce")


def _attached_policy_arns(rs: list[Resource]) -> Iterator[tuple[str, str]]:
    for r in of_type(rs, *ATTACHMENT_TYPES):
        if _set(r.values.get("policy_arn")):
            yield r.address, str(r.values["policy_arn"])
    for r in of_type(rs, "aws_iam_role_policy_attachments_exclusive"):
        for arn in _as_list(r.values.get("policy_arns")):
            yield r.address, str(arn)
    for r in of_type(rs, "aws_iam_role"):
        for arn in _as_list(r.values.get("managed_policy_arns")):
            yield f"{r.address} (managed_policy_arns)", str(arn)


def lz03(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    findings: list[str] = []
    unknown: list[str] = []
    checked: list[str] = []
    found_allow = False
    endpoint_ids = _endpoint_ids(rs)
    known_docs = {str(r.values.get("arn")) for r in of_type(rs, "aws_iam_policy") if _set(r.values.get("arn"))}
    for address, arn in _attached_policy_arns(rs):
        checked.append(address)
        if arn.startswith("arn:aws:iam::aws:policy/AmazonBedrock") or arn in BROAD_MANAGED_POLICIES:
            findings.append(f"{address}: attaches broad managed policy {arn}")
        elif not arn.startswith("arn:aws:iam::aws:policy/") and arn not in known_docs:
            unknown.append(f"{address}: attaches customer-managed policy {arn} whose document isn't available")
    for address, doc in _policy_documents(rs):
        if doc is None:
            unknown.append(f"{address}: policy is computed at apply time; check the runtime results")
            continue
        for st in _bedrock_allows(doc):
            found_allow = True
            checked.append(address)
            sid = st.get("Sid", "(no Sid)")
            if "NotAction" in st:
                findings.append(f"{address} {sid}: Allow with NotAction grants Bedrock implicitly")
                continue
            resources = [str(x) for x in _as_list(st.get("Resource"))]
            if "NotResource" in st or not resources or any(_wild(x) or not x.strip() for x in resources):
                findings.append(f"{address} {sid}: Bedrock Allow uses a wildcard or empty resource")
            vpce = _sourcevpce_values(st)
            if vpce is None:
                findings.append(
                    f"{address} {sid}: Bedrock Allow does not require the private endpoint "
                    "(aws:SourceVpce under StringEquals)"
                )
            elif endpoint_ids and not set(vpce) <= endpoint_ids:
                findings.append(f"{address} {sid}: aws:SourceVpce {vpce} is not the planned bedrock-runtime endpoint")
    if findings:
        return "FAIL", findings + unknown, sorted(set(checked))
    if unknown or not found_allow:
        return "UNVERIFIED", unknown or ["No Bedrock Allow statement found in the plan"], sorted(set(checked))
    return "PASS", [], sorted(set(checked))


def _arn_region(arn: str) -> str | None:
    parts = arn.split(":")
    return parts[3] if len(parts) > 3 and parts[0] == "arn" else None


def _model_part(ref: str) -> str:
    """The model or profile ID inside an ARN, or the reference itself."""
    for marker in ("inference-profile/", "foundation-model/"):
        if marker in ref:
            return ref.split(marker, 1)[1]
    return ref


def lz04(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    approved = set(cfg.get("approved_regions") or [])
    eu_dest = set(cfg.get("eu_profile_destinations") or [])
    eu_profiles_ok = bool(eu_dest) and eu_dest <= approved
    findings: list[str] = []
    unknown: list[str] = []
    checked: list[str] = []
    refs: list[tuple[str, str]] = []

    for address, doc in _policy_documents(rs):
        for st in _bedrock_allows(doc or {}):
            refs += [(address, str(x)) for x in _as_list(st.get("Resource")) if str(x).startswith("arn:")]
    for r in of_type(rs, "aws_vpc_endpoint"):
        doc = _load_policy(r.values.get("policy"))
        for st in _as_list((doc or {}).get("Statement")):
            if st.get("Effect") == "Allow":
                refs += [(r.address, str(x)) for x in _as_list(st.get("Resource")) if str(x).startswith("arn:")]
    for r in of_type(rs, "aws_lambda_function"):
        env = _first(r.values.get("environment")).get("variables") or {}
        if "MODEL_ID" in env:
            refs.append((r.address, str(env["MODEL_ID"])))
        for entry in str(env.get("ALLOWED_MODEL_IDS", "")).split(","):
            if entry.strip():
                refs.append((f"{r.address} (ALLOWED_MODEL_IDS)", entry.strip()))

    profiles: dict[str, list[str]] = {}
    for r in of_type(rs, "aws_bedrock_inference_profile"):
        arn = r.values.get("arn")
        if isinstance(arn, str):
            profiles[arn] = [str(m.get("model_arn")) for m in r.values.get("models") or [] if m.get("model_arn")]

    expanded: list[tuple[str, str]] = []
    for address, ref in refs:
        if "application-inference-profile/" not in ref:
            expanded.append((address, ref))
            continue
        checked.append(address)
        region = _arn_region(ref)
        if region and region not in approved:
            findings.append(f"{address}: {ref} is in {region}, outside approved regions {sorted(approved)}")
        if profiles.get(ref):
            # Resolved from the deployed account: judge the models the profile actually routes to.
            expanded += [(f"{address} -> {ref}", m) for m in profiles[ref]]
        else:
            unknown.append(f"{address}: {ref} is an application inference profile; its routing isn't visible here")

    for address, ref in expanded:
        checked.append(address)
        model = _model_part(ref)
        if "global." in ref:
            findings.append(f"{address}: {ref} is a global inference profile that can route anywhere")
            continue
        region = _arn_region(ref)
        if region == "" and ref.startswith("arn:"):
            # arn:aws:bedrock:::foundation-model/... is how global routing appears: any Region.
            findings.append(f"{address}: {ref} has no Region, so it can be served from any Region")
        elif region and region not in approved:
            findings.append(f"{address}: {ref} is in {region}, outside approved regions {sorted(approved)}")
        if model.startswith(PROFILE_GEOS_NEVER_ALLOWED):
            findings.append(f"{address}: {model} is a cross-region profile outside the approved geography")
        elif model.startswith("eu.") and not eu_profiles_ok:
            findings.append(
                f"{address}: {model} is an eu.* profile but eu_profile_destinations is not declared "
                "within approved_regions"
            )
    if not refs:
        return "UNVERIFIED", ["No Bedrock model references found in the plan"], []
    if findings:
        return "FAIL", findings + unknown, sorted(set(checked))
    if unknown:
        return "UNVERIFIED", unknown, sorted(set(checked))
    return "PASS", [], sorted(set(checked))


def lz05(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    findings: list[str] = []
    unknown: list[str] = []
    good: list[Resource] = []
    sse = of_type(rs, "aws_s3_bucket_server_side_encryption_configuration")
    for r in sse:
        default = _first(_first(r.values.get("rule")).get("apply_server_side_encryption_by_default"))
        if default.get("sse_algorithm") not in ("aws:kms", "aws:kms:dsse"):
            findings.append(f"{r.address}: bucket encryption is {default.get('sse_algorithm')!r}, not a KMS key")
        elif "kms_master_key_id" not in default:
            unknown.append(f"{r.address}: KMS key is computed at apply time")
            good.append(r)
        elif not _set(default.get("kms_master_key_id")):
            findings.append(
                f"{r.address}: aws:kms without a key ID uses the AWS-managed key, not a customer-managed one"
            )
        else:
            good.append(r)
    findings += _per_bucket_gaps(rs, good, "KMS encryption configuration")
    keys = of_type(rs, "aws_kms_key")
    for r in keys:
        if r.values.get("enable_key_rotation") is not True:
            findings.append(f"{r.address}: key rotation is not enabled")
    checked = [r.address for r in of_type(rs, "aws_s3_bucket") + sse + keys]
    if findings:
        return "FAIL", findings + unknown, checked
    return ("UNVERIFIED" if unknown else "PASS"), unknown, checked


def lz06(rs: list[Resource], cfg: dict[str, Any]) -> tuple[Status, list[str], list[str]]:
    trails = of_type(rs, "aws_cloudtrail")
    if not trails:
        return "FAIL", ["No CloudTrail trail in the plan"], []
    findings = []
    for r in trails:
        if r.values.get("enable_log_file_validation") is not True:
            findings.append(f"{r.address}: log-file validation is off")
        if r.values.get("enable_logging") is False:
            findings.append(f"{r.address}: the trail is not logging")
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
    blocks = of_type(rs, "aws_s3_bucket_public_access_block")
    keys = ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets")
    findings = [f"{r.address}: {k} is not true" for r in blocks for k in keys if r.values.get(k) is not True]
    complete = [r for r in blocks if all(r.values.get(k) is True for k in keys)]
    findings += _per_bucket_gaps(rs, complete, "complete public access block")
    return ("FAIL" if findings else "PASS"), findings, [r.address for r in of_type(rs, "aws_s3_bucket") + blocks]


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
    parser.add_argument(
        "--fail-on-unverified", action="store_true", help="exit 1 if any control is UNVERIFIED (use in CI)"
    )
    args = parser.parse_args(argv)

    results = evaluate(json.loads(args.plan.read_text()), load_controls(args.controls))
    if args.json:
        print(json.dumps([asdict(r) for r in results], indent=2))
    else:
        for r in results:
            print(f"{r.control_id}  {r.status:<10}  {r.title}")
            for f in r.findings:
                print(f"           - {f}")
    blocking = {"FAIL", "UNVERIFIED"} if args.fail_on_unverified else {"FAIL"}
    return 1 if any(r.status in blocking for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
