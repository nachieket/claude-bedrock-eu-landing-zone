"""Static checks on the Terraform source, parsed with python-hcl2 (no terraform binary needed)."""

from pathlib import Path

import hcl2
import pytest

from tests.conftest import REPO

TF_ROOT = REPO / "terraform"
TF_FILES = sorted(TF_ROOT.rglob("*.tf"))


def _unquote(key):
    return key[1:-1] if isinstance(key, str) and len(key) >= 2 and key[0] == key[-1] == '"' else key


def _parse(path: Path) -> dict:
    with path.open() as fh:
        return hcl2.load(fh)


@pytest.fixture(scope="module")
def parsed() -> dict[Path, dict]:
    return {p: _parse(p) for p in TF_FILES}


@pytest.fixture(scope="module")
def resources(parsed) -> list[tuple[Path, str, str, dict]]:
    """(file, type, name, body) for every resource block in every .tf file."""
    out = []
    for path, doc in parsed.items():
        for block in doc.get("resource", []):
            for rtype, named in block.items():
                for name, body in named.items():
                    out.append((path, _unquote(rtype), _unquote(name), body))
    return out


def of_type(resources, rtype):
    return [r for r in resources if r[1] == rtype]


def test_tf_files_exist():
    assert TF_FILES, "no .tf files found"
    assert {p.name for p in TF_FILES} >= {"main.tf", "variables.tf"}


@pytest.mark.parametrize("path", TF_FILES, ids=lambda p: str(p.relative_to(TF_ROOT)))
def test_every_tf_file_parses(path):
    assert isinstance(_parse(path), dict)


@pytest.mark.parametrize(
    "forbidden", ["aws_internet_gateway", "aws_egress_only_internet_gateway", "aws_nat_gateway", "aws_eip"]
)
def test_no_internet_path_resources(resources, forbidden):
    found = [(str(p.relative_to(TF_ROOT)), n) for p, t, n, _ in resources if t == forbidden]
    assert not found, f"{forbidden} declared: {found}"


def test_subnets_not_public(resources):
    for _, _, name, body in of_type(resources, "aws_subnet"):
        assert body.get("map_public_ip_on_launch") is not True, name


def test_bedrock_runtime_endpoint_private_dns(resources):
    eps = [r for r in of_type(resources, "aws_vpc_endpoint") if "bedrock-runtime" in str(r[3].get("service_name", ""))]
    assert eps, "no bedrock-runtime aws_vpc_endpoint"
    for _, _, name, body in eps:
        assert body.get("private_dns_enabled") is True, name
        assert _unquote(body.get("vpc_endpoint_type")) == "Interface", name


def test_kms_keys_rotate(resources):
    keys = of_type(resources, "aws_kms_key")
    assert keys
    for _, _, name, body in keys:
        assert body.get("enable_key_rotation") is True, name


def test_cloudtrail_log_file_validation(resources):
    trails = of_type(resources, "aws_cloudtrail")
    assert trails
    for _, _, name, body in trails:
        assert body.get("enable_log_file_validation") is True, name


def test_public_access_blocks_all_true(resources):
    blocks = of_type(resources, "aws_s3_bucket_public_access_block")
    assert blocks
    assert len(blocks) >= len(of_type(resources, "aws_s3_bucket"))
    for _, _, name, body in blocks:
        for k in ("block_public_acls", "block_public_policy", "ignore_public_acls", "restrict_public_buckets"):
            assert body.get(k) is True, f"{name}.{k}={body.get(k)!r}"


def test_allowed_model_arns_has_validation(parsed):
    doc = parsed[TF_ROOT / "variables.tf"]
    variables = {_unquote(k): v for block in doc.get("variable", []) for k, v in block.items()}
    assert "allowed_model_arns" in variables
    validations = variables["allowed_model_arns"].get("validation", [])
    assert validations, "allowed_model_arns has no validation block"
    conditions = " ".join(str(v.get("condition", "")) for v in validations)
    assert "*" in conditions, "no wildcard check in validation"
    assert "global." in conditions, "no global.* profile check in validation"


def test_tfvars_gitignored():
    lines = [ln.strip() for ln in (REPO / ".gitignore").read_text().splitlines()]
    assert any(ln in {"terraform.tfvars", "*.tfvars", "**/terraform.tfvars"} for ln in lines)
    assert (TF_ROOT / "terraform.tfvars.example").exists()


def test_lambda_functions_in_vpc(resources):
    fns = of_type(resources, "aws_lambda_function")
    assert fns
    for _, _, name, body in fns:
        assert body.get("vpc_config"), f"{name} has no vpc_config"


def test_bedrock_runtime_endpoint_has_policy(resources):
    eps = [r for r in of_type(resources, "aws_vpc_endpoint") if "bedrock-runtime" in str(r[3].get("service_name", ""))]
    for _, _, name, body in eps:
        assert body.get("policy"), name
        assert "PrincipalAccount" in str(body["policy"]) or "PrincipalOrgID" in str(body["policy"]), name
