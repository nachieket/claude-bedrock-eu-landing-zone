"""Evidence pack: validator.evidence build / to_markdown / main."""

import datetime as dt
import hashlib
import json
import re

import pytest

from tests.conftest import CONTROL_IDS, PLAN_BROKEN, PLAN_GOOD
from validator import evidence

RUNTIME = {
    "captured_at": "2026-12-10T00:00:00Z",
    "account_id": "111122223333",
    "region": "eu-west-2",
    "bedrock_runtime_endpoints": [],
    "invocation_logging": {},
    "trail": {},
    "log_bucket": {},
}


@pytest.fixture
def runtime_file(tmp_path):
    p = tmp_path / "runtime.json"
    p.write_text(json.dumps(RUNTIME))
    return p


def test_build_keys_and_sha256():
    report = evidence.build(PLAN_GOOD)
    assert {"generated_at", "repo_commit", "disclaimer", "design_time"} <= set(report)
    assert "runtime" not in report
    dt_ = report["design_time"]
    assert {"source", "sha256", "terraform_version", "results"} <= set(dt_)
    assert dt_["sha256"] == hashlib.sha256(PLAN_GOOD.read_bytes()).hexdigest()
    assert dt_["terraform_version"] == json.loads(PLAN_GOOD.read_text())["terraform_version"]
    assert [r["control_id"] for r in dt_["results"]] == CONTROL_IDS
    assert all(isinstance(r, dict) for r in dt_["results"])
    json.dumps(report)  # must be JSON-serialisable


def test_build_with_runtime(runtime_file):
    report = evidence.build(PLAN_GOOD, runtime_file)
    rt = report["runtime"]
    assert {"source", "sha256", "snapshot"} <= set(rt)
    assert rt["sha256"] == hashlib.sha256(runtime_file.read_bytes()).hexdigest()
    assert rt["snapshot"] == RUNTIME


def test_disclaimer_text():
    d = evidence.build(PLAN_GOOD)["disclaimer"]
    assert "Not legal advice" in d
    assert "relevant to" in d


@pytest.mark.parametrize("plan_path", [PLAN_GOOD, PLAN_BROKEN])
def test_markdown_contents(plan_path):
    report = evidence.build(plan_path)
    md = evidence.to_markdown(report)
    for r in report["design_time"]["results"]:
        assert r["control_id"] in md
        # status appears on the same line as the control ID
        assert any(r["control_id"] in line and r["status"] in line for line in md.splitlines()), r["control_id"]
    assert report["disclaimer"] in md
    assert "design-time evidence only" in md


@pytest.mark.parametrize("plan_path", [PLAN_GOOD, PLAN_BROKEN])
def test_report_never_uses_forbidden_word(plan_path, runtime_file):
    for report in (evidence.build(plan_path), evidence.build(plan_path, runtime_file)):
        assert not re.search("compliant", json.dumps(report), re.IGNORECASE)
        assert not re.search("compliant", evidence.to_markdown(report), re.IGNORECASE)


def test_markdown_with_runtime_mentions_controls(runtime_file):
    md = evidence.to_markdown(evidence.build(PLAN_GOOD, runtime_file))
    for cid in CONTROL_IDS:
        assert cid in md


def _today_dirs():
    return {dt.datetime.now(dt.UTC).date().isoformat()}


@pytest.mark.parametrize("plan_path,code", [(PLAN_GOOD, 0), (PLAN_BROKEN, 1)])
def test_main_writes_reports(tmp_path, plan_path, code):
    before = _today_dirs()
    rc = evidence.main([str(plan_path), "--out", str(tmp_path)])
    expected_dirs = before | _today_dirs()
    assert rc == code
    subdirs = [p for p in tmp_path.iterdir() if p.is_dir()]
    assert len(subdirs) == 1, subdirs
    assert subdirs[0].name in expected_dirs, f"{subdirs[0].name} not a UTC ISO date {expected_dirs}"
    rj = subdirs[0] / "report.json"
    rm = subdirs[0] / "report.md"
    assert rj.is_file() and rm.is_file()
    data = json.loads(rj.read_text())
    assert data["design_time"]["sha256"] == hashlib.sha256(plan_path.read_bytes()).hexdigest()
    md = rm.read_text()
    for cid in CONTROL_IDS:
        assert cid in md
    assert "compliant" not in md.lower()
