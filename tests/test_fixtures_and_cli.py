"""Fixture outcomes and the validator CLI (validator.validate.main)."""

import json
import subprocess
import sys

import pytest

from tests.conftest import CONTROL_IDS, PLAN_BROKEN, PLAN_GOOD, REPO
from validator import validate


def statuses(results):
    return {r.control_id: r.status for r in results}


def test_plan_good_all_pass(good_plan):
    results = validate.evaluate(good_plan)
    assert [r.control_id for r in results] == CONTROL_IDS
    assert set(statuses(results).values()) == {"PASS"}, statuses(results)


def test_plan_broken_exact_failures(broken_plan):
    got = statuses(validate.evaluate(broken_plan))
    assert {k for k, v in got.items() if v == "FAIL"} == {"LZ-01", "LZ-03", "LZ-04"}
    assert all(got[k] == "PASS" for k in CONTROL_IDS if k not in {"LZ-01", "LZ-03", "LZ-04"}), got


def test_main_good_returns_0(capsys):
    assert validate.main([str(PLAN_GOOD)]) == 0
    out = capsys.readouterr().out
    for cid in CONTROL_IDS:
        assert cid in out


def test_main_broken_returns_1():
    assert validate.main([str(PLAN_BROKEN)]) == 1


@pytest.mark.parametrize("path,code", [(PLAN_GOOD, 0), (PLAN_BROKEN, 1)])
def test_main_json_output(capsys, path, code):
    assert validate.main([str(path), "--json"]) == code
    data = json.loads(capsys.readouterr().out)
    assert isinstance(data, list) and len(data) == 8
    assert [d["control_id"] for d in data] == CONTROL_IDS
    for d in data:
        assert {"control_id", "title", "status", "findings", "checked", "relevant_to"} <= set(d)
    fails = {d["control_id"] for d in data if d["status"] == "FAIL"}
    assert fails == (set() if code == 0 else {"LZ-01", "LZ-03", "LZ-04"})


def test_main_controls_override(tmp_path, capsys):
    import yaml

    c = yaml.safe_load((REPO / "validator" / "controls.yaml").read_text())
    c["approved_regions"] = ["eu-west-1"]  # the good plan uses eu-west-2 ARNs
    p = tmp_path / "controls.yaml"
    p.write_text(yaml.safe_dump(c))
    assert validate.main([str(PLAN_GOOD), "--json", "--controls", str(p)]) == 1
    data = json.loads(capsys.readouterr().out)
    assert {d["control_id"]: d["status"] for d in data}["LZ-04"] == "FAIL"


def test_cli_module_invocation_exit_codes():
    good = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "validator.validate", str(PLAN_GOOD), "--json"], cwd=REPO, capture_output=True, text=True
    )
    assert good.returncode == 0, good.stderr
    assert len(json.loads(good.stdout)) == 8
    broken = subprocess.run(  # noqa: S603
        [sys.executable, "-m", "validator.validate", str(PLAN_BROKEN)], cwd=REPO, capture_output=True, text=True
    )
    assert broken.returncode == 1, broken.stderr
