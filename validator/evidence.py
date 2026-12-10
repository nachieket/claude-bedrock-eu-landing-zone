"""Build an auditor-readable evidence pack from a plan (and optionally a runtime snapshot).

    uv run python -m validator.evidence fixtures/plan-good.json --out evidence/
    uv run python -m validator.evidence plan.json --runtime evidence/runtime.json --out evidence/

Writes evidence/<UTC date>/report.json and report.md. Each item is labelled design-time
(from the plan) or runtime (from the read-only snapshot). Not legal advice; "relevant to"
never means "compliant with".
"""

from __future__ import annotations

import argparse
import hashlib
import json
import subprocess
from dataclasses import asdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from .runtime import evaluate_runtime
from .validate import evaluate, load_controls

DISCLAIMER = (
    "Independent demonstration for a fictional bank (Northbridge Bank). Not affiliated with "
    "Anthropic or AWS. Not legal advice: 'relevant to' marks obligation themes a control "
    "produces evidence for, never compliance with them."
)


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _git_commit() -> str:
    try:
        # Fixed argv, no shell; git is resolved from PATH like any developer tool.
        out = subprocess.run(  # noqa: S603
            ["git", "rev-parse", "--short", "HEAD"],  # noqa: S607
            capture_output=True,
            text=True,
            check=True,
        )
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        return "unknown"


def build(plan_path: Path, runtime_path: Path | None = None) -> dict[str, Any]:
    plan = json.loads(plan_path.read_text())
    results = evaluate(plan, load_controls())
    report: dict[str, Any] = {
        "generated_at": datetime.now(UTC).isoformat(timespec="seconds"),
        "repo_commit": _git_commit(),
        "disclaimer": DISCLAIMER,
        "design_time": {
            "synthetic_fixture": plan.get("northbridge_fixture") == "synthetic",
            "source": str(plan_path),
            "sha256": sha256_file(plan_path),
            "terraform_version": plan.get("terraform_version"),
            "results": [asdict(r) for r in results],
        },
    }
    if runtime_path:
        runtime = json.loads(runtime_path.read_text())
        report["runtime"] = {
            "source": str(runtime_path),
            "sha256": sha256_file(runtime_path),
            "results": [asdict(r) for r in evaluate_runtime(runtime)],
            "snapshot": runtime,
        }
    return report


def to_markdown(report: dict[str, Any]) -> str:
    dt = report["design_time"]
    lines = [
        "# Evidence pack: Northbridge Claude landing zone",
        "",
        f"> {report['disclaimer']}",
        "",
        *(
            [
                "> **Synthetic fixture:** this plan was hand-built to mirror the Terraform with every value "
                "resolved. It is not the output of a real `terraform plan` against an AWS account.",
                "",
            ]
            if dt.get("synthetic_fixture")
            else []
        ),
        f"- Generated: {report['generated_at']}",
        f"- Repository commit: `{report['repo_commit']}`",
        f"- Plan file: `{dt['source']}` (SHA-256 `{dt['sha256']}`), Terraform {dt['terraform_version']}",
        "",
        "## Design-time results (from the Terraform plan)",
        "",
        "| Control | Result | Title | Relevant to |",
        "| --- | --- | --- | --- |",
    ]
    for r in dt["results"]:
        lines.append(f"| {r['control_id']} | {r['status']} | {r['title']} | {'; '.join(r['relevant_to'])} |")
    detail = [r for r in dt["results"] if r["findings"]]
    if detail:
        lines += ["", "### Findings", ""]
        for r in detail:
            for f in r["findings"]:
                lines.append(f"- **{r['control_id']} {r['status']}**: {f}")
    if "runtime" in report:
        rt = report["runtime"]
        lines += [
            "",
            "## Runtime snapshot (read-only API calls against the deployed account)",
            "",
            f"Source `{rt['source']}` (SHA-256 `{rt['sha256']}`), captured {rt['snapshot'].get('captured_at')}.",
            "",
            "| Control | Result | Title |",
            "| --- | --- | --- |",
            *[f"| {r['control_id']} | {r['status']} | {r['title']} |" for r in rt["results"]],
            "",
            *[f"- **{r['control_id']} {r['status']}**: {f}" for r in rt["results"] for f in r["findings"]],
            "",
            "Full snapshot:",
            "",
            "```json",
            json.dumps(rt["snapshot"], indent=2),
            "```",
        ]
    else:
        lines += ["", "_No runtime snapshot attached: design-time evidence only._"]
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("plan", type=Path)
    p.add_argument("--runtime", type=Path)
    p.add_argument("--out", type=Path, default=Path("evidence"))
    a = p.parse_args(argv)
    report = build(a.plan, a.runtime)
    folder = a.out / datetime.now(UTC).strftime("%Y-%m-%d")
    folder.mkdir(parents=True, exist_ok=True)
    (folder / "report.json").write_text(json.dumps(report, indent=2) + "\n")
    (folder / "report.md").write_text(to_markdown(report))
    print(f"Evidence pack written to {folder}/report.md and report.json")
    return 1 if any(r["status"] == "FAIL" for r in report["design_time"]["results"]) else 0


if __name__ == "__main__":
    raise SystemExit(main())
