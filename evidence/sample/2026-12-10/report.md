# Evidence pack: Northbridge Claude landing zone

> Independent demonstration for a fictional bank (Northbridge Bank). Not affiliated with Anthropic or AWS. Not legal advice: 'relevant to' marks obligation themes a control produces evidence for, never compliance with them.

> **Synthetic fixture:** this plan was hand-built to mirror the Terraform with every value resolved. It is not the output of a real `terraform plan` against an AWS account.

- Generated: 2026-12-10T20:01:38+00:00
- Repository commit: `8647665`
- Plan file: `fixtures/plan-good.json` (SHA-256 `c3e741df3985c01d988769132e20110f50865a1e8385bd37dd6a13de3307f0c9`), Terraform synthetic

## Design-time results (from the Terraform plan)

| Control | Result | Title | Relevant to |
| --- | --- | --- | --- |
| LZ-01 | PASS | No internet path from the workload network | GDPR security of processing; DORA ICT risk management; NIS2 risk-management measures |
| LZ-02 | PASS | Private connectivity to Bedrock | GDPR security of processing; DORA ICT risk management |
| LZ-03 | PASS | Least-privilege model access | GDPR security of processing; DORA ICT risk management; NIS2 risk-management measures |
| LZ-04 | PASS | Inference stays in approved regions | GDPR international transfers; DORA ICT third-party risk |
| LZ-05 | PASS | Customer-managed encryption for audit logs | GDPR security of processing; DORA ICT risk management |
| LZ-06 | PASS | Tamper-evident API audit trail | DORA ICT risk management; NIS2 risk-management measures; EU AI Act deployer log-keeping |
| LZ-07 | PASS | Model invocation logging | EU AI Act deployer log-keeping; DORA ICT risk management |
| LZ-08 | PASS | No public log storage | GDPR security of processing; NIS2 risk-management measures |

_No runtime snapshot attached: design-time evidence only._
