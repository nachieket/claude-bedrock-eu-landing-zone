# Sources

Checked on 10 Dec 2026. Re-check before relying on any of them; cloud offerings change often.

- [Anthropic: Data residency](https://platform.claude.com/docs/en/manage-claude/data-residency): `inference_geo` values; workspace geo currently `us` only; ZDR eligibility.
- [Microsoft Learn: Claude hosting comparison in Foundry](https://learn.microsoft.com/en-my/Azure/foundry/foundry-models/concepts/claude-models-hosting-comparison): Global Standard and Data Zone Standard (US).
- [Microsoft Learn: Data, privacy and security for Claude models in Foundry](https://learn.microsoft.com/en-my/Azure/foundry/responsible-ai/claude-models/data-privacy): Anthropic as independent data processor.
- [Microsoft Learn training: Claude in Foundry prerequisites](https://learn.microsoft.com/en-us/training/modules/claude-in-foundry/02-foundry): EA or MCA-E subscription.
- [Orrick: EU Digital Omnibus on AI, 7 key changes](https://www.orrick.com/de-DE/Insights/2026/05/EUs-Digital-Omnibus-on-AI-7-Key-Changes-You-Need-to-Know): Annex III high-risk obligations set for 2 Dec 2027 (provisional agreement; confirm Official Journal publication).
- AWS documentation to verify before relying on the ADR: Amazon Bedrock VPC interface endpoints; cross-region inference profiles and their IAM requirements; model invocation logging; Bedrock data protection.
- Regulation themes in `validator/controls.yaml` (GDPR security of processing and international transfers; DORA ICT risk management and ICT third-party risk; NIS2 cybersecurity risk-management measures; EU AI Act deployer log-keeping) are **themes**, not article-level mappings. Check article numbers against the official texts on EUR-Lex.
