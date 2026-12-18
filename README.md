# The Azure Skills Expedition

**Secure AI agents on Azure by breaking them first.** A hands-on workshop for securing Claude-powered agents on Microsoft Azure, mapped to the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).

📖 **Workshop site:** https://akashtalole.github.io/The-Azure-Skills-Expedition/

Inspired by the camp-by-camp format of [Sherpa](https://azure-samples.github.io/sherpa/) (MCP server security) and the reference style of the [OWASP MCP Top 10 guidance for Azure](https://microsoft.github.io/mcp-azure-security-guide/), this expedition covers the **agent** side: goal hijack, tool misuse, identity, supply chain, code execution, memory, multi-agent messaging, cascades, human trust and rogue agents.

## The route

| Camp | OWASP risks | You break | You fix with |
|---|---|---|---|
| Base Camp | ASI01 | An inbox agent hijacked by a hidden email instruction | Prompt Shields, intent-bound tool allowlists |
| Camp 1 | ASI03 | A confused deputy with a shared master key | Entra Agent ID, on-behalf-of tokens, Key Vault |
| Camp 2 | ASI02, ASI04 | Exfiltration via trusted tools; a tool rug pull | API Management AI gateway, API Center, pinned manifests |
| Camp 3 | ASI06 | A planted "policy" in long-term memory | Partitioned Cosmos DB memory, provenance, TTL |
| Camp 4 | ASI05 | A poisoned CSV that steals host secrets | Container Apps dynamic sessions |
| Camp 5 | ASI07, ASI08 | Forged and replayed agent messages; a 200-payment cascade | Signed envelopes, Service Bus, circuit breakers |
| Camp 6 | ASI09, ASI10 | A misleading approval; a drifting agent editing its logs | Honest approval cards, hash-chained audit, Sentinel, kill switch |
| Summit | All | 31 attacks vs. the hardened stack | Everything above |
| Toolkit | All | Your own agent code and telemetry; CTF payloads you write | Static scanner (SARIF), OpenTelemetry GenAI spans, five tested KQL detections |
| Advanced Routes | All | Invisible Unicode instructions, markdown-image exfiltration, allowlisted-host smuggling, scope widening, token passthrough, agent-in-the-middle, sleeper memory, approval fatigue, slow-and-low exfiltration, tool shadowing, pickle artifacts, retrieval poisoning, delegation storms, self-modifying agents; plus a payload fuzzer | Normalization, output sanitizing, taint tracking, attenuation, token exchange, use-time checks, risk tiers, cumulative budgets, qualified tool names, signed data-only artifacts, retrieval trust tiers, call-graph budgets, protected controls |

## Quick start

```bash
git clone https://github.com/akashtalole/The-Azure-Skills-Expedition.git
cd The-Azure-Skills-Expedition
python -m camps.base_camp      # one camp
python -m camps.summit         # every attack, vulnerable vs. secure
python -m camps.advanced       # 14 advanced attacks against the camp-level defenses
python -m camps.advanced.fuzz  # one payload, seven encodings, which layers hold
python -m camps.ctf list       # capture the flag: write the payload yourself
python -m expedition.scan src  # scan your own agent code (text, json or SARIF)
python -m camps.summit --telemetry spans.jsonl && python -m expedition.detections spans.jsonl
```

Labs run **offline** with a deterministic scripted model: no API key, no Azure subscription, no cost. Add `--live` to run against Claude on Microsoft Foundry and Azure AI Content Safety (see [Prerequisites](https://akashtalole.github.io/The-Azure-Skills-Expedition/prerequisites/)).

## Repository layout

```text
camps/                  one Python package per camp (vulnerable + secure agent + exploits)
  advanced/             Advanced Routes A-E and the payload fuzzer
  ctf/                  capture-the-flag challenges
expedition/             shared lab harness: agent loop, models, Prompt Shields, audit log,
                        taint tracking, telemetry, detections, static scanner
detections/             KQL rules for Log Analytics / Sentinel (Python twins are unit-tested)
docs/                   the GitHub Pages site (MkDocs Material)
  camps/                workshop guides
  guide/                OWASP Agentic Top 10 on Azure reference guide (ASI01-ASI10 + crosswalk)
  advanced/             Advanced Routes and payload fuzzer
  toolkit/              scanner, telemetry & detections, CTF
  skills/               Azure Skills integration
skills/                 agentic-security-review agent skill (Claude Code / GitHub Copilot)
tests/                  CI: every exploit must land on vulnerable and fail on secure
```

## Azure Skills

Each camp's *Production on Azure* section shows how to deploy the real controls with [Azure Skills](https://github.com/microsoft/azure-skills) in Claude Code or GitHub Copilot CLI:

```text
/plugin marketplace add microsoft/azure-skills
/plugin install azure@azure-skills
```

The repo also ships [`skills/agentic-security-review`](skills/agentic-security-review/SKILL.md), a skill that reviews agent code against all ten OWASP agentic risks with Azure remediation.

## Develop

```bash
pip install -e ".[dev]" -r requirements-docs.txt
pytest
mkdocs serve
```

GitHub Pages deploys from `.github/workflows/docs.yml` on every push to `main`. In the repository settings, set **Pages → Build and deployment → Source** to **GitHub Actions**.

## Related projects

- [Sherpa: MCP Security Summit Workshop](https://github.com/Azure-Samples/sherpa)
- [OWASP MCP Top 10 security guidance for Azure](https://github.com/microsoft/mcp-azure-security-guide)
- [Azure Skills](https://github.com/microsoft/azure-skills)
- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/)

## License

Code: [MIT](LICENSE). OWASP risk names and IDs are from the OWASP Top 10 for Agentic Applications (2026), OWASP GenAI Security Project (CC BY-SA 4.0). This is a community project, not affiliated with or endorsed by OWASP, Microsoft or Anthropic. Labs are for defensive education; all attacker domains use `.example`.
