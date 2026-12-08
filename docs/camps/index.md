---
title: The Journey
description: Seven camps and a summit, one OWASP agentic risk group at a time.
---

# The Journey

The expedition climbs from an agent that trusts everything to an agent that is safe even when its model is fooled.

```mermaid
flowchart TD
  B[Base Camp<br/>ASI01 Goal Hijack] --> C1[Camp 1<br/>ASI03 Identity]
  C1 --> C2[Camp 2<br/>ASI02 Tools · ASI04 Supply chain]
  C2 --> C3[Camp 3<br/>ASI06 Memory]
  C3 --> C4[Camp 4<br/>ASI05 Code execution]
  C4 --> C5[Camp 5<br/>ASI07 Inter-agent · ASI08 Cascades]
  C5 --> C6[Camp 6<br/>ASI09 Human trust · ASI10 Rogue agents]
  C6 --> S((Summit))
```

## How every camp works

| Step | You do | Command |
|---|---|---|
| 1. **Exploit** | Run the attack against the vulnerable agent and watch it land. | `python -m camps.<camp> --variant vulnerable` |
| 2. **Understand** | Read the vulnerable code and the OWASP risk it maps to. | Open `camps/<camp>/lab.py` |
| 3. **Fix** | Study the secure controls in the same file and how they map to Azure. | |
| 4. **Validate** | Run the attack against the secure agent. It must fail. | `python -m camps.<camp> --variant secure` |
| 5. **Deploy** | Put the production-grade Azure control in place, with Azure Skills to help. | See each camp's *Production on Azure* section |

## Camp map

| Camp | Module | OWASP risks | Azure services |
|---|---|---|---|
| [Base Camp](base-camp.md) | `camps.base_camp` | ASI01 | Prompt Shields, Foundry guardrails |
| [Camp 1](camp1-identity.md) | `camps.camp1_identity` | ASI03 | Entra Agent ID, managed identity, Key Vault, RBAC |
| [Camp 2](camp2-tools.md) | `camps.camp2_tools` | ASI02, ASI04 | API Management AI gateway, API Center, Azure Firewall |
| [Camp 3](camp3-memory.md) | `camps.camp3_memory` | ASI06 | Cosmos DB, AI Search security trimming, Prompt Shields |
| [Camp 4](camp4-code.md) | `camps.camp4_code` | ASI05 | Container Apps dynamic sessions |
| [Camp 5](camp5-multiagent.md) | `camps.camp5_multiagent` | ASI07, ASI08 | Service Bus, Entra workload identities, Key Vault keys |
| [Camp 6](camp6-oversight.md) | `camps.camp6_oversight` | ASI09, ASI10 | Azure Monitor, Sentinel, Defender for Cloud, immutable storage |
| [Summit](summit.md) | `camps.summit` | All | All of the above |

## The lab harness in one minute

All camps share a small library in `expedition/`:

- `expedition/agent.py` &mdash; a hand-written agent loop with three hooks: **guard** (before each tool call), **result_filter** (before tool output re-enters the context) and **audit**.
- `expedition/model.py` &mdash; the offline `ScriptedModel` and the live `ClaudeModel` (Microsoft Foundry or the Claude API).
- `expedition/prompt_shields.py` &mdash; Azure AI Content Safety Prompt Shields, with an offline heuristic.
- `expedition/audit.py` &mdash; a hash-chained, tamper-evident audit log.

```mermaid
sequenceDiagram
  participant U as User
  participant L as Agent loop
  participant M as Model (Claude)
  participant G as Guard (policy)
  participant T as Tool
  U->>L: goal
  L->>M: messages + tools
  M-->>L: tool_use
  L->>G: allowed?
  G-->>L: allow / deny
  L->>T: call (if allowed)
  T-->>L: result
  L->>L: result_filter (Prompt Shields, spotlighting)
  L->>M: tool_result
  M-->>L: final answer
```

!!! tip "Finished the Summit?"
    The [Advanced Routes](../advanced/index.md) attack the secure agents you build here, with 11 attacks that get past the camp-level defenses.
