---
title: Agentic security review skill
description: A portable agent skill that reviews agent code against the OWASP Agentic Top 10 with Azure remediation.
---

# Agentic security review skill

The expedition ships an agent skill, [`skills/agentic-security-review/SKILL.md`](https://github.com/akashtalole/The-Azure-Skills-Expedition/blob/main/skills/agentic-security-review/SKILL.md), that reviews an agent's code and configuration against all ten OWASP agentic risks and recommends Azure controls for each finding.

It complements the [mcp-implementation-security-review](https://github.com/microsoft/mcp-azure-security-guide/tree/main/skills) skill from the OWASP MCP guidance for Azure: use that one for MCP servers and clients, and this one for the agent that uses them.

## What it checks

22 checks across ASI01&ndash;ASI10, plus 11 advanced checks (ADV-01&ndash;ADV-11) from the [Advanced Routes](../advanced/index.md), for example:

| Check | Looks for |
|---|---|
| ASI01-b | Tools bound to the user's intent *outside* the model |
| ASI03-a | A per-agent identity instead of shared service keys |
| ASI05-a | `eval`/`exec` on model output in the agent's process |
| ASI06-a | Memory partitioned per tenant and user |
| ASI07-b | Anti-replay and schema validation on agent messages |
| ASI09-a | Approval prompts built from the actual action, not the model's story |

Every finding cites file and line evidence and an Azure fix.

## Install

=== "Claude Code (project)"

    ```bash
    mkdir -p .claude/skills
    cp -r skills/agentic-security-review .claude/skills/
    ```

=== "Claude Code (personal)"

    ```bash
    mkdir -p ~/.claude/skills
    cp -r skills/agentic-security-review ~/.claude/skills/
    ```

=== "GitHub Copilot"

    ```bash
    mkdir -p .github/skills
    cp -r skills/agentic-security-review .github/skills/
    ```

## Use

```text
Review ./src/agent for agentic security issues against the OWASP Agentic Top 10.
```

Try it on this repository's labs: ask it to review `camps/base_camp/lab.py` and compare its findings for the vulnerable and secure variants.

!!! tip "Pair it with Azure Skills"
    After the review, ask your coding agent to fix findings with [Azure Skills](index.md): *"Fix finding 1 by moving code execution to Container Apps dynamic sessions with azure-prepare, then run azure-validate."*
