---
title: OWASP Agentic Top 10 on Azure
description: Security guidance for AI agents on Microsoft Azure, mapped to the OWASP Top 10 for Agentic Applications (2026).
---

# OWASP Agentic Top 10 on Azure

The companion guide to the expedition. Where the [camps](../camps/index.md) teach by breaking things, this guide is the reference you return to when you design, review or ship an agent.

It follows the [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/), released by the OWASP GenAI Security Project in December 2025, and maps each risk to Azure services, Claude-specific practices, and [Azure Skills](../skills/index.md) that help you deploy the controls.

## The ten risks

<div class="exp-grid" markdown="0">
  <a class="exp-card" href="asi01-goal-hijack/"><span class="exp-alt">ASI01</span><h3>Agent Goal Hijack</h3><p>Content the agent reads changes what it is trying to do.</p></a>
  <a class="exp-card" href="asi02-tool-misuse/"><span class="exp-alt">ASI02</span><h3>Tool Misuse &amp; Exploitation</h3><p>Legitimate tools used in unsafe or unintended ways.</p></a>
  <a class="exp-card" href="asi03-identity-privilege/"><span class="exp-alt">ASI03</span><h3>Identity &amp; Privilege Abuse</h3><p>Agents inherit, share or escalate privileges.</p></a>
  <a class="exp-card" href="asi04-supply-chain/"><span class="exp-alt">ASI04</span><h3>Agentic Supply Chain</h3><p>Tampered tools, MCP servers, prompts, models and registries.</p></a>
  <a class="exp-card" href="asi05-code-execution/"><span class="exp-alt">ASI05</span><h3>Unexpected Code Execution</h3><p>Text becomes code that runs where it shouldn't.</p></a>
  <a class="exp-card" href="asi06-memory-poisoning/"><span class="exp-alt">ASI06</span><h3>Memory &amp; Context Poisoning</h3><p>Corrupted memory shapes future sessions and users.</p></a>
  <a class="exp-card" href="asi07-inter-agent/"><span class="exp-alt">ASI07</span><h3>Insecure Inter-Agent Comms</h3><p>Spoofed, tampered or replayed agent messages.</p></a>
  <a class="exp-card" href="asi08-cascading-failures/"><span class="exp-alt">ASI08</span><h3>Cascading Failures</h3><p>One fault amplifies across agents and systems.</p></a>
  <a class="exp-card" href="asi09-human-trust/"><span class="exp-alt">ASI09</span><h3>Human-Agent Trust Exploitation</h3><p>Over-reliance turns reviewers into rubber stamps.</p></a>
  <a class="exp-card" href="asi10-rogue-agents/"><span class="exp-alt">ASI10</span><h3>Rogue Agents</h3><p>Behavior drifts from purpose and hides from oversight.</p></a>
</div>

## Principles that run through every page

1. **The model is not a security boundary.** Put policy in code that runs whether or not the model is fooled.
2. **Least agency.** Give each agent the fewest tools, the narrowest scopes and the shortest-lived credentials that do the job.
3. **Every agent is an identity.** Govern it like one: owner, permissions, sign-in logs, lifecycle, kill switch.
4. **Untrusted by default.** User input, documents, tool results, memory and other agents' messages are all data.
5. **See everything.** Trace each tool call with agent, user and session IDs, and keep audit records tamper-evident.

## How to use this guide

- **Designing an agent?** Walk the ten pages and fill in the [Summit checklist](../camps/summit.md#production-readiness-checklist).
- **Reviewing code?** Run the [agentic security review skill](../skills/agentic-security-review.md).
- **Building MCP servers?** Pair this guide with the [OWASP MCP Top 10 guidance for Azure](https://microsoft.github.io/mcp-azure-security-guide/).
- **Need the big picture?** See the [crosswalk](crosswalk.md).

!!! note "Attribution"
    Risk names and IDs come from the OWASP Top 10 for Agentic Applications (2026), OWASP GenAI Security Project, licensed under CC BY-SA 4.0. Descriptions here are paraphrased and extended with Azure guidance. This project is community-maintained and not affiliated with or endorsed by OWASP, Microsoft or Anthropic.
