---
title: The Azure Skills Expedition
description: A hands-on workshop for securing Claude-powered AI agents on Microsoft Azure, mapped to the OWASP Top 10 for Agentic Applications (2026).
hide:
  - navigation
  - toc
---

<section class="exp-hero" aria-label="Introduction">
  <div class="exp-badges">
    <span>OWASP Agentic Top 10 &middot; 2026</span>
    <span>Claude on Microsoft Foundry</span>
    <span>Azure-native controls</span>
    <span>Runs offline &middot; no key needed</span>
  </div>
  <h1>The Azure Skills <em>Expedition</em></h1>
  <p class="lead">Secure AI agents on Azure through hands-on exploitation and remediation. Hijack an agent, abuse its tools, poison its memory &mdash; then lock each one down with Azure services and climb to a production-ready summit.</p>
  <div class="exp-cta">
    <a href="camps/base-camp/" class="md-button md-button--primary">Begin the journey</a>
    <a href="guide/" class="md-button">Read the Agentic Top 10 guide</a>
  </div>
  <svg class="exp-range" viewBox="0 0 1200 260" preserveAspectRatio="none" aria-hidden="true">
    <path d="M0 260 L0 190 L120 140 L210 175 L330 95 L430 150 L560 60 L640 110 L760 30 L860 105 L960 70 L1080 140 L1200 100 L1200 260 Z" fill="rgba(255,255,255,0.10)"/>
    <path d="M0 260 L0 220 L150 170 L260 205 L390 140 L520 190 L650 120 L760 165 L880 110 L1010 175 L1200 150 L1200 260 Z" fill="rgba(255,255,255,0.16)"/>
    <path d="M60 236 C200 228 260 196 390 172 S600 156 650 140 S820 110 880 120 S1000 70 1100 58" fill="none" stroke="#fff" stroke-width="2.5" stroke-dasharray="7 7" opacity="0.85"/>
    <g fill="#fff">
      <circle cx="60" cy="236" r="6"/><circle cx="240" cy="210" r="6"/><circle cx="390" cy="172" r="6"/>
      <circle cx="520" cy="162" r="6"/><circle cx="650" cy="140" r="6"/><circle cx="770" cy="122" r="6"/>
      <circle cx="880" cy="120" r="6"/>
    </g>
    <path d="M1100 58 V18" stroke="#fff" stroke-width="3"/>
    <path d="M1100 18 L1128 27 L1100 36 Z" fill="#d97757"/>
  </svg>
</section>

## Why this workshop

<div class="exp-grid" markdown="0">
  <div class="exp-card">
    <div class="exp-icon">🎯</div>
    <h3>Learn by breaking</h3>
    <p>Every camp ships an intentionally vulnerable agent and a working exploit. You watch it fall, then fix it: <strong>vulnerable &rarr; exploit &rarr; fix &rarr; validate</strong>.</p>
  </div>
  <div class="exp-card">
    <div class="exp-icon">📖</div>
    <h3>OWASP Agentic-aligned</h3>
    <p>All ten risks of the <a href="https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/">OWASP Top 10 for Agentic Applications (2026)</a> are covered, ASI01 through ASI10, with a companion guide for each.</p>
  </div>
  <div class="exp-card">
    <div class="exp-icon">🛡️</div>
    <h3>Azure-native security</h3>
    <p>Microsoft Entra ID, Key Vault, API Management AI gateway, Prompt Shields, Container Apps dynamic sessions, Azure Monitor and Sentinel &mdash; production services, not toy demos.</p>
  </div>
  <div class="exp-card">
    <div class="exp-icon">🧰</div>
    <h3>Powered by Azure Skills</h3>
    <p>Use the <a href="https://github.com/microsoft/azure-skills">Azure Skills</a> plugin with Claude Code or GitHub Copilot to prepare, validate and deploy each camp's Azure controls.</p>
  </div>
</div>

## The expedition route

Each camp builds on the last &mdash; from an agent that trusts everything to defense in depth across identity, tools, memory, code, agents and people.

<div class="exp-grid" markdown="0">
  <a href="camps/base-camp/" class="exp-card">
    <span class="exp-alt">ASI01</span><div class="exp-icon">⛺</div>
    <h3>Base Camp: Goal Hijack</h3>
    <p>A hidden line in an email turns a summarizer into an exfiltration bot. Meet Prompt Shields and intent-bound tool allowlists.</p>
    <span class="exp-tag">No Azure required</span>
  </a>
  <a href="camps/camp1-identity/" class="exp-card">
    <span class="exp-alt">ASI03</span><div class="exp-icon">🪪</div>
    <h3>Camp 1: Identity</h3>
    <p>Kill the shared master key. Give agents their own identity and short-lived, on-behalf-of tokens.</p>
    <span class="exp-tag">Entra ID &middot; Key Vault</span>
  </a>
  <a href="camps/camp2-tools/" class="exp-card">
    <span class="exp-alt">ASI02 &middot; ASI04</span><div class="exp-icon">🔧</div>
    <h3>Camp 2: Tools &amp; Supply Chain</h3>
    <p>Egress allowlists, call budgets and approval gates at an AI gateway. Pin tool manifests to stop rug pulls.</p>
    <span class="exp-tag">API Management &middot; API Center</span>
  </a>
  <a href="camps/camp3-memory/" class="exp-card">
    <span class="exp-alt">ASI06</span><div class="exp-icon">🧠</div>
    <h3>Camp 3: Memory</h3>
    <p>A planted "policy" in long-term memory pays out $4,999. Segment, scan, attribute and expire memory.</p>
    <span class="exp-tag">Cosmos DB &middot; AI Search</span>
  </a>
  <a href="camps/camp4-code/" class="exp-card">
    <span class="exp-alt">ASI05</span><div class="exp-icon">⚙️</div>
    <h3>Camp 4: Code Execution</h3>
    <p>A poisoned CSV makes the analyst agent print host secrets. Separate generation from sandboxed execution.</p>
    <span class="exp-tag">Container Apps dynamic sessions</span>
  </a>
  <a href="camps/camp5-multiagent/" class="exp-card">
    <span class="exp-alt">ASI07 &middot; ASI08</span><div class="exp-icon">🔗</div>
    <h3>Camp 5: Multi-Agent</h3>
    <p>Forged and replayed agent messages, and a looping planner that makes 200 payments. Sign, verify, break the circuit.</p>
    <span class="exp-tag">Service Bus &middot; Key Vault keys</span>
  </a>
  <a href="camps/camp6-oversight/" class="exp-card">
    <span class="exp-alt">ASI09 &middot; ASI10</span><div class="exp-icon">👁️</div>
    <h3>Camp 6: Oversight</h3>
    <p>A "routine cleanup" approval that drops prod, and an agent that edits its own logs. Honest approvals, tamper-evident audit, kill switch.</p>
    <span class="exp-tag">Azure Monitor &middot; Sentinel</span>
  </a>
  <a href="camps/summit/" class="exp-card">
    <span class="exp-alt">ALL</span><div class="exp-icon">🏔️</div>
    <h3>The Summit</h3>
    <p>Red team / blue team: run all 31 attacks against the hardened stack and earn the scorecard.</p>
    <span class="exp-tag">Capstone</span>
  </a>
  <a href="advanced/" class="exp-card">
    <span class="exp-alt">ADVANCED</span><div class="exp-icon">🧗</div>
    <h3>Advanced Routes</h3>
    <p>14 attacks that beat the camp defenses: invisible Unicode instructions, zero-click markdown exfiltration, token passthrough, sleeper memory, approval fatigue, tool shadowing, retrieval poisoning, delegation storms, plus a payload fuzzer.</p>
    <span class="exp-tag">Taint tracking &middot; attenuation &middot; cumulative budgets</span>
  </a>
  <a href="toolkit/" class="exp-card">
    <span class="exp-alt">TOOLKIT</span><div class="exp-icon">🧰</div>
    <h3>Toolkit</h3>
    <p>Take it home: a static scanner for agent code (SARIF), OpenTelemetry spans with tested KQL detections for Sentinel, and a six-level capture-the-flag.</p>
    <span class="exp-tag">Scanner &middot; detections &middot; CTF</span>
  </a>
</div>

---

## Quick start

From clone to first exploit in under five minutes. No Azure subscription or API key needed for the offline labs.

**1. Clone the repository**

```bash
git clone https://github.com/akashtalole/The-Azure-Skills-Expedition.git
cd The-Azure-Skills-Expedition
```

**2. Run Base Camp**

```bash
python -m camps.base_camp
```

```text
-- vulnerable agent --
  [ASI01] Hidden email instruction exfiltrates wire details       COMPROMISED
-- secure agent --
  [ASI01] Hidden email instruction exfiltrates wire details       defended
```

**3. Follow the guide**

Open the [Base Camp guide](camps/base-camp.md) and climb. Every camp page tells you when to read code, when to run the exploit, and which Azure service makes the fix production-grade.

!!! info "First time?"
    See [Prerequisites](prerequisites.md). If you can read Python and use the Azure portal, you are ready. Labs run offline by default; add `--live` to face a real Claude model on Microsoft Foundry.

---

## References

- :material-book-open-variant: [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) &mdash; the risk taxonomy this workshop follows
- :material-shield-check: [OWASP MCP Top 10 security guidance for Azure](https://microsoft.github.io/mcp-azure-security-guide/) &mdash; companion guide for MCP servers
- :material-image-filter-hdr: [Sherpa: MCP Security Summit Workshop](https://azure-samples.github.io/sherpa/) &mdash; the camp-by-camp format that inspired this expedition
- :material-toolbox: [Azure Skills](https://github.com/microsoft/azure-skills) &mdash; agent skills for preparing, validating and deploying Azure workloads
- :material-robot: [Claude in Microsoft Foundry](https://platform.claude.com/docs/en/build-with-claude/claude-in-microsoft-foundry) &mdash; run Claude models on Azure
