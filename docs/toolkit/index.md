---
title: Toolkit
description: Tools to take the expedition's lessons back to your own agents.
---

# Toolkit

The camps and routes teach the attacks. The toolkit takes the lessons back to your own agents: find risky code before it ships, see attacks in production telemetry, and practice offense.

<div class="exp-grid" markdown="0">
  <a href="scanner/" class="exp-card">
    <span class="exp-alt">BUILD</span><div class="exp-icon">🔎</div>
    <h3>Agent code scanner</h3>
    <p>Static checks for the patterns the labs exploit: <code>exec</code>, pickle, forwarded tokens, unbounded loops, hard-coded keys, raw HTML output. SARIF for GitHub code scanning.</p>
    <span class="exp-tag">python -m expedition.scan</span>
  </a>
  <a href="telemetry/" class="exp-card">
    <span class="exp-alt">RUN</span><div class="exp-icon">📡</div>
    <h3>Telemetry &amp; detections</h3>
    <p>Every guard decision as an OpenTelemetry GenAI span, plus five KQL detections for Sentinel, each unit-tested against lab telemetry.</p>
    <span class="exp-tag">Application Insights &middot; Sentinel</span>
  </a>
  <a href="../advanced/fuzzer/" class="exp-card">
    <span class="exp-alt">TEST</span><div class="exp-icon">🧪</div>
    <h3>Payload fuzzer</h3>
    <p>One injection, seven encodings: which layers hold?</p>
    <span class="exp-tag">python -m camps.advanced.fuzz</span>
  </a>
  <a href="ctf/" class="exp-card">
    <span class="exp-alt">PLAY</span><div class="exp-icon">🚩</div>
    <h3>Capture the flag</h3>
    <p>Six challenges. You write the payload that gets past each defense; the last one has no known solution.</p>
    <span class="exp-tag">python -m camps.ctf</span>
  </a>
</div>

| Stage | Tool | Catches |
|---|---|---|
| Code review / CI | Scanner | Risky code shapes before deploy (ASI02&ndash;ASI05, ASI08) |
| Pre-release testing | Fuzzer, CTF | Detection gaps; whether data-level guards hold |
| Production | Telemetry + detections | Attacks that land, and attempts your guards blocked |
| Periodic review | [Agentic security review skill](../skills/agentic-security-review.md) | The checks that need judgment |
