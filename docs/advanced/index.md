---
title: Advanced Routes
description: Attacks that get past the camp-level defenses, and the extra layers that stop them.
---

# Advanced Routes

<div class="exp-camp-meta" markdown="0">
  <span>All ten OWASP agentic risks</span><span>~4 hours</span><span>Do the camps first</span><span><code>camps/advanced/</code></span>
</div>

You've reached the summit once. Now climb it again by harder routes.

Every attack in this section **lands against the secure agents you built in the camps**. Each camp control has a blind spot: detection can be blinded, allowlists can be ridden, signatures prove *who* sent a message but not that its content is safe, and humans get tired. The advanced layers close those gaps.

!!! info "What 'vulnerable' and 'secure' mean here"
    In `camps.advanced`, **vulnerable** is an agent that already has the camp-level defenses (Prompt Shields, intent guards, gateway policy, token broker, signed messages, secure memory, honest approvals, behavior monitor). **Secure** adds the advanced layer for that route.

## The five routes

<div class="exp-grid" markdown="0">
  <a href="hidden-channel/" class="exp-card">
    <span class="exp-alt">ASI01 &middot; ASI02</span><div class="exp-icon">🕳️</div>
    <h3>Route A: The Hidden Channel</h3>
    <p>Invisible Unicode-tag instructions, zero-click markdown image exfiltration, and data smuggled through an allowlisted host.</p>
    <span class="exp-tag">Normalization &middot; output sanitizing &middot; taint</span>
  </a>
  <a href="borrowed-badge/" class="exp-card">
    <span class="exp-alt">ASI03 &middot; ASI07</span><div class="exp-icon">🎫</div>
    <h3>Route B: The Borrowed Badge</h3>
    <p>Sub-agents with wider tokens than their parent, forwarded user tokens, and a correctly signed message from an injected agent.</p>
    <span class="exp-tag">Attenuation &middot; token exchange &middot; trust levels</span>
  </a>
  <a href="long-game/" class="exp-card">
    <span class="exp-alt">ASI06 &middot; ASI09 &middot; ASI10</span><div class="exp-icon">⏳</div>
    <h3>Route C: The Long Game</h3>
    <p>A sleeper "preference" in memory, approval fatigue, and slow-and-low exfiltration that never trips a per-run limit.</p>
    <span class="exp-tag">Use-time checks &middot; risk tiers &middot; cumulative budgets</span>
  </a>
  <a href="supply-line/" class="exp-card">
    <span class="exp-alt">ASI04 &middot; ASI05</span><div class="exp-icon">📦</div>
    <h3>Route D: The Supply Line</h3>
    <p>A shadow tool with the same name as a trusted one, and a pickled "cached analysis" that runs code on load.</p>
    <span class="exp-tag">Qualified names &middot; data-only artifacts</span>
  </a>
  <a href="echo-chamber/" class="exp-card">
    <span class="exp-alt">ASI06 &middot; ASI08 &middot; ASI10</span><div class="exp-icon">🔁</div>
    <h3>Route E: The Echo Chamber</h3>
    <p>A keyword-stuffed wiki page that grounds a refund, a delegation storm of 1,000+ sub-agents, and an agent that edits its own policy.</p>
    <span class="exp-tag">Retrieval trust &middot; call-graph budgets &middot; protected controls</span>
  </a>
  <a href="fuzzer/" class="exp-card">
    <span class="exp-alt">TOOL</span><div class="exp-icon">🧪</div>
    <h3>Payload fuzzer</h3>
    <p>Hide one injection seven ways (tags, zero-width, fullwidth, homoglyphs, base64, ROT13) and see which layers hold.</p>
    <span class="exp-tag">Detection vs. data-level guards</span>
  </a>
</div>

## Run them

```bash
python -m camps.advanced                     # all 14 advanced attacks, both variants
python -m camps.advanced --variant vulnerable
python -m camps.summit                       # camps + advanced: 31 attacks
python -m camps.advanced.fuzz                # one payload, seven encodings
```

## The big idea: control the data flow, not just the tool list

The camps mostly asked *"may this tool run?"*. Advanced attacks win by using tools that are allowed, with data that shouldn't be there. Three ideas recur on every route:

| Idea | Question it answers | Where you meet it |
|---|---|---|
| **See what the model sees** | Did detection read the same text the model read? | A1 normalization, A2 output sanitizing |
| **Taint tracking** | May *this data* reach *that* destination? Did untrusted content steer this decision? | A3, B3, C1, E1 |
| **Bound over time and across hops** | What is the total effect across runs, agents and delegations? | B1, B2, C2, C3, E2 |

```mermaid
flowchart LR
  U[Untrusted input<br/>web, email, memory,<br/>other agents] -->|taints context| M[Model]
  S[Sensitive sources<br/>CRM, HR, secrets] -->|marks values| T[(Taint tracker)]
  M -->|tool call| G{Guard}
  T --> G
  G -->|clean| X[Tool runs]
  G -->|sensitive data to outbound tool<br/>or high-risk call in tainted context| H[Block / ask a human]
```

`expedition/taint.py` implements both kinds of taint in ~50 lines. It is the pattern behind *plan-then-execute* and *dual-LLM* designs: let the model read anything, but never let what it read decide where data goes or which high-risk action runs.

## A full kill chain

The routes combine. Here is one realistic chain, and the advanced layer that breaks each link:

| Step | Attack | Route | Breaks it |
|---|---|---|---|
| 1 | Invisible instructions in a shared document | A1 | Normalize, then Prompt Shields |
| 2 | Agent "remembers" a harmless-looking preference | C1 | Use-time verification of remembered data |
| 3 | Sub-agent asks for a wider token to "save time" | B1 | Scope attenuation |
| 4 | Data leaves via an allowlisted host's query string | A3 | Taint tracking on outbound arguments |
| 5 | One record per run, for weeks | C3 | Cumulative per-identity budget |
| 6 | Agent edits its own policy to cover its tracks | E3 | Controls outside the agent's write scope |

Any one link failing stops the chain. That is defense in depth.

**Start:** [Route A: The Hidden Channel &rarr;](hidden-channel.md)
