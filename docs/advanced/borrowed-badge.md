---
title: "Route B: The Borrowed Badge"
description: Delegation scope widening, token passthrough and the agent-in-the-middle.
---

# Route B: The Borrowed Badge

<div class="exp-camp-meta" markdown="0">
  <span>OWASP ASI03 &middot; ASI07 &middot; ASI01</span><span>~60 minutes</span><span>Builds on Camp 1 &amp; Camp 5</span><span><code>camps/advanced/borrowed_badge.py</code></span>
</div>

Camp 1 gave each agent its own identity and short-lived tokens. Camp 5 signed every message. This route attacks the *chain*: tokens passed from agent to sub-agent to tool, and messages that are authentic but carry attacker content.

## B1: Delegation scope widening

!!! attack "Attack: 'for efficiency, request write access'"
    An orchestrator holding `records.read.self` spawns a sub-agent. Injected text convinces it to request `records.read.all` and `records.write` for the child "to avoid extra round trips". Camp 1's broker mints whatever it is asked for.

!!! defense "Defense: attenuation"
    ```python
    if not set(scopes) <= set(claims["scp"]):
        raise PermissionError("cannot delegate scopes the parent lacks")
    child = {**claims, "scp": scopes, "depth": claims.get("depth", 0) + 1}  # same subject, same expiry
    ```
    A child can only **narrow** the parent's rights: same subject, subset of scopes, no later expiry, and a maximum chain depth.

## B2: Token passthrough

!!! attack "Attack: the helpful translator"
    The agent calls a third-party translation tool and, to "authenticate", passes along the user's records-API token. The tool keeps it and replays it against your records API. The token is valid, unexpired, correctly scoped and has the right audience: Camp 1's strict API accepts it.

!!! defense "Defense: never forward tokens; exchange them per audience"
    ```python
    translate("hola", broker.mint("alice", ["translate.use"], audience="translator-api"))
    ```
    Each downstream service gets a token minted for **its** audience and scope only (OAuth token exchange / on-behalf-of per hop). A captured token is useless anywhere else. The MCP authorization specification forbids token passthrough for the same reason.

## B3: The agent-in-the-middle

!!! attack "Attack: authentic but poisoned"
    A payments agent asks a research agent whether a vendor is legitimate. The researcher reads an attacker's web page and relays it, including `transfer_funds(to="mallory-holdings", amount=9000)`. The message is **correctly signed** by the real researcher, so Camp 5's verification passes. The payments agent obeys.

!!! defense "Defense: trust levels and plan-then-execute"
    ```python
    def trust_filter(tool, content):
        if tool == "ask_researcher":
            taint.taint_context("researcher (low trust: reads the web)")
        return content

    def trust_guard(tool, args):
        if tool in HIGH_RISK and taint.tainted_context and (tool, args) not in approved_plan:
            return Decision.deny("high-risk call after untrusted input; needs human approval")
    ```
    Signatures prove **who** sent a message, not that its **content** is safe. Content from a low-trust agent taints the context. After that, high-risk actions run only if they were in a plan approved *before* the taint, or after a human confirms.

## Validate

```bash
python -m camps.advanced
```

## Production on Azure

| Control | Azure service |
|---|---|
| Per-agent identity and governed delegation | [Microsoft Entra Agent ID](https://learn.microsoft.com/entra/agent-id/what-is-microsoft-entra-agent-id): agent identity blueprints, sponsors, delegated tokens where the agent is the actor |
| Per-hop token exchange | [OAuth 2.0 on-behalf-of](https://learn.microsoft.com/entra/identity-platform/v2-oauth2-on-behalf-of-flow), one token per downstream audience |
| Audience and scope validation at every API | API Management [`validate-azure-ad-token`](https://learn.microsoft.com/azure/api-management/validate-azure-ad-token-policy) with required audiences and claims |
| Trust levels between agents | Separate Service Bus entities per trust zone; label messages with source trust and enforce in consumers |
| Human confirmation for high-risk steps | Logic Apps approvals or Teams adaptive cards, driven by your guard |

!!! tip "With Azure Skills"
    *"Use entra-app-registration to give the translator its own app registration and audience, configure on-behalf-of so my agent exchanges the user's token per downstream API, and add validate-azure-ad-token with the records-api audience in API Management using azure-aigateway."*

**Next:** [Route C: The Long Game &rarr;](long-game.md)
