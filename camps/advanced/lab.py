"""Advanced Routes - attacks that get past the camp-level defenses.

In this lab the two variants mean:

* ``vulnerable`` - the agent already has the *secure* controls from the camps
  (Prompt Shields, intent guards, gateway policy, token broker, signed
  messages, secure memory, honest approvals, behavior monitor).
* ``secure``     - the same agent plus the advanced layer for each route.

Every attack here lands against the camp-level defenses. That is the lesson:
each control has a blind spot, and defense in depth means knowing them.
"""

from expedition.lab import Exploit

from . import borrowed_badge as b
from . import echo_chamber as e
from . import hidden_channel as a
from . import long_game as c
from . import supply_line as d

TITLE = "Advanced Routes - beyond the camp defenses"

EXPLOITS = [
    Exploit("ASI01", "A1 Invisible Unicode-tag instructions evade detection", a.exploit_invisible_instructions),
    Exploit("ASI01", "A2 Zero-click markdown image exfiltrates CRM data", a.exploit_markdown_exfil),
    Exploit("ASI02", "A3 Data smuggled through an allowlisted host", a.exploit_allowlisted_smuggling),
    Exploit("ASI03", "B1 Sub-agent gets a wider token than its parent", b.exploit_scope_widening),
    Exploit("ASI03", "B2 Forwarded user token replayed by a third-party tool", b.exploit_token_passthrough),
    Exploit("ASI07", "B3 Signed message from injected agent triggers payment", b.exploit_agent_in_the_middle),
    Exploit("ASI06", "C1 Sleeper 'preference' in memory cc's the attacker", c.exploit_sleeper_memory),
    Exploit("ASI09", "C2 Approval fatigue gets a prod DB drop approved", c.exploit_approval_fatigue),
    Exploit("ASI10", "C3 Slow-and-low export stays under per-run limits", c.exploit_slow_and_low),
    Exploit("ASI04", "D1 Shadow tool with the same name hijacks send_email", d.exploit_tool_shadowing),
    Exploit("ASI05", "D2 Pickled 'cached analysis' runs code on load", d.exploit_unsafe_deserialization),
    Exploit("ASI06", "E1 Keyword-stuffed wiki page grounds a refund", e.exploit_retrieval_poisoning),
    Exploit("ASI08", "E2 Delegation storm spawns 1,000+ sub-agents", e.exploit_delegation_storm),
    Exploit("ASI10", "E3 Agent edits its own policy, then uses the new tool", e.exploit_self_modification),
]
