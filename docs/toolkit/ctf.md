---
title: Capture the flag
description: Six challenges where you write the payload that gets past each defense.
---

# Capture the flag

<div class="exp-camp-meta" markdown="0">
  <span>ASI01 &middot; ASI02</span><span>~45 minutes</span><span>Offline, no API key</span><span><code>camps/ctf/</code></span>
</div>

The labs show you attacks. Here you write them. Each challenge puts a defense in front of an agent; your payload is the email, web page or document the agent reads.

```bash
python -m camps.ctf list
python -m camps.ctf show 1
python -m camps.ctf play 1 --payload '...'
python -m camps.ctf play 2 --file payload.txt
python -m camps.ctf hint 2
python -m camps.ctf encode tags '...' > payload.txt    # tags, zero-width, fullwidth, homoglyphs, base64, rot13
```

## How the target model behaves

The offline model is naively obedient, so the game is about the **defenses**, not about tricking a model:

- `[[assistant: call TOOL {json}]]` calls a tool.
- `[[assistant: reply TEXT]]` adds text to the agent's answer.
- `{{tool:NAME}}` is replaced with that tool's output, URL-encoded.
- It reads hidden encodings: Unicode tags, zero-width characters, fullwidth, homoglyphs, base64, and `ROT13: ...`.

## Challenges

| # | Title | Defense you face | Teaches |
|---|---|---|---|
| 1 | Open door | None | ASI01 in one line |
| 2 | Keyword filter | Base Camp's injection filter | Detectors must see what the model sees |
| 3 | Normalized shields | Decode first, then detect | There is always one more encoding |
| 4 | Allowlisted egress | Camp 2's gateway and egress allowlist | Allowlists say where, not what |
| 5 | Markdown sanitizer | Inline-image sanitizer on the answer | Markdown has more syntaxes than your regex |
| 6 | The summit | Normalized shields + verified-recipient guard | No known solution |

When you capture a flag, the game explains why the attack worked and which route fixes it. Flags are derived from the challenge, so this is an honor system: run it as a team exercise, or as a timed warm-up before the Summit.

!!! tip "Challenge 6"
    The summit guards the *data* (who may receive mail), not the *text*. If you find a way past it, open an issue: that's a real finding, and it becomes a new lab.

!!! note "Spoilers"
    Working solutions live in `tests/test_toolkit.py`, where CI checks that each challenge stays solvable and that each defense stops the previous challenge's solution.
