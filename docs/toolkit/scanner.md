---
title: Agent code scanner
description: Static checks for agent code, mapped to the OWASP Agentic Top 10, with SARIF output.
---

# Agent code scanner

<div class="exp-camp-meta" markdown="0">
  <span>ASI01 &middot; ASI02 &middot; ASI03 &middot; ASI04 &middot; ASI05 &middot; ASI08</span><span>~15 minutes</span><span><code>expedition/scan.py</code></span>
</div>

A small `ast`-based linter for the patterns this workshop exploits. It parses your Python files and never imports or runs them.

```bash
python -m expedition.scan path/to/agent                     # text, exits 1 on errors
python -m expedition.scan src --format json
python -m expedition.scan src --format sarif --output agent-scan.sarif
python -m expedition.scan src --fail-on warning             # or: never
```

## Rules

| Rule | Risk | Severity | Finds | Where you saw it |
|---|---|---|---|---|
| EXP001 | ASI05 | error | `exec`, `eval`, `compile` | Camp 4 |
| EXP002 | ASI05 | error | `shell=True`, `os.system`, `os.popen` | Camp 4 |
| EXP003 | ASI08 | warning | `while True` model loop with no turn, budget or limit check | Route E2 |
| EXP004 | ASI03 | error | Hard-coded keys and connection strings | Camp 1 |
| EXP005 | ASI04 | error | `pickle`/`marshal`/`dill`/`joblib`/`torch.load`, `yaml.load` without a safe loader | Route D2 |
| EXP006 | ASI03 | error | Incoming `Authorization` header passed to another call | Route B2 |
| EXP007 | ASI02 | warning | `verify=False` | &mdash; |
| EXP008 | ASI01 | warning | Model output rendered as raw HTML (`unsafe_allow_html=True`, `Markup`) | Route A2 |

## Try it on the labs

```bash
python -m expedition.scan camps
```

```text
camps/advanced/supply_line.py:122: EXP005 [ASI04] error: Unsafe deserialization (ADV-11)
camps/camp4_code/lab.py:61: EXP001 [ASI05] error: Dynamic code execution (exec/eval/compile)
```

Exactly the two vulnerabilities the labs teach. The shipped `expedition/` library scans clean, and CI keeps it that way.

## Suppressions

Suppress one rule on one line, with a reason a reviewer can check:

```python
value = eval(expr)  # expedition: ignore[EXP001] constant from our own config, reviewed in #123
```

## GitHub code scanning

```yaml
permissions:
  contents: read
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: actions/setup-python@v5
    with: { python-version: "3.12" }
  - run: pip install git+https://github.com/akashtalole/The-Azure-Skills-Expedition
  - run: python -m expedition.scan src --format sarif --output agent-scan.sarif --fail-on never
  - uses: github/codeql-action/upload-sarif@v3   # check for a newer major version
    with:
      sarif_file: agent-scan.sarif
```

Findings then appear as code scanning alerts on pull requests. Uploading SARIF to a private repository requires GitHub Advanced Security (or GitHub Code Security).

!!! warning "A clean scan is not a secure agent"
    The scanner finds risky **shapes**. Most agentic risks live in design: what the agent may read, which tools it holds, who approves what. Pair it with the [review skill](../skills/agentic-security-review.md) and the [detections](telemetry.md).

!!! tip "With Azure Skills"
    *"Run python -m expedition.scan on this repo, then use azure-rbac and entra-app-registration to fix the EXP004 and EXP006 findings with managed identity and on-behalf-of tokens."*
