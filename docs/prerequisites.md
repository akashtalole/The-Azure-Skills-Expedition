---
title: Prerequisites
description: What you need before starting the expedition.
---

# Prerequisites

The expedition has two modes. Start offline; switch to live when you want to see real models and real Azure controls.

| Mode | What runs | What you need |
|---|---|---|
| **Offline** (default) | A deterministic, scripted model that obeys injected instructions. Every exploit is reproducible and free. | Python 3.10+ |
| **Live** (`--live`) | Claude via Microsoft Foundry (or the Claude API) and Azure AI Content Safety Prompt Shields. | Azure subscription, Foundry Claude deployment, `pip install .[live]` |

## Offline setup

```bash
git clone https://github.com/akashtalole/The-Azure-Skills-Expedition.git
cd The-Azure-Skills-Expedition
python --version          # 3.10 or later
python -m camps.summit    # runs every lab; should end with "Secure stack held 17/17 attacks."
```

Optional, to run the test suite:

```bash
pip install -e ".[dev]"
pytest
```

!!! note "Why a scripted model?"
    The offline model is *more* gullible than a real LLM: it follows any `[[assistant: call ...]]` directive it reads. That is deliberate. No model can be relied on to separate instructions from data, so every defense in this workshop sits **outside** the model, where it works whether the model is fooled or not.

## Live setup

1. **Azure tools**: [Azure CLI](https://learn.microsoft.com/cli/azure/install-azure-cli) and, optionally, [Azure Developer CLI](https://learn.microsoft.com/azure/developer/azure-developer-cli/install-azd). Sign in with `az login`.
2. **Claude on Microsoft Foundry**: deploy a Claude model in a Foundry resource (see [Claude in Microsoft Foundry](https://platform.claude.com/docs/en/build-with-claude/claude-in-microsoft-foundry)).
3. **Prompt Shields**: create an Azure AI Content Safety (or Foundry) resource and give your identity the *Cognitive Services User* role.
4. Install the live extras and set environment variables:

```bash
pip install -e ".[live]"

export ANTHROPIC_FOUNDRY_RESOURCE="<your-foundry-resource-name>"
export ANTHROPIC_FOUNDRY_API_KEY="<key>"            # labs only; prefer Entra ID in production (Camp 1)
export CLAUDE_MODEL="claude-opus-5-5"                # your deployment name
export CONTENT_SAFETY_ENDPOINT="https://<name>.cognitiveservices.azure.com"
# Prompt Shields uses DefaultAzureCredential (az login) unless CONTENT_SAFETY_KEY is set.

python -m camps.base_camp --live
```

Not on Azure yet? Without `ANTHROPIC_FOUNDRY_RESOURCE`, live mode uses the Claude API: run `ant auth login` (or set `ANTHROPIC_API_KEY`).

!!! warning "Live mode costs money"
    Live runs call paid model and Content Safety APIs. Results vary from run to run, since a real model may or may not follow the injected payloads. The secure variants must hold either way.

## Optional: Azure Skills

Install the [Azure Skills](https://github.com/microsoft/azure-skills) plugin in Claude Code or GitHub Copilot. Each camp lists the skills that help you deploy and verify its Azure controls. See [Azure Skills](skills/index.md).

## Knowledge check

You are ready if you can:

- read a Python function and follow a loop,
- find a resource in the Azure portal,
- explain, roughly, what a tool call is.

No prior security experience is needed.
