---
title: Related projects
description: Companion workshops, guides and tools.
---

# Related projects

The expedition stands on the shoulders of these projects. Use them together.

| Project | What it is | How it relates |
|---|---|---|
| [Sherpa: MCP Security Summit Workshop](https://azure-samples.github.io/sherpa/) ([repo](https://github.com/Azure-Samples/sherpa)) | Hands-on workshop for securing MCP servers on Azure, camp by camp | The format this expedition follows. Do Sherpa for the **MCP server** side; do this expedition for the **agent** side. |
| [OWASP MCP Top 10 security guidance for Azure](https://microsoft.github.io/mcp-azure-security-guide/) ([repo](https://github.com/microsoft/mcp-azure-security-guide)) | Reference guide mapping MCP risks to Azure controls, plus an MCP security review skill | The model for this site's [guide](../guide/index.md). See the [crosswalk](../guide/crosswalk.md) for MCP &harr; agentic mappings. |
| [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/) | OWASP GenAI Security Project's agentic risk list | The taxonomy every camp and guide page follows. |
| [Azure Skills](https://github.com/microsoft/azure-skills) | Agent skills and the Azure MCP server for Claude Code, GitHub Copilot and more | Your sherpa for the *Production on Azure* sections. See [Azure Skills](../skills/index.md). |
| [Claude in Microsoft Foundry](https://platform.claude.com/docs/en/build-with-claude/claude-in-microsoft-foundry) | Run Claude models on Azure | The live model backend for the labs. |
| [Azure AI Content Safety Prompt Shields](https://learn.microsoft.com/azure/ai-services/content-safety/concepts/jailbreak-detection) | Detection of user prompt and document attacks | Base Camp and Camp 3 controls. |

## Suggested learning path

1. **Sherpa** &mdash; secure the MCP servers your agents call.
2. **The Azure Skills Expedition** &mdash; secure the agents themselves.
3. **The two guides** &mdash; keep them open during design reviews.
4. **The review skills** &mdash; run both in CI or before each release.
