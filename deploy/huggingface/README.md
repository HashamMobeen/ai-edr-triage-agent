---
title: AI-EDR Triage Agent
emoji: 🛡️
colorFrom: indigo
colorTo: red
sdk: docker
app_port: 7860
pinned: false
license: mit
short_description: LLM security alert triage with human approval
---

# AI-EDR Triage Agent (demo)

A security alert triage agent: it ranks endpoint alerts, explains them, maps them to MITRE
ATT&CK and proposes response actions that a human approves or rejects.

**Actions are proposals only. Nothing is executed.** All data here is synthetic.

This demo runs without a GPU. Verdicts on the ransomware story and a few other alerts were
computed with `qwen2.5:7b-instruct` on a laptop and are shown under that model's name; the
remaining alerts are triaged by the offline rule engine. Changes are lost when the Space
restarts.

Source, evaluation and how to run it with a local model:
https://github.com/HashamMobeen/ai-edr-triage-agent
