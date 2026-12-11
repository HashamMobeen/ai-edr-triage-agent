# Architecture

```mermaid
flowchart TD
    G[Synthetic generator<br/>seeded scenarios] --> I[Ingest and normalise]
    E[ai-edr-system importer<br/>read-only SQLite] --> I
    I --> DB[(SQLite<br/>alerts, results,<br/>actions, decisions)]
    DB --> EN[Enrichment<br/>process tree, rules, indicators,<br/>MITRE keywords, payload decoding]
    EN --> P[Prompt<br/>trusted enrichment +<br/>delimited untrusted alert data]
    P --> L[LLM provider<br/>Ollama / OpenAI-compatible / Anthropic]
    L --> V[Validate and guardrails<br/>schema, technique ids, evidence quotes,<br/>confidence cap, injection floor, action targets]
    V -->|ok| R[TriageResult + pending ProposedActions]
    V -->|invalid after one retry| H[needs_human]
    R --> DB
    H --> DB
    DB --> API[FastAPI]
    API --> UI[Web UI<br/>queue, detail, approve/reject, audit log]
    UI -->|decision row only| DB
```

## Components

| Path | Responsibility |
|---|---|
| `src/triage/models.py` | Pydantic schemas: `Alert`, `TriageResult`, `ProposedAction`, `Decision` and the `ModelVerdict` the model must return. |
| `src/triage/db.py` | SQLite storage. Decisions are append-only, enforced by triggers. |
| `src/triage/generator/` | Seeded scenarios with ground-truth labels, the 12-alert ransomware story and the 60-alert evaluation set. |
| `src/triage/importers/ai_edr.py` | Maps `events` rows from ai-edr-system into alerts. Opens the source read-only. |
| `src/triage/data/` | MITRE ATT&CK subset (built from the official STIX data) and synthetic indicator lists. |
| `src/triage/agent/enrichment.py` | Deterministic flags, rule score, candidate techniques and suggested actions. |
| `src/triage/agent/guardrails.py` | Sanitising, injection detection, and checks on the model's verdict. |
| `src/triage/agent/prompts.py` | System prompt and the delimited data blocks. |
| `src/triage/agent/pipeline.py` | Enrich, prompt, call, validate, guard, store. |
| `src/triage/agent/tools.py` | `lookup_mitre`, `get_process_context`, `check_indicator`, `draft_response`. |
| `src/triage/llm/` | Provider interface, providers, retry helper and factory. |
| `src/triage/rules/baseline.py` | Rule-only triage used as the evaluation reference. |
| `src/triage/api/`, `src/triage/ui/` | FastAPI routes and Jinja2/HTMX templates. |
| `src/triage/api/auth.py` | Optional analyst key for every route that changes state. |
| `src/triage/api/webhook.py` | Decision events for other systems, and the mock receiver. |
| `src/triage/demo.py` | Demo seeding with saved model verdicts, and their export. |
| `deploy/huggingface/` | Docker Space for the public demo. |
| `eval/` | Labelled set, runner and report generator. |

## One alert through the pipeline

1. **Context.** `get_process_context` finds other alerts on the same host within 30 minutes and
   extends the process chain (for example `winword.exe → powershell.exe → schtasks.exe`).
2. **Enrichment.** Pure Python. Encoded PowerShell is decoded; rules add weighted flags
   (office app spawning a shell, LSASS dump, shadow-copy deletion, known-bad IP, ...);
   the score maps to a rule severity; ATT&CK candidates come from rule hits and keywords.
3. **Prompt.** The system prompt states the rules, severity definitions and schema. The user
   message holds `<enrichment>` (trusted), `<alert_data>` and `<related_activity>`
   (untrusted). Alert values are one line each, control and bidi characters removed, angle
   brackets replaced so they cannot close a delimiter, and truncated.
4. **Model call.** Constrained JSON (Ollama `format`, OpenAI `json_schema`, Anthropic forced
   tool call). One retry on timeout, unparseable JSON or schema errors, with the error in
   the retry message.
5. **Guardrails.**
   - technique ids not in the bundled subset are removed;
   - evidence quotes that do not appear in the alert are removed;
   - when the alert contains text that tries to instruct the model, the attempt is quoted
     in the evidence and the severity may not fall more than one level below the rules;
   - confidence below the threshold caps severity at medium;
   - action targets must be values from the alert, and containment needs at least medium.
6. **Store.** The result is saved and each proposal becomes a `pending` action. If the model
   failed, the alert is stored as `needs_human` with the rule severity and no actions.

## Safety properties

- No code path executes a response action. Approval writes one `decisions` row and changes
  the action's status; the only other effect is an optional webhook notification marked
  `"executed": false`, sent after the decision is stored.
- With `APP_API_KEY` set, triage, decisions and data loading need the key; the login cookie
  is HttpOnly and SameSite=Lax, and the login page only redirects to paths on the same site.
- The `decisions` table rejects updates and deletes at the database level.
- Labels used for evaluation (`label_severity`, `label_technique`, `scenario_id`) are never
  placed in a prompt; a test checks this.
- All data is synthetic. External IPs use RFC 5737 documentation ranges.
