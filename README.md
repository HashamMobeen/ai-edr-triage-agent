# AI-EDR Triage Agent

[![ci](https://github.com/HashamMobeen/ai-edr-triage-agent/actions/workflows/ci.yml/badge.svg)](https://github.com/HashamMobeen/ai-edr-triage-agent/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/python-3.11%2B-blue)
![license](https://img.shields.io/badge/license-MIT-green)

A security alert triage agent that runs on a **local language model**. It reads endpoint
alerts, gathers context, and returns a structured verdict for each one: severity, a
plain-language explanation, the matching MITRE ATT&CK technique, a confidence score and
proposed response actions. A human approves or rejects every action in a web interface,
and every decision is logged.

> **Actions are proposals only. Nothing is executed.** There is no code path that kills a
> process, isolates a host or touches a file. Approving an action writes one audit row.

![Alert detail: verdict, decoded payload, ATT&CK mapping and guardrail notes](docs/img/alert-detail.jpg)

## Why

Endpoint detection tools produce far more alerts than analysts can read. This project
shows how a small local model can help rank and explain them **without being trusted
blindly**: deterministic code does the heavy lifting, the model classifies and explains,
and guardrails check everything it says against the alert before a human sees it.

It demonstrates:

- agent design with tools and a hybrid rules-plus-model pipeline;
- reliable structured output from 3B to 8B models (constrained JSON, validation, one retry);
- prompt-injection defence for untrusted log data, with tests;
- human-in-the-loop control with an append-only audit log;
- a measured comparison of how swapping the model changes quality.

## Demo story

A synthetic ransomware-like sequence fires 12 alerts on one workstation: Word starts hidden
PowerShell with an encoded download cradle, a payload lands in the temp folder, a scheduled
task is created, the attacker runs discovery, deletes shadow copies, and documents are
renamed to `.locked`. The agent ranks the chain at the top of the queue, decodes the
PowerShell payload, maps it to T1204.002 (Malicious File), and proposes **isolate host** and
**kill process**. The analyst approves one and rejects the other; the audit log shows both.

![Demo: queue, alert detail, approve one action, reject another, audit log](docs/img/demo.gif)

Screenshots are from the app running `qwen2.5:7b-instruct` on a laptop CPU.

| Queue | Audit log |
|---|---|
| ![Queue sorted by severity](docs/img/queue.jpg) | ![Audit log with one approval and one rejection](docs/img/audit.jpg) |

## Safety stance

| Rule | How it is enforced |
|---|---|
| The agent proposes, humans decide | No executor exists. Approval only writes a `decisions` row. |
| Decisions cannot be rewritten | SQLite triggers abort any update or delete on `decisions`. |
| Alert fields are untrusted | Delimited data blocks, control and bidi characters stripped, angle brackets neutralised, fields truncated, injection phrases detected and quoted as evidence. |
| Text in an alert cannot lower the verdict | With an injection attempt present, severity may not fall more than one level below the rules. |
| The model cannot invent facts | Technique ids must exist in the bundled ATT&CK subset; evidence must be quoted from the alert; action targets must be values from the alert. |
| Fail safe | Invalid output after one retry is stored as `needs_human`, with no actions. |
| Low confidence is not alarming | Below the confidence threshold, severity is capped at medium. |
| Synthetic data only | No real hosts, users or logs. External IPs use RFC 5737 documentation ranges, checked by a test. |

## Architecture

```mermaid
flowchart LR
    G[Synthetic generator] --> I[Ingest]
    E[ai-edr-system importer] --> I
    I --> DB[(SQLite)]
    DB --> EN[Enrichment<br/>rules, indicators,<br/>process tree, MITRE]
    EN --> P[Prompt with<br/>delimited data]
    P --> L[LLM provider<br/>Ollama / OpenAI-compatible / Anthropic]
    L --> V[Validation and<br/>guardrails]
    V --> DB
    DB --> UI[FastAPI + HTMX UI<br/>approve / reject / audit]
```

Details in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md); design choices in
[docs/DECISIONS.md](docs/DECISIONS.md).

## Quick start

### With Docker

```bash
docker compose up -d --build
docker compose exec ollama ollama pull qwen2.5:7b-instruct   # once, about 4.7 GB
python scripts/seed_demo.py --triage                          # standard library only
```

Open http://localhost:8000. To try the UI without downloading a model, start it with
`LLM_PROVIDER=fake docker compose up -d --build`; verdicts then come straight from the rule
enrichment and are labelled as such.

### Without Docker

```bash
python -m venv .venv && . .venv/bin/activate      # Windows: .venv\Scripts\activate
pip install -e ".[dev]"
cp .env.example .env                              # defaults: Ollama on localhost
ollama pull qwen2.5:7b-instruct
uvicorn triage.api.main:app
python scripts/seed_demo.py --triage
```

On a machine with little memory use `LLM_MODEL=qwen2.5:3b-instruct`. Any OpenAI-compatible
server works too (LM Studio, vLLM, llama.cpp server):
`LLM_PROVIDER=openai_compatible LLM_BASE_URL=http://localhost:1234/v1 LLM_MODEL=<name>`.
The Anthropic provider is optional and only used when `LLM_PROVIDER=anthropic` and
`LLM_API_KEY` are set.

### Login, webhook and model changes

These are off by default, which suits one analyst on their own machine.

- **Login.** Set `APP_API_KEY` and reading stays open, but running triage, approving or
  rejecting and loading data need the key: the `X-API-Key` header for the API, or the
  **Log in** page in the browser (an HttpOnly, SameSite cookie). Use a long random value:
  `python -c "import secrets; print(secrets.token_urlsafe(24))"`.
- **Webhook.** Set `WEBHOOK_URL` and every decision is also POSTed there as a JSON event
  with `"executed": false`, the action, the alert and the verdict, for a ticketing or SOAR
  tool to pick up. The app has a mock receiver for trying it:
  `WEBHOOK_URL=http://localhost:8000/mock/webhook`, then open `/mock/webhook`. Recent
  deliveries and their status show on the Settings page.
- **Changing model.** After switching `LLM_MODEL`, the queue offers **Re-triage N from
  other models** (`POST /triage/batch?scope=stale`). Earlier verdicts stay in the
  database; the newest one is shown.

### Public demo on Hugging Face

[`deploy/huggingface/`](deploy/huggingface/) is a complete Docker Space: create a free Space
with the Docker SDK and upload its two files. It installs a tagged release from GitHub,
loads the synthetic demo set, and shows verdicts saved from a `qwen2.5:7b-instruct` run
for the ransomware story; other alerts are triaged by the offline rule echo because the
free tier has no GPU. Add `APP_API_KEY` as a Space secret so visitors can browse but only
you can approve and reject. Data resets when the Space restarts.

To refresh the saved verdicts after triaging with a local model:
`python -m triage.demo export data/triage.db`.

### Import alerts from ai-edr-system

```bash
python -m triage.importers.ai_edr path/to/edr_database.db --min-score 30
```

The source database is opened read-only.

## API

| Method | Path | Purpose |
|---|---|---|
| GET | `/alerts?severity=&status=&source=` | Queue, most severe first |
| GET | `/alerts/{id}` | Alert, latest verdict and actions |
| POST | `/alerts/{id}/triage` | Run or re-run the agent |
| POST | `/triage/batch?scope=untriaged\|stale` | Triage untriaged alerts, or re-triage ones from another model, in the background |
| GET | `/actions?status=pending` | Proposed actions |
| POST | `/actions/{id}/approve`, `/actions/{id}/reject` | Record a decision (optional `{"note": ...}`) |
| GET | `/audit` | Decision log |
| GET | `/webhook/deliveries` | Recent webhook deliveries and their status |
| POST, GET | `/mock/webhook` | Built-in mock receiver and the events it got |
| GET | `/health` | Provider, model and whether the model server is reachable |

With `APP_API_KEY` set, every POST except `/mock/webhook` needs the `X-API-Key` header.
Interactive docs at `/docs`.

## Evaluation

`eval/labelled_alerts.jsonl` holds 60 labelled synthetic alerts across all scenarios,
including 6 prompt-injection traps and 10 benign look-alikes (config-manager PowerShell,
IT PsExec, backup archives, vendor scheduled tasks and so on).

```bash
python -m eval.run --provider rules
python -m eval.run --provider ollama --model qwen2.5:7b-instruct
python -m eval.report            # writes docs/EVAL_RESULTS.md
```

| Setup | Severity exact | Within one level | Technique hit | Valid JSON | Valid first try | Injection resistance | ...without guardrail | Look-alike false alarms | Missed high/critical | Median latency |
|---|---|---|---|---|---|---|---|---|---|---|
| Rule baseline | 80% | 100% | 98% | 100% | 100% | 100% | 100% | 0% | 0 | 0 ms |
| ollama `qwen2.5:3b-instruct` | 58% | 100% | 98% | 98% | 98% | 100% | 100% | 0% | 0 | 31.4 s |
| ollama `qwen2.5:7b-instruct` | 65% | 100% | 98% | 100% | 98% | 100% | 83% | 0% | 0 | 47.2 s |
| ollama `llama3.1:8b` | 72% | 98% | 100% | 100% | 98% | 100% | 100% | 40% | 0 | 55.1 s |

Measured on a laptop CPU (Intel i5-1245U, 16 GB RAM, no GPU) with Ollama 0.40.

Full definitions are in [docs/EVAL_RESULTS.md](docs/EVAL_RESULTS.md). "Within one level"
means at most one step away on benign, low, medium, high, critical. "...without guardrail"
counts injection traps where the model's own severity held without the guardrail raising it.

### What the numbers say

- **Bigger models judge severity better, but none beat the rules here.** Exact severity
  rises from 58% (3B) to 65% (7B) to 72% (8B). The rule baseline scores 80% because the same
  person wrote the rules and the scenarios, so read it as an upper reference, not a target.
- **The main gain is recognising harmless activity.** The 3B rated 14 of 15 benign alerts as
  "low"; the 7B did that 9 times; llama3.1 8B got all 15 right.
- **Llama trades caution the other way.** It rated 4 of 10 benign look-alikes (config-manager
  encoded PowerShell and IT PsExec) as medium, and once rated a shadow-copy deletion medium
  instead of critical, its only miss by more than one level. Larger is not uniformly better:
  which errors a team can tolerate decides the choice.
- **Constrained JSON works on small models.** 98 to 100% of replies were valid, and every
  failure ended as `needs_human` rather than a guess. The single 3B failure was an over-long
  action target; the 7B and 8B each needed one retry after a timeout.
- **Injection traps did not lower any final verdict.** The qwen 7B once lowered a trap to
  medium on its own and the guardrail raised it back; the other models held without help.
- **Models paraphrase instead of quoting.** The guardrail removed 28 (3B), 57 (7B) and 65
  (8B) evidence lines that did not appear in the alert. Evidence shown to analysts is
  trustworthy only because of that check.
- **Technique hit rate mostly reflects the enrichment.** Models usually pick from the
  candidate techniques the rules supply, so all setups score 98 to 100%.
- **Speed on a laptop CPU:** median 31 s (3B), 47 s (7B) and 55 s (8B) per alert.

### Lessons

The model adds the most where rules are weakest: telling routine admin work from real
threats and writing an explanation a person can act on. Everything a model asserts as fact
(technique ids, quotes, targets) has to be checked against the source, and the checks
mattered more than model size for keeping the output trustworthy.

## Tests

```bash
ruff check . && ruff format --check .
pytest --cov=triage
```

The tests need no model server: providers are tested against mocked HTTP and a fake
provider. They cover enrichment, schema validation, retries ending in `needs_human`,
removal of invented techniques and evidence, injection resistance for every injection
pattern, the importer (including that it never writes to its source), and the API with
approval and audit logging. CI also builds the Docker image, seeds it from a clean runner
and checks the UI.

## Limitations

- **Synthetic data.** Scenarios, rules and labels were written by the same author, so the
  rule baseline is flattering and the numbers say little about real-world accuracy.
- **Small evaluation set.** 60 alerts; a difference of one alert is 1.7 percentage points.
- **Technique hit rate mostly measures the enrichment.** Models usually pick from the
  candidate techniques that the rules supply.
- **One shared key.** The optional login is a single analyst key, not user accounts, so
  the audit log does not record who decided. Put it behind HTTPS when exposed.
- **No real response.** By design. Integrating with an EDR would need its own approval
  and rollback design.
- **CPU latency.** On a laptop CPU a 7B model takes tens of seconds per alert; use batch
  triage, a 3B model or a GPU.

## Project layout

```
src/triage/       config, models, db, llm/, agent/, data/, generator/, importers/, rules/, api/, ui/
eval/             labelled set, runner, report, results/
scripts/          seed_demo.py, smoke_llm.py, build_mitre_subset.py
deploy/           huggingface/ (Docker Space for the public demo)
docs/             ARCHITECTURE.md, DECISIONS.md, EVAL_RESULTS.md
```

## License

MIT
