# Decisions

Short notes on choices made where the plan left room or something had to change.

1. **Plain `sqlite3`, no ORM.** Four small tables do not justify SQLAlchemy. Decisions are made append-only with SQLite triggers that abort any update or delete.
2. **Settings without an extra library.** `config.py` reads environment variables (and an optional `.env`) into a frozen dataclass instead of adding `pydantic-settings`.
3. **Re-triage replaces only pending actions.** Approved or rejected actions and their audit rows are kept when an alert is triaged again.
4. **MITRE subset built from the official STIX bundle.** `scripts/build_mitre_subset.py` takes names, tactics and URLs from ATT&CK v20.1, so ids and names match the official site. In v20 some techniques moved (for example "Clear Windows Event Logs" is now T1685.005), so the subset uses the current ids.
5. **Importer reads the `events` table.** In ai-edr-system the `alerts` table never stores `event_id`, so alerts cannot be joined to their process, file or network details. The importer reads `events` at or above a risk score (default 30, the source project's "suspicious" threshold) and opens the file in read-only mode.
6. **Imported alerts get a placeholder host.** ai-edr-system monitors the machine it runs on and does not record a hostname, so imported alerts use `ai-edr-endpoint` unless `--host` is given.
7. **Synthetic network data uses documentation ranges.** External IPs come from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and domains end in `.invalid`, so no indicator points at a real system. A test enforces this.
8. **Retries live in one helper.** `llm.base.call_with_retry` makes one retry on a timeout, unparseable JSON or a schema validation error, and adds the error to the retry conversation. Providers only translate transport errors. An unreachable server is not retried.
9. **Anthropic structured output by forced tool call.** The optional Anthropic provider passes the verdict schema as a tool's input schema and forces that tool, so the reply is always a JSON object.
10. **Offline provider.** `LLM_PROVIDER=fake` echoes the deterministic enrichment as the verdict. It lets the UI and Docker demo run with no model server and is clearly labelled as not a model.
11. **The pipeline calls the tools itself.** Tool calling combined with constrained JSON is unreliable on 3B to 8B local models, so `agent/tools.py` functions run in the pipeline and their results go into the prompt. The same code would work as model tools later.
12. **Encoded PowerShell is decoded before the model sees it.** Enrichment decodes `-EncodedCommand` payloads and shows them as a derived `decoded_command` field. Small models cannot decode base64 reliably.
13. **Injection floor is one level below the rules.** When the alert contains text that tries to instruct the model, the final severity may not be more than one level below the rule severity. One level of disagreement is allowed for every alert, so this blocks manipulation without overriding honest judgement. The attempt is always quoted in the evidence.
14. **needs_human keeps the rule severity.** A failed model call stores the rule baseline severity with confidence 0, no actions and the errors in notes, so the alert stays sorted sensibly in the queue but is clearly marked for a human.
15. **Containment needs at least a medium verdict.** `isolate_host` and `kill_process` proposals are dropped for benign or low verdicts, and every action target must be a value from the alert.
16. **UI works without JavaScript.** Approve and Reject are plain form posts that redirect back; HTMX (loaded from a CDN) only upgrades them to in-place updates. If the CDN is unreachable the UI still works.
17. **Batch triage runs in the background.** `POST /triage/batch` returns 202 and works through untriaged alerts in a background task; the queue page shows progress. Only one batch runs at a time.
18. **Seeding goes through the API.** `POST /demo/seed` generates the demo set inside the app, so `scripts/seed_demo.py` needs only the standard library and works on a clean machine next to `docker compose up`. `--direct` writes to the database file instead.
19. **Percent confidence is accepted.** The 3B model answered `85` meaning 85%, which failed validation twice. Values between 1 and 100 are divided by 100; anything above 100 is still rejected.
20. **Evaluation alerts are scored without related activity.** Each labelled alert is triaged on its own so results do not depend on which other alerts happen to be nearby.
21. **Results are committed.** `eval/results/` holds every per-alert record and summary, so the table in the README can be checked and regenerated with `python -m eval.report` without re-running the models.
