# Decisions

Short notes on choices made where the plan left room or something had to change.

1. **Plain `sqlite3`, no ORM.** Four small tables do not justify SQLAlchemy. Decisions are made append-only with SQLite triggers that abort any update or delete.
2. **Settings without an extra library.** `config.py` reads environment variables (and an optional `.env`) into a frozen dataclass instead of adding `pydantic-settings`.
3. **Re-triage replaces only pending actions.** Approved or rejected actions and their audit rows are kept when an alert is triaged again.
4. **MITRE subset built from the official STIX bundle.** `scripts/build_mitre_subset.py` takes names, tactics and URLs from ATT&CK v20.1, so ids and names match the official site. In v20 some techniques moved (for example "Clear Windows Event Logs" is now T1685.005), so the subset uses the current ids.
5. **Importer reads the `events` table.** In ai-edr-system the `alerts` table never stores `event_id`, so alerts cannot be joined to their process, file or network details. The importer reads `events` at or above a risk score (default 30, the source project's "suspicious" threshold) and opens the file in read-only mode.
6. **Imported alerts get a placeholder host.** ai-edr-system monitors the machine it runs on and does not record a hostname, so imported alerts use `ai-edr-endpoint` unless `--host` is given.
7. **Synthetic network data uses documentation ranges.** External IPs come from RFC 5737 (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) and domains end in `.invalid`, so no indicator points at a real system. A test enforces this.
