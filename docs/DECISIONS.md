# Decisions

Short notes on choices made where the plan left room or something had to change.

1. **Plain `sqlite3`, no ORM.** Four small tables do not justify SQLAlchemy. Decisions are made append-only with SQLite triggers that abort any update or delete.
2. **Settings without an extra library.** `config.py` reads environment variables (and an optional `.env`) into a frozen dataclass instead of adding `pydantic-settings`.
3. **Re-triage replaces only pending actions.** Approved or rejected actions and their audit rows are kept when an alert is triaged again.
