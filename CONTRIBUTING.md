# Contributing to PrismCIP

Thanks for helping small utilities get through their CIP audits.

## Good first contributions

- **Requirement catalog review.** If you've worked at a Regional Entity or run a CIP program, checking
  `app/catalog.py` and the RSAW "what auditors look for" text against the current standards is the most valuable
  thing you can do. Open a "Requirement or catalog question" issue for anything that looks off.
- **Parsers.** Firewall configs (`app/fwreview.py`) and remote-access session logs (`app/ingest.py`) from products
  utilities actually use. Each parser returns the same structures as the existing ones, so the checks don't change.
  Include a made-up sample in `samples/` and tests.

## Development

```bash
python -m venv .venv && . .venv/bin/activate
pip install -r requirements-dev.txt
python -m scripts.seed_demo
python -m uvicorn app.main:app --reload
pytest -q
```

CI runs the tests on Python 3.12 and 3.13, starts the app against Postgres, audits dependencies and builds the
Docker image; CodeQL code scanning runs too. A pull request needs all of them green.

## Ground rules

- **No real utility data** in issues, samples, tests or screenshots: no real asset names, IP addresses, account
  names or evidence. Make it up.
- **PrismCIP records decisions; it doesn't make them.** Features that set a compliance status, decide whether to
  self-report, or accept AI output without a person reviewing it won't be merged.
- Keep the security properties: CSRF on every form, per-utility data separation, the append-only hash-chained
  activity log, and no outside network calls unless an admin turns them on.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

By contributing you agree that your contribution is licensed under the AGPL-3.0, like the rest of the project.
