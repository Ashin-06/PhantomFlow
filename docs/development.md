# Development

```sh
pip install -r requirements-api.txt     # API, dashboard and most tests, no ML packages
python -m pytest -q
```

Tests that need more are skipped, with the reason shown by `-rs`:

| Tests | Need |
|---|---|
| `test_capture.py`, `test_saved_models.py` | `requirements.txt` |
| `test_postgres_live.py` | `PHANTOMFLOW_PG_TEST` set to the URL of an **empty** test database with `pipeline/schema.sql` loaded. The tests delete all rows in it. |
| `test_nftables_live.py` | Linux, root and `PHANTOMFLOW_NFT_TEST=1`. It works in network namespaces of its own. |

CI runs all of them.

## Add a rule detector

1. Add `models/<name>_detector.py` with a class whose `check(flow)` returns a result, or `None`.
2. Call it in `_process_flow` in `pipeline/orchestrator.py`, inside its own `try`, and append to `rule_alerts`. Give the alert its MITRE ATT&CK technique ids.
3. A new `threat_type` also goes into `ThreatType` in `api/models.py`, and into `THREAT_LABELS` and `THREAT_COLORS` in the dashboard.
4. Add a test for traffic that must raise an alert and for similar traffic that must not.

Everything in a flow record comes from the network. Names in it may contain HTML, quotes, line breaks or NUL bytes. In the dashboard use `esc()` for text and `jsArg()` for values in inline handlers.

## Saved models

The files in `models/` were written by scikit-learn 1.7.2; `requirements.txt` pins it. They are pickles: load only files you trust.
