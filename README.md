# mini-siem

A lightweight command-line SIEM (Security Information and Event Management) tool that parses Linux `auth.log` files, runs detection rules against SSH events, and surfaces alerts with MITRE ATT&CK mappings.

Built in Python with no heavy dependencies — no Elastic, no Splunk, no Docker required.

---

## What it detects

| Rule | Description | MITRE |
|---|---|---|
| `brute_force` | N failed logins from one IP within a time window | T1110 |
| `success_after_failures` | Successful login immediately after a burst of failures — likely a compromised account | T1110 |
| `root_login` | Any direct root login over SSH | T1078 |

Thresholds and time windows are configurable in `rules/default.yml` — no code changes needed.

---

## Project structure

```
mini-siem/
├── siem/
│   ├── parsers.py      # regex-based sshd log parser → structured Events
│   ├── rules.py        # detection rules + Alert dataclass
│   ├── engine.py       # loads rules from YAML, runs them against events
│   └── __main__.py     # CLI entrypoint
├── rules/
│   └── default.yml     # rule config (thresholds, severity)
├── tools/
│   └── gen_logs.py     # generates realistic fake auth.log for testing
├── tests/
│   └── test_rules.py   # pytest unit tests
├── sample_logs/        # generated test logs land here
└── requirements.txt
```

---

## Quickstart

```bash
# install dependencies
pip install -r requirements.txt

# generate sample logs (includes a brute force attack + root login)
python tools/gen_logs.py

# run the SIEM against the sample logs
python -m siem sample_logs/auth.log --year 2026

# run tests
python -m pytest
```

---

## Sample output

```
[HIGH    ] 2026-11-20 18:00:16 brute_force              ip=203.0.113.45 user=admin | 5 failed logins in 10 min (T1110)
[CRITICAL] 2026-11-20 18:02:50 success_after_failures   ip=203.0.113.45 user=deploy | successful login after 40 failures. Possible compromise (T1110)
[HIGH    ] 2026-11-21 04:00:00 root_login               ip=192.0.2.99 user=root | direct root login over SSH (T1078)

78 events parsed, 3 alerts -> alerts.json
Top offending IPs:
  203.0.113.45: 2 alerts
  192.0.2.99: 1 alerts
```

Alerts are also written to `alerts.json` for downstream processing.

---

## Configuration

Edit `rules/default.yml` to tune detection without touching code:

```yaml
rules:
  - type: brute_force
    threshold: 5        # failed attempts to trigger
    window_minutes: 10  # within this window
    severity: high

  - type: success_after_failures
    threshold: 5
    window_minutes: 10
    severity: critical

  - type: root_login
    severity: high
```

---

## Roadmap

- [ ] GeoIP enrichment (flag logins from unexpected countries)
- [ ] SQLite storage for persistent alert history
- [ ] New-IP-for-known-user detection
- [ ] Flask dashboard for alert visualization
- [ ] Support for nginx and Windows event log formats
- [ ] Dockerfile

---

## Requirements

- Python 3.9+
- `pyyaml`
- `pytest` (for tests)
