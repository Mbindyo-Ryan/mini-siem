# Mini SIEM

A small Python SIEM for detecting suspicious SSH authentication activity in
`auth.log` files.

## Setup

```powershell
python -m pip install -r requirements.txt
```

## Generate sample logs

```powershell
python tools/gen_logs.py
```

This writes `sample_logs/auth.log` with normal traffic and four suspicious
scenarios: brute force, slow scanning, direct root login, and a new IP for a
known user.

## Run the SIEM

```powershell
python -m siem sample_logs/auth.log --rules rules/default.yml
```

The CLI prints alerts and writes `alerts.json`.

## Run tests

```powershell
python -m pytest tests
```
