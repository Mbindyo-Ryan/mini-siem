import argparse
import json
from collections import Counter
from datetime import datetime
from pathlib import Path

from .engine import load_rules, run
from .parsers import parse_file


def main():
    ap = argparse.ArgumentParser(prog="siem", description="Mini SIEM for sshd auth logs")
    ap.add_argument("path", help="auth.log file or a folder of *.log files")
    ap.add_argument("--rules", default="rules/default.yml")
    ap.add_argument("--year", type=int, default=datetime.now().year,
                    help="auth.log has no year, so we supply one")
    ap.add_argument("--out", default="alerts.json")
    args = ap.parse_args()

    p = Path(args.path)
    files = sorted(p.glob("*.log")) if p.is_dir() else [p]
    events = [e for f in files for e in parse_file(f, args.year)]
    alerts = run(events, load_rules(args.rules))

    for a in alerts:
        print(f"[{a.severity.upper():8}] {a.time:%Y-%m-%d %H:%M:%S} {a.rule:24} "
              f"ip={a.ip} user={a.user} | {a.detail} ({a.mitre})")

    Path(args.out).write_text(json.dumps([a.to_dict() for a in alerts], indent=2))
    print(f"\n{len(events)} events parsed, {len(alerts)} alerts -> {args.out}")
    if alerts:
        print("Top offending IPs:")
        for ip, n in Counter(a.ip for a in alerts).most_common(5):
            print(f"  {ip}: {n} alerts")


if __name__ == "__main__":
    main()
