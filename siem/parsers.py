"""Parse sshd lines from Linux auth.log into structured Events."""
import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator, Optional

LINE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s[\d:]{8})\s(?P<host>\S+)\ssshd\[\d+\]:\s(?P<msg>.*)$"
)
FAILED = re.compile(
    r"Failed (?:password|publickey) for (?:invalid user )?(?P<user>\S+) from (?P<ip>[\d.]+)"
)
ACCEPTED = re.compile(
    r"Accepted (?:password|publickey) for (?P<user>\S+) from (?P<ip>[\d.]+)"
)


@dataclass
class Event:
    timestamp: datetime
    host: str
    user: str
    ip: str
    outcome: str  # "failed" or "success"
    raw: str


def parse_line(line: str, year: int) -> Optional[Event]:
    m = LINE.match(line.strip())
    if not m:
        return None
    for rx, outcome in ((FAILED, "failed"), (ACCEPTED, "success")):
        hit = rx.search(m["msg"])
        if hit:
            ts = " ".join(m["ts"].split())  # collapse "Nov  5" -> "Nov 5"
            when = datetime.strptime(f"{year} {ts}", "%Y %b %d %H:%M:%S")
            return Event(when, m["host"], hit["user"], hit["ip"], outcome, line.strip())
    return None


def parse_file(path: Path, year: int) -> Iterator[Event]:
    with open(path, errors="replace") as fh:
        for line in fh:
            event = parse_line(line, year)
            if event:
                yield event
