"""Detection rules. Each rule sees events in time order and returns Alerts."""
from collections import defaultdict, deque
from dataclasses import dataclass, asdict
from datetime import datetime, timedelta
from typing import List

from .parsers import Event


@dataclass
class Alert:
    rule: str
    severity: str
    time: datetime
    ip: str
    user: str
    detail: str
    mitre: str

    def to_dict(self):
        d = asdict(self)
        d["time"] = self.time.isoformat()
        return d


class BruteForce:
    """N failed logins from one IP inside a time window. MITRE T1110."""
    name = "brute_force"

    def __init__(self, threshold=5, window_minutes=10, severity="high"):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.severity = severity

    def run(self, events: List[Event]) -> List[Alert]:
        recent = defaultdict(deque)
        quiet_until = {}
        alerts = []
        for e in events:
            if e.outcome != "failed":
                continue
            q = recent[e.ip]
            q.append(e.timestamp)
            while q and e.timestamp - q[0] > self.window:
                q.popleft()
            if len(q) >= self.threshold and e.timestamp >= quiet_until.get(e.ip, e.timestamp):
                quiet_until[e.ip] = e.timestamp + self.window  # avoid alert spam
                alerts.append(Alert(
                    self.name, self.severity, e.timestamp, e.ip, e.user,
                    f"{len(q)} failed logins in {self.window.seconds // 60} min",
                    "T1110"))
        return alerts


class SuccessAfterFailures:
    """A login succeeds right after a burst of failures from the same IP.
    Likely a successful brute force. MITRE T1110."""
    name = "success_after_failures"

    def __init__(self, threshold=5, window_minutes=10, severity="critical"):
        self.threshold = threshold
        self.window = timedelta(minutes=window_minutes)
        self.severity = severity

    def run(self, events: List[Event]) -> List[Alert]:
        recent = defaultdict(deque)
        alerts = []
        for e in events:
            q = recent[e.ip]
            while q and e.timestamp - q[0] > self.window:
                q.popleft()
            if e.outcome == "failed":
                q.append(e.timestamp)
            elif len(q) >= self.threshold:
                alerts.append(Alert(
                    self.name, self.severity, e.timestamp, e.ip, e.user,
                    f"successful login after {len(q)} failures. Possible compromise",
                    "T1110"))
                q.clear()
        return alerts


class RootLogin:
    """Any successful direct root login over SSH. MITRE T1078."""
    name = "root_login"

    def __init__(self, severity="high"):
        self.severity = severity

    def run(self, events: List[Event]) -> List[Alert]:
        return [
            Alert(self.name, self.severity, e.timestamp, e.ip, e.user,
                  "direct root login over SSH", "T1078")
            for e in events if e.outcome == "success" and e.user == "root"
        ]


class NewIPForUser:
    """Successful login from an IP this user has never logged in from before.
    Only fires once the user has some history, so brand-new accounts don't
    alert on their first logins. MITRE T1078 (valid accounts)."""
    name = "new_ip_for_user"

    def __init__(self, min_history=3, severity="medium"):
        self.min_history = min_history
        self.severity = severity

    def run(self, events: List[Event]) -> List[Alert]:
        seen = defaultdict(set)
        count = defaultdict(int)
        alerts = []
        for e in events:
            if e.outcome != "success":
                continue
            if e.ip not in seen[e.user] and count[e.user] >= self.min_history:
                alerts.append(Alert(
                    self.name, self.severity, e.timestamp, e.ip, e.user,
                    f"first login for {e.user} from this IP "
                    f"({len(seen[e.user])} known IPs, {count[e.user]} prior logins)",
                    "T1078"))
            seen[e.user].add(e.ip)
            count[e.user] += 1
        return alerts


RULE_TYPES = {
    c.name: c for c in (BruteForce, SuccessAfterFailures, RootLogin, NewIPForUser)
}
