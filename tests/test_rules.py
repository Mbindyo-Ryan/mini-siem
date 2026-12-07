from datetime import datetime, timedelta

from siem.parsers import Event, parse_line
from siem.rules import BruteForce, RootLogin, SuccessAfterFailures

T0 = datetime(2026, 11, 20, 10, 0, 0)


def ev(sec, outcome="failed", user="admin", ip="1.2.3.4"):
    return Event(T0 + timedelta(seconds=sec), "h", user, ip, outcome, "")


def test_parse_failed_invalid_user():
    line = "Nov  5 10:01:02 web01 sshd[123]: Failed password for invalid user bob from 9.9.9.9 port 22 ssh2"
    e = parse_line(line, 2026)
    assert (e.user, e.ip, e.outcome) == ("bob", "9.9.9.9", "failed")
    assert e.timestamp == datetime(2026, 11, 5, 10, 1, 2)


def test_brute_force_fires_once_per_burst():
    events = [ev(i) for i in range(20)]
    assert len(BruteForce(threshold=5, window_minutes=10).run(events)) == 1


def test_slow_attempts_do_not_trigger():
    events = [ev(i * 3600) for i in range(10)]
    assert BruteForce(threshold=5, window_minutes=10).run(events) == []


def test_success_after_failures():
    events = [ev(i) for i in range(6)] + [ev(10, outcome="success")]
    assert len(SuccessAfterFailures(threshold=5).run(events)) == 1


def test_root_login():
    assert len(RootLogin().run([ev(0, outcome="success", user="root")])) == 1
