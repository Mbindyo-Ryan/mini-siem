"""Generate a realistic fake auth.log so you can test without a real server."""
import random
from datetime import datetime, timedelta

random.seed(42)
HOST = "web01"
lines = []


def add(ts, msg):
    stamp = f"{ts:%b} {ts.day:>2} {ts:%H:%M:%S}"
    lines.append((ts, f"{stamp} {HOST} sshd[{random.randint(1000, 9999)}]: {msg}"))


start = datetime(2026, 11, 20, 8, 0, 0)

# 1. Normal traffic
for i in range(30):
    ts = start + timedelta(minutes=random.randint(0, 2000))
    user, ip = random.choice([("alice", "10.0.0.12"), ("bob", "10.0.0.15")])
    add(ts, f"Accepted publickey for {user} from {ip} port {random.randint(40000, 60000)} ssh2")
    if random.random() < 0.15:
        add(ts - timedelta(seconds=20), f"Failed password for {user} from {ip} port 51111 ssh2")

# 2. Brute force that ends in a successful login
atk = start + timedelta(hours=10)
for i in range(40):
    u = random.choice(["admin", "test", "oracle", "ubuntu", "deploy"])
    add(atk + timedelta(seconds=i * 4),
        f"Failed password for invalid user {u} from 203.0.113.45 port {50000 + i} ssh2")
add(atk + timedelta(seconds=170), "Accepted password for deploy from 203.0.113.45 port 50999 ssh2")

# 3. Slow scanner: should NOT trigger (spread out)
for i in range(3):
    add(start + timedelta(hours=3 * i + 1),
        "Failed password for invalid user pi from 198.51.100.7 port 40000 ssh2")

# 4. Direct root login
add(start + timedelta(hours=20), "Accepted password for root from 192.0.2.99 port 44444 ssh2")

# 5. Known user suddenly logging in from an unfamiliar IP
add(start + timedelta(hours=40), "Accepted publickey for alice from 45.33.32.156 port 47000 ssh2")

lines.sort(key=lambda x: x[0])
with open("sample_logs/auth.log", "w") as fh:
    fh.write("\n".join(l for _, l in lines) + "\n")
print(f"wrote {len(lines)} lines to sample_logs/auth.log")
