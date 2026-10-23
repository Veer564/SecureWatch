#!/usr/bin/env python3
"""Generate a mixed, realistic-looking SSH/sudo auth log plus a ground-truth file.

Usage (from the SecureWatch repo root):
    python simulate_scenarios.py [--normal 300] [--noise 600] [--seed 7]

Writes:
    data/sample_logs/scenarios.log            the log (syslog style, no year, like a real auth.log)
    data/sample_logs/scenarios_expected.json  what each rule SHOULD do for every scenario

All attacker addresses come from the RFC 5737 documentation ranges
(192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24), so no real host is involved.
Everything here is SIMULATED data. Call it that on your CV and in the interview.
"""
import argparse
import json
import os
import random
from datetime import datetime

HOST = "web01"
DAY = datetime(2026, 10, 22)          # two-digit day, so syslog padding is not an issue
ROOT = os.path.dirname(os.path.abspath(__file__))


def ts(dt):
    return dt.strftime("%b %d %H:%M:%S")


class Builder:
    def __init__(self, rng):
        self.rng = rng
        self.events = []      # (datetime, line)
        self.checks = []
        self.iocs = []

    # ---- time helper -------------------------------------------------
    def at(self, h, m=0, s=0):
        return DAY.replace(hour=h, minute=m, second=s)

    # ---- log line helpers --------------------------------------------
    def _pid(self):
        return self.rng.randint(1000, 9999)

    def _port(self):
        return self.rng.randint(40000, 60000)

    def fail(self, dt, user, ip, invalid=False):
        who = f"invalid user {user}" if invalid else user
        self.events.append((dt, f"{ts(dt)} {HOST} sshd[{self._pid()}]: Failed password for "
                                f"{who} from {ip} port {self._port()} ssh2"))

    def ok(self, dt, user, ip):
        self.events.append((dt, f"{ts(dt)} {HOST} sshd[{self._pid()}]: Accepted password for "
                                f"{user} from {ip} port {self._port()} ssh2"))

    def sudo(self, dt, user, cmd):
        self.events.append((dt, f"{ts(dt)} {HOST} sudo[{self._pid()}]: {user} : TTY=pts/0 ; "
                                f"PWD=/home/{user} ; USER=root ; COMMAND={cmd}"))

    def raw(self, dt, text):
        self.events.append((dt, f"{ts(dt)} {HOST} {text}"))

    # ---- expectations ------------------------------------------------
    def check(self, cid, title, expect, rule=None, ips=None, users=None, known_gap=False, note=""):
        self.checks.append({
            "id": cid, "title": title, "expect": expect, "rule": rule,
            "ips": ips or [], "users": users or [], "known_gap": known_gap, "note": note,
        })


def build(normal_n, noise_n, seed):
    rng = random.Random(seed)
    b = Builder(rng)
    users = ["root", "admin", "ubuntu", "oracle", "test"]

    # S1  classic brute force: 8 failures, 6 s apart
    ip = "198.51.100.10"
    for i in range(8):
        b.fail(b.at(14, 0, 5 + i * 6), rng.choice(users), ip)
    b.check("S1", "Brute force: 8 failures in 42 s from one IP", "alert", "brute_force", [ip])

    # S2  the same IP then logs in successfully (the real compromise signal)
    b.ok(b.at(14, 1, 30), "ubuntu", ip)
    b.check("S2", "Failures followed by a success from the same IP", "alert", "failed_then_success", [ip],
            known_gap=True, note="No rule correlates failures with a later success yet.")

    # S3  slow guessing, below threshold
    ip = "198.51.100.20"
    for i in range(4):
        b.fail(b.at(14, 10, 10 + i * 12), "root", ip)
    b.check("S3", "Only 4 failures in 36 s (below threshold of 5)", "no_alert", None, [ip])

    # S4  normal user mistypes password twice, then succeeds
    ip = "10.0.0.15"
    b.fail(b.at(14, 20, 0), "alice", ip)
    b.fail(b.at(14, 20, 12), "alice", ip)
    b.ok(b.at(14, 20, 25), "alice", ip)
    b.check("S4", "Normal user mistypes a password twice, then logs in", "no_alert", None, [ip])

    # S5  low and slow: one failure per minute
    ip = "198.51.100.30"
    for i in range(12):
        b.fail(b.at(14, 30 + i, 0), "root", ip)
    b.check("S5", "Low-and-slow guessing: 12 failures, one per minute", "alert", "brute_force", [ip],
            known_gap=True, note="Evades the 60-second window; needs a longer-window rule.")

    # S6  three attackers at once, interleaved
    attackers = ["203.0.113.11", "203.0.113.12", "203.0.113.13"]
    for k, a in enumerate(attackers):
        for i in range(6):
            b.fail(b.at(14, 45, 2 * k + i * 5), rng.choice(users), a)
    for a in attackers:
        b.check(f"S6-{a.split('.')[-1]}", f"Parallel brute force from {a}", "alert", "brute_force", [a])

    # S7  one failed login from an IP that is in the threat feed
    ip = "203.0.113.99"
    b.iocs.append({"ioc_type": "ip", "value": ip, "source": "AbuseIPDB (simulated)", "confidence": 95.0,
                   "first_seen": "2026-10-01", "last_seen": "2026-10-20", "tags": "blacklist"})
    b.fail(b.at(15, 0, 0), "root", ip)
    b.check("S7", "Single login attempt from an IP on the threat feed", "alert", "ioc_match", [ip])

    # S8  trusted (whitelisted) gateway fails repeatedly
    ip = "192.168.1.1"
    for i in range(6):
        b.fail(b.at(15, 10, i * 5), "admin", ip)
    b.check("S8", "Whitelisted gateway has 6 failures in 25 s", "no_alert", None, [ip], known_gap=True,
            note="brute_force does not consult the whitelist.")

    # S9-S11  sudo
    b.sudo(b.at(15, 20, 0), "veer", "/usr/bin/apt update")
    b.check("S9", "Allowed user (veer) runs sudo", "no_alert", "priv_esc", users=["veer"])
    b.sudo(b.at(15, 21, 0), "guest", "/bin/bash")
    b.check("S10", "Unauthorised user (guest) opens a root shell", "alert", "priv_esc", users=["guest"])
    b.sudo(b.at(15, 22, 0), "deploy", "/usr/bin/systemctl restart app")
    b.check("S11", "Legitimate admin (deploy) not in the hardcoded allowlist", "no_alert", "priv_esc",
            users=["deploy"], known_gap=True, note="Allowlist is hardcoded in priv_esc.py.")

    # S12-S13  after-hours logins and the boundary
    b.ok(b.at(2, 47, 0), "john", "10.0.0.20")
    b.check("S12", "Login at 02:47", "alert", "after_hours", ["10.0.0.20"])
    b.ok(b.at(4, 59, 30), "john", "10.0.0.21")
    b.check("S13a", "Login at 04:59:30 (inside the 00:00-05:00 window)", "alert", "after_hours", ["10.0.0.21"])
    b.ok(b.at(5, 0, 0), "john", "10.0.0.22")
    b.check("S13b", "Login at 05:00:00 (outside the window)", "no_alert", "after_hours", ["10.0.0.22"])

    # S14  brute force against a non-existent account ("invalid user"), the most common real pattern
    ip = "203.0.113.50"
    for i in range(7):
        b.fail(b.at(16, 0, i * 5), "admin", ip, invalid=True)
    b.check("S14", "Brute force using 'Failed password for invalid user ...'", "alert", "brute_force", [ip],
            known_gap=True, note="The parser regex does not match 'invalid user' lines.")

    # S15  normal business-hours traffic
    pool = [f"10.0.0.{n}" for n in range(30, 61)]
    for _ in range(normal_n):
        dt = b.at(rng.randint(9, 17), rng.randint(0, 59), rng.randint(0, 59))
        b.ok(dt, rng.choice(["john", "maria", "ravi"]), rng.choice(pool))
    b.check("S15", f"{normal_n} normal business-hours logins from 31 internal IPs", "no_alert", None, pool)

    # noise: lines the parser should skip
    noise = [
        "CRON[{p}]: pam_unix(cron:session): session opened for user root by (uid=0)",
        "systemd[1]: Started Session {p} of user john.",
        "kernel: [ {p}.123456] audit: type=1400 audit({p}.001:77): apparmor=\"ALLOWED\"",
        "sshd[{p}]: Accepted publickey for john from 10.0.0.31 port 51200 ssh2: RSA SHA256:abc123",
        "sshd[{p}]: Received disconnect from 10.0.0.31 port 51200:11: disconnected by user",
        "sshd[{p}]: pam_unix(sshd:session): session closed for user john",
    ]
    for _ in range(noise_n):
        dt = b.at(rng.randint(0, 23), rng.randint(0, 59), rng.randint(0, 59))
        b.raw(dt, rng.choice(noise).format(p=rng.randint(1000, 9999)))

    b.events.sort(key=lambda e: e[0])
    return b


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--normal", type=int, default=300, help="number of normal successful logins")
    ap.add_argument("--noise", type=int, default=600, help="number of unrelated log lines")
    ap.add_argument("--seed", type=int, default=7)
    ap.add_argument("--out-dir", default=os.path.join(ROOT, "data", "sample_logs"))
    args = ap.parse_args()

    b = build(args.normal, args.noise, args.seed)
    os.makedirs(args.out_dir, exist_ok=True)
    log_path = os.path.join(args.out_dir, "scenarios.log")
    exp_path = os.path.join(args.out_dir, "scenarios_expected.json")

    with open(log_path, "w") as f:
        for _, line in b.events:
            f.write(line + "\n")
    with open(exp_path, "w") as f:
        json.dump({"log": "scenarios.log", "lines": len(b.events), "iocs": b.iocs, "checks": b.checks}, f, indent=2)

    print(f"[+] {len(b.events)} log lines  -> {log_path}")
    print(f"[+] {len(b.checks)} expectations -> {exp_path}")
    print("    Next: python evaluate.py")


if __name__ == "__main__":
    main()