#!/usr/bin/env python3
"""Score SecureWatch against the planted scenarios in data/sample_logs/scenarios_expected.json.

Usage (from the SecureWatch repo root, venv active):
    python simulate_scenarios.py      # once, to create the log + expected file
    python evaluate.py

It runs the REAL parser and rules, but in a throw-away temporary database and config,
so your own data/securewatch.db, config.yaml and API key are never touched or read.

Result labels
    PASS   behaved as expected
    FAIL   behaved differently from expected (a bug, or a threshold you changed)
    GAP    differs from the ideal, and we already know it (a documented limitation)
    FIXED  a known gap that now behaves correctly (you fixed it!)
Exit code is 1 only if something FAILs, so this can be added to CI later.
"""
import argparse
import contextlib
import io
import json
import os
import re
import sys
import tempfile
import time

import yaml


def load_detection_config(repo):
    """Take only the detection thresholds from the user's config (never the API key)."""
    for name in ("config.yaml", "config.example.yaml"):
        path = os.path.join(repo, name)
        if os.path.exists(path):
            with open(path) as f:
                cfg = yaml.safe_load(f)
            return cfg["detection"], name
    raise SystemExit("No config.yaml or config.example.yaml found in " + repo)


def matches(alert, chk):
    if chk["rule"] and alert["rule_name"] != chk["rule"]:
        return False
    return alert.get("source_ip") in chk["ips"] or alert.get("username") in chk["users"]


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--repo", default=os.path.dirname(os.path.abspath(__file__)),
                    help="path to the SecureWatch repo root (default: this file's folder)")
    ap.add_argument("--expected", default=None)
    args = ap.parse_args()

    repo = os.path.abspath(args.repo)
    exp_path = args.expected or os.path.join(repo, "data", "sample_logs", "scenarios_expected.json")
    if not os.path.exists(exp_path):
        raise SystemExit("Run 'python simulate_scenarios.py' first (missing " + exp_path + ")")
    with open(exp_path) as f:
        expected = json.load(f)
    log_path = os.path.join(os.path.dirname(exp_path), expected["log"])

    detection, cfg_name = load_detection_config(repo)

    # Isolated sandbox: temp dir with its own config + database
    sandbox = tempfile.mkdtemp(prefix="securewatch_eval_")
    with open(os.path.join(sandbox, "config.yaml"), "w") as f:
        yaml.safe_dump({
            "feeds": {"abuseipdb_key": "NOT_USED", "fetch_interval_hours": 6},
            "detection": detection,
            "logs": {"path": log_path, "test_path": log_path},
            "database": {"path": "data/eval.db"},
        }, f)
    os.chdir(sandbox)
    sys.path.insert(0, repo)

    from securewatch.storage.db import init_db, get_connection
    from securewatch.intel.whitelist import seed_whitelist
    from securewatch.ingestion.log_parser import parse_log_file
    from securewatch.detection.rule_engine import run_all_rules

    quiet = io.StringIO()
    with contextlib.redirect_stdout(quiet):
        init_db()
        seed_whitelist()
    conn = get_connection()
    cur = conn.cursor()
    for ioc in expected.get("iocs", []):
        cur.execute("INSERT OR IGNORE INTO iocs (ioc_type, value, source, confidence, first_seen, last_seen, tags) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (ioc["ioc_type"], ioc["value"], ioc["source"], ioc["confidence"],
                     ioc["first_seen"], ioc["last_seen"], ioc["tags"]))
    conn.commit()
    conn.close()

    t0 = time.perf_counter()
    with contextlib.redirect_stdout(quiet):
        parse_log_file(log_path)
    t_parse = time.perf_counter() - t0
    m = re.search(r"Parsed (\d+) events, skipped (\d+)", quiet.getvalue())
    parsed, skipped = (int(m.group(1)), int(m.group(2))) if m else (0, 0)

    t0 = time.perf_counter()
    with contextlib.redirect_stdout(quiet):
        alerts = run_all_rules()
    t_rules = time.perf_counter() - t0

    # ---- score ----------------------------------------------------------
    rows = []
    for chk in expected["checks"]:
        found = [a for a in alerts if matches(a, chk)]
        hit = bool(found)
        ok = hit if chk["expect"] == "alert" else not hit
        if ok:
            status = "FIXED" if chk["known_gap"] else "PASS"
        else:
            status = "GAP" if chk["known_gap"] else "FAIL"
        rows.append((chk, status, found))

    unexplained = [a for a in alerts if not any(matches(a, c) for c in expected["checks"])]

    # ---- report ---------------------------------------------------------
    print("\nSecureWatch scenario evaluation")
    print(f"  log        : {os.path.relpath(log_path, repo)}  ({parsed + skipped} lines: "
          f"{parsed} parsed, {skipped} skipped)")
    bf = detection["brute_force"]
    print(f"  thresholds : brute_force {bf['threshold']} in {bf['window_seconds']}s, "
          f"after_hours {detection['after_hours']['start_hour']:02d}:00-"
          f"{detection['after_hours']['end_hour']:02d}:00  (from {cfg_name})")
    print(f"  isolation  : temporary database, your data/securewatch.db was not touched\n")

    print(f"{'ID':<9}{'RESULT':<8}{'EXPECTED':<10}SCENARIO")
    print("-" * 78)
    for chk, status, _ in rows:
        print(f"{chk['id']:<9}{status:<8}{chk['expect']:<10}{chk['title']}")

    notable = [(c, s, f) for c, s, f in rows if s != "PASS"]
    if notable:
        print("\nDetails")
        print("-" * 78)
        for chk, status, found in notable:
            print(f"{chk['id']} [{status}] {chk['title']}")
            if found:
                for a in found[:3]:
                    print(f"    alert : {a['rule_name']} ({a['severity']}) - {a['description']}")
            else:
                print("    alert : none")
            if chk["note"]:
                print(f"    note  : {chk['note']}")

    if unexplained:
        print("\nUnexpected alerts (not covered by any scenario)")
        for a in unexplained:
            print(f"    {a['rule_name']} ({a['severity']}): {a['description']}")

    must = [r for r in rows if r[0]["expect"] == "alert" and not r[0]["known_gap"]]
    clean = [r for r in rows if r[0]["expect"] == "no_alert" and not r[0]["known_gap"]]
    gaps = [r for r in rows if r[0]["known_gap"]]
    n_pass = lambda rs: sum(1 for r in rs if r[1] == "PASS")
    n_fail = sum(1 for r in rows if r[1] == "FAIL")

    print("\nSummary")
    print("-" * 78)
    print(f"  planted attacks detected      : {n_pass(must)}/{len(must)}")
    print(f"  false-positive checks clean   : {n_pass(clean)}/{len(clean)}")
    print(f"  known gaps still open         : {sum(1 for r in gaps if r[1] == 'GAP')}/{len(gaps)}"
          f"  ({sum(1 for r in gaps if r[1] == 'FIXED')} fixed)")
    print(f"  unexpected alerts             : {len(unexplained)}")
    print(f"  speed                         : parsed+stored {parsed + skipped} lines in {t_parse:.2f}s, "
          f"ran all rules in {t_rules:.2f}s")
    print("\n  All data is simulated. Describe results as 'on a simulated log', not as real-world accuracy.\n")

    sys.exit(1 if n_fail else 0)


if __name__ == "__main__":
    main()