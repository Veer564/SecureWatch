# SecureWatch

**Real-Time Threat Detection & Intelligence Platform**

SecureWatch is a Python-based security tool that monitors system logs for
attack patterns and cross-references suspicious IPs against live threat
intelligence feeds. Built as a personal project to demonstrate Blue Team
security engineering skills.

![Demo](docs/demo.gif)

![CI](https://github.com/Veer564/SecureWatch/actions/workflows/test.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.13-blue)
![Tests](https://img.shields.io/badge/tests-13%20passing-brightgreen)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)

---

## What it does

- Parses Linux/macOS auth logs and detects brute force attacks,
  privilege escalation, and after-hours logins in real time
- Fetches 500+ malicious IPs from AbuseIPDB threat intelligence feed
  and cross-references them against log events
- Scores each IOC using a custom confidence algorithm with recency
  decay and multi-source weighting
- Exports threat data in STIX2 format — the industry standard used
  by enterprise SIEM platforms like Splunk and MISP
- Runs as a background daemon with scheduled feed refresh every 6 hours

---

## Quick start

```bash
git clone https://github.com/Veer564/SecureWatch.git
cd SecureWatch
python3 -m venv venv && source venv/bin/activate
pip install -e .
pip install -r requirements.txt
cp config.example.yaml config.yaml
# Add your AbuseIPDB API key to config.yaml
python main.py setup
python main.py fetch
python main.py run
```

---

## Commands

| Command | Description |
|---|---|
| `python main.py setup` | Initialise database and whitelist |
| `python main.py fetch` | Pull latest IOCs from threat feeds |
| `python main.py run` | Parse logs and fire detection rules |
| `python main.py check <IP>` | Look up any IP against IOC database |
| `python main.py alerts` | Show last 50 saved alerts |
| `python main.py stats` | Show database statistics |
| `python main.py export-stix` | Export IOCs as STIX2 bundle |
| `python main.py schedule` | Auto-refresh feeds every 6 hours |
| `python main.py daemon-start` | Run as background daemon |

---

## Detection rules

Configured in `config.yaml` — no code changes needed to tune thresholds.

| Rule | What it detects | Severity |
|---|---|---|
| `brute_force` | 5+ failed logins in 60 seconds | HIGH |
| `priv_esc` | Unauthorised sudo usage | HIGH |
| `after_hours` | Logins between 12am–5am | MEDIUM |
| `ioc_match` | Log IP matches known malicious IOC | CRITICAL |

---

## Screenshots

**Alert table**

![Alerts](docs/screenshot_alerts.png)

**IOC lookup**

![Check](docs/screenshot_check.png)

**Database stats**

![Stats](docs/screenshot_stats.png)

---

## Architecture
Log files → Log Parser → SQLite Events DB
↓
Threat Feeds → Normaliser → IOC DB → Confidence Scorer
↓
Detection Rule Engine
├── brute_force.py
├── priv_esc.py
├── after_hours.py
└── ioc_match.py
↓
Alert Engine → Rich CLI Output
↓
Exporter → JSON / CSV / STIX2

---

## Tech stack

| Component | Technology |
|---|---|
| Language | Python 3.13 |
| Database | SQLite |
| Threat feeds | AbuseIPDB API |
| IOC export | STIX2 (stix2 library) |
| CLI | Click + Rich |
| Scheduling | schedule library |
| Testing | pytest (13 tests) |
| CI | GitHub Actions |

---

## Project structure 

SecureWatch/
├── securewatch/
│   ├── ingestion/       # log parser, feed fetcher, normaliser
│   ├── detection/       # rule engine + 4 detection rules
│   ├── intel/           # scorer, whitelist, STIX export, scheduler
│   ├── storage/         # SQLite DB setup and models
│   └── cli/             # Rich display, commands, exporter, daemon
├── tests/               # 13 pytest tests
├── config.example.yaml  # config template
└── main.py              # CLI entry point

---

## Tested on

- macOS Ventura / Sequoia
- Ubuntu 22.04 (via GitHub Actions CI)