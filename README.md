# LogSentinel — Security Log Analysis & Threat Detection (Python)

LogSentinel is a Python CLI tool that parses authentication/system logs and produces analyst-friendly detections (brute force, password spraying, suspicious successes, and privilege escalation signals) with **HTML + JSON reports**.

This is a **portfolio demo** designed to showcase: log parsing, detection engineering, evidence handling, and clear reporting.

## What it detects
- **Brute force**: repeated failed logins from a single IP
- **Password spraying**: many usernames targeted from a single IP in a short window
- **Suspicious success**: successful login after multiple recent failures
- **Invalid user probing**: repeated attempts for non-existent users
- **Privilege escalation signals**: `sudo` usage bursts and failed sudo attempts (best-effort)
- **Off-hours access**: successful logins outside typical business hours (configurable)

## Quick start

### 1) Install
```bash
cd logsentinel
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
pip install -e .
```

### 2) Run against the included sample log
```bash
python -m logsentinel --file sample_logs/auth.log --out reports
```

If you prefer not to install the package (e.g., in a quick demo), you can run:
```bash
python run_logsentinel.py --file sample_logs/auth.log --out reports
```

### 3) Open the report
Open the generated HTML file in `reports/` (e.g., `reports/logsentinel_report_*.html`).

## Usage
```bash
python -m logsentinel --file /var/log/auth.log \
  --out reports \
  --window-min 10
```

Main options:
- `--file`: path to a log file (Linux-style auth/system logs)
- `--out`: output folder for reports
- `--year`: year to assume for syslog timestamps (default: current year)
- `--window-min`: correlation window for detections (default: 10)
- `--bf-threshold`: brute-force threshold (default: 8 failures / window)
- `--spray-users`: password spraying threshold (default: 6 distinct users / window)
- `--offhours-start` / `--offhours-end`: off-hours range (default: 20:00–06:00)

## Output
- **HTML report**: findings, evidence, and timeline
- **JSON report**: normalized events + derived statistics + findings
- **MITRE ATT&CK mapping**: technique IDs/names included per finding (console, HTML, JSON)

## Project structure
```
logsentinel/
  src/logsentinel/
    __init__.py
    __main__.py
    cli.py
    parser.py
    detect.py
    report.py
    models.py
    utils.py
  sample_logs/
    auth.log
  requirements.txt
```

## Notes
- This tool uses **best-effort parsing** for common SSH (`sshd`) and `sudo` patterns found in Linux logs.
- It is intentionally defensive and analysis-focused.

## Portfolio description (short)
LogSentinel is a Python threat-detection utility that converts authentication logs into actionable findings (brute-force, spraying, suspicious successes) and generates a clean HTML report with evidence and timelines.
