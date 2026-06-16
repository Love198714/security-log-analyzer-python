# Security Log Analyzer Python

A beginner-friendly SOC Analyst project that analyzes authentication logs and detects suspicious activity such as brute-force login attempts, failed login spikes, successful logins after multiple failures, and suspicious IP addresses.

## SOC Skills Demonstrated

- Log analysis
- Brute-force detection
- Python scripting
- Incident triage
- Alert reporting
- Basic threat hunting

## Project Files

- `security_log_analyzer.py` - Main Python script
- `sample_logs/auth.log` - Sample Linux authentication log
- `reports/alerts_report.txt` - Output report created after running the tool
- `requirements.txt` - Python requirements

## How to Run

```bash
python security_log_analyzer.py sample_logs/auth.log
```

## What the Tool Detects

1. Multiple failed login attempts from the same IP
2. Successful login after failed attempts
3. Invalid user login attempts
4. Suspicious IP activity

## Example Output

```text
SECURITY LOG ANALYZER REPORT
Total failed logins: 8
Total successful logins: 2
Suspicious IPs:
192.168.1.50 - 6 failed attempts
10.0.0.25 - 2 failed attempts
```

## Why This Project Matters

SOC Analysts review logs every day to identify suspicious behavior. This project shows that you understand how to collect log data, search for attack patterns, and create a simple incident report.
