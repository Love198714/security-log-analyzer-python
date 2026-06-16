import re
import sys
from collections import defaultdict
from pathlib import Path
from datetime import datetime

FAILED_PATTERN = re.compile(r"Failed password for (invalid user )?(?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
SUCCESS_PATTERN = re.compile(r"Accepted password for (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")
INVALID_USER_PATTERN = re.compile(r"Invalid user (?P<user>\S+) from (?P<ip>\d+\.\d+\.\d+\.\d+)")

BRUTE_FORCE_THRESHOLD = 5


def analyze_log(file_path):
    failed_attempts = defaultdict(int)
    successful_logins = defaultdict(int)
    invalid_users = defaultdict(list)
    alerts = []

    with open(file_path, "r", encoding="utf-8") as log_file:
        for line in log_file:
            failed_match = FAILED_PATTERN.search(line)
            success_match = SUCCESS_PATTERN.search(line)
            invalid_match = INVALID_USER_PATTERN.search(line)

            if failed_match:
                ip = failed_match.group("ip")
                failed_attempts[ip] += 1

            if success_match:
                ip = success_match.group("ip")
                user = success_match.group("user")
                successful_logins[ip] += 1

                if failed_attempts[ip] >= BRUTE_FORCE_THRESHOLD:
                    alerts.append(
                        f"ALERT: Successful login for user '{user}' from {ip} after {failed_attempts[ip]} failed attempts."
                    )

            if invalid_match:
                ip = invalid_match.group("ip")
                user = invalid_match.group("user")
                invalid_users[ip].append(user)

    for ip, count in failed_attempts.items():
        if count >= BRUTE_FORCE_THRESHOLD:
            alerts.append(f"ALERT: Possible brute-force attack from {ip}. Failed attempts: {count}")

    return failed_attempts, successful_logins, invalid_users, alerts


def create_report(failed_attempts, successful_logins, invalid_users, alerts):
    report_lines = []
    report_lines.append("SECURITY LOG ANALYZER REPORT")
    report_lines.append("=" * 35)
    report_lines.append(f"Report created: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    report_lines.append("")
    report_lines.append(f"Total failed login attempts: {sum(failed_attempts.values())}")
    report_lines.append(f"Total successful logins: {sum(successful_logins.values())}")
    report_lines.append("")
    report_lines.append("FAILED LOGIN ATTEMPTS BY IP")
    report_lines.append("-" * 35)

    if failed_attempts:
        for ip, count in sorted(failed_attempts.items(), key=lambda item: item[1], reverse=True):
            report_lines.append(f"{ip}: {count} failed attempts")
    else:
        report_lines.append("No failed login attempts found.")

    report_lines.append("")
    report_lines.append("SUCCESSFUL LOGINS BY IP")
    report_lines.append("-" * 35)

    if successful_logins:
        for ip, count in successful_logins.items():
            report_lines.append(f"{ip}: {count} successful logins")
    else:
        report_lines.append("No successful logins found.")

    report_lines.append("")
    report_lines.append("INVALID USER ATTEMPTS")
    report_lines.append("-" * 35)

    if invalid_users:
        for ip, users in invalid_users.items():
            report_lines.append(f"{ip}: attempted users: {', '.join(users)}")
    else:
        report_lines.append("No invalid user attempts found.")

    report_lines.append("")
    report_lines.append("SOC ALERTS")
    report_lines.append("-" * 35)

    if alerts:
        for alert in alerts:
            report_lines.append(alert)
    else:
        report_lines.append("No alerts triggered.")

    return "\n".join(report_lines)


def main():
    if len(sys.argv) != 2:
        print("Usage: python security_log_analyzer.py sample_logs/auth.log")
        sys.exit(1)

    log_path = Path(sys.argv[1])

    if not log_path.exists():
        print(f"Error: File not found: {log_path}")
        sys.exit(1)

    failed_attempts, successful_logins, invalid_users, alerts = analyze_log(log_path)
    report = create_report(failed_attempts, successful_logins, invalid_users, alerts)

    reports_dir = Path("reports")
    reports_dir.mkdir(exist_ok=True)
    report_file = reports_dir / "alerts_report.txt"
    report_file.write_text(report, encoding="utf-8")

    print(report)
    print(f"\nReport saved to: {report_file}")


if __name__ == "__main__":
    main()
