
import csv
from pathlib import Path
from datetime import datetime


def generate_csv_report(events: list[dict], output_dir: str = "reports") -> str:
    """Export authentication events to a CSV report."""

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    filename = directory / "authentication_report.csv"

    if events:
        fieldnames = list(events[0].keys())
    else:
        fieldnames = [
            "timestamp", "hostname", "pid", "event_type",
            "method", "username", "ip", "port", "invalid_user"
        ]

    with filename.open("w", newline="", encoding="utf-8") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(events)

    return str(filename)


def generate_txt_report(
    analysis: dict,
    output_dir: str = "reports"
) -> str:
    """Generate a human-readable security analysis report."""

    directory = Path(output_dir)
    directory.mkdir(parents=True, exist_ok=True)

    filename = directory / "security_summary.txt"

    with filename.open("w", encoding="utf-8") as file:

        file.write("=" * 55 + "\n")
        file.write("PYTHON LOG ANALYZER - SECURITY REPORT\n")
        file.write("=" * 55 + "\n\n")

        file.write(
            f"Generated: {datetime.now().astimezone().isoformat(timespec='seconds')}\n\n"
        )

        file.write("GENERAL STATISTICS\n")
        file.write("-" * 55 + "\n")

        file.write(f"Total events: {analysis['total_events']}\n")
        file.write(f"Failed attempts: {analysis['failed_attempts']}\n")
        file.write(f"Successful attempts: {analysis['successful_attempts']}\n")
        file.write(f"Failure rate: {analysis['failure_rate']}%\n\n")

        file.write("FAILED ATTEMPTS BY IP\n")
        file.write("-" * 55 + "\n")

        for ip, count in analysis["failed_by_ip"].items():
            file.write(f"{ip}: {count} failed attempts\n")

        file.write("\nAFFECTED USERS\n")
        file.write("-" * 55 + "\n")

        for username in analysis["affected_users"]:
            file.write(f"- {username}\n")

        file.write("\nSECURITY ALERTS\n")
        file.write("-" * 55 + "\n")

        if analysis["alerts"]:
            for alert in analysis["alerts"]:
                file.write(f"Severity: {alert['severity']}\n")
                file.write(f"Type: {alert['type']}\n")
                file.write(f"IP: {alert['ip']}\n")
                file.write(f"Attempts: {alert['attempts']}\n")
                file.write(f"Description: {alert['description']}\n\n")
        else:
            file.write("No alerts generated.\n")

        file.write("\n" + "=" * 55 + "\n")
        file.write("END OF REPORT\n")
        file.write("=" * 55 + "\n")

    return str(filename)
