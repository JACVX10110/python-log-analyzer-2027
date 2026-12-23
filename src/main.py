
import argparse
from pathlib import Path

from src.log_parser import parse_log_file
from src.analyzer import analyze_events
from src.reporter import generate_csv_report, generate_txt_report


def main():
    parser = argparse.ArgumentParser(
        description="Python Log Analyzer - SSH Authentication Log Analysis"
    )

    parser.add_argument(
        "--log",
        default="logs/sample_auth.log",
        help="Path to the authentication log file."
    )

    parser.add_argument(
        "--threshold",
        type=int,
        default=5,
        help="Minimum failed attempts from an IP to generate an alert."
    )

    args = parser.parse_args()

    log_path = Path(args.log)

    if not log_path.exists():
        print(f"[ERROR] Log file not found: {log_path}")
        return

    if not log_path.is_file():
        print(f"[ERROR] The specified path is not a file: {log_path}")
        return

    try:
        print("\n========================================")
        print("       PYTHON LOG ANALYZER")
        print("========================================\n")

        print(f"[INFO] Reading log file: {log_path}")

        events = parse_log_file(str(log_path))

        if not events:
            print("[WARNING] No valid authentication events found.")
            return

        print(f"[INFO] Parsed events: {len(events)}")

        print("\n[INFO] Analyzing authentication events...")

        analysis = analyze_events(
            events,
            threshold=args.threshold
        )

        print("\n========== ANALYSIS SUMMARY ==========")
        print(f"Total events: {analysis['total_events']}")
        print(f"Failed attempts: {analysis['failed_attempts']}")
        print(f"Successful attempts: {analysis['successful_attempts']}")
        print(f"Failure rate: {analysis['failure_rate']}%")
        print(f"Suspicious IPs: {len(analysis['suspicious_ips'])}")

        print("\n[INFO] Generating security reports...")

        csv_report = generate_csv_report(events)
        txt_report = generate_txt_report(analysis)

        print("\n========== REPORTS GENERATED ==========")
        print(f"CSV report: {csv_report}")
        print(f"TXT report: {txt_report}")

        print("\n[INFO] Analysis completed successfully.\n")

    except ValueError as error:
        print(f"[ERROR] Invalid configuration: {error}")

    except OSError as error:
        print(f"[ERROR] File operation failed: {error}")


if __name__ == "__main__":
    main()
