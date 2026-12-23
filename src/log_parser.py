
import re
import ipaddress
from pathlib import Path


LOG_PATTERN = re.compile(
    r"^(?P<timestamp>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}) "
    r"(?P<hostname>\S+) "
    r"sshd\[(?P<pid>\d+)\]: "
    r"(?P<message>.*)$"
)

AUTH_PATTERN = re.compile(
    r"(?P<status>Failed|Accepted)\s+"
    r"(?P<method>\S+)\s+for\s+"
    r"(?:(?P<invalid_user>invalid user)\s+)?"
    r"(?P<username>\S+)\s+from\s+"
    r"(?P<ip>\d{1,3}(?:\.\d{1,3}){3})\s+"
    r"port\s+(?P<port>\d+)"
)


def parse_log_line(line: str) -> dict | None:
    """Extract SSH authentication information from a log line."""

    log_match = LOG_PATTERN.match(line.strip())

    if not log_match:
        return None

    data = log_match.groupdict()
    auth_match = AUTH_PATTERN.search(data["message"])

    if not auth_match:
        return None

    auth_data = auth_match.groupdict()

    try:
        ipaddress.IPv4Address(auth_data["ip"])
    except ipaddress.AddressValueError:
        return None

    port = int(auth_data["port"])

    if not 1 <= port <= 65535:
        return None

    return {
        "timestamp": data["timestamp"],
        "hostname": data["hostname"],
        "pid": data["pid"],
        "event_type": (
            "failed" if auth_data["status"] == "Failed"
            else "success"
        ),
        "method": auth_data["method"],
        "username": auth_data["username"],
        "ip": auth_data["ip"],
        "port": port,
        "invalid_user": bool(auth_data["invalid_user"])
    }


def parse_log_file(file_path: str) -> list[dict]:
    """Read and parse a Linux SSH authentication log."""

    path = Path(file_path)

    if not path.is_file():
        raise FileNotFoundError(f"Log file not found: {file_path}")

    events = []

    with path.open("r", encoding="utf-8") as log_file:
        for line in log_file:
            event = parse_log_line(line)

            if event is not None:
                events.append(event)

    return events
