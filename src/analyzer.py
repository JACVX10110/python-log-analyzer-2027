
from collections import Counter


def analyze_events(events: list[dict], threshold: int = 5) -> dict:
    """Analyze SSH authentication events."""

    if threshold < 1:
        raise ValueError("Threshold must be greater than zero.")

    total_events = len(events)

    failed_events = [
        event for event in events
        if event["event_type"] == "failed"
    ]

    successful_events = [
        event for event in events
        if event["event_type"] == "success"
    ]

    failed_by_ip = Counter(
        event["ip"] for event in failed_events
    )

    suspicious_ips = {
        ip: count
        for ip, count in failed_by_ip.items()
        if count >= threshold
    }

    affected_users = sorted({
        event["username"] for event in failed_events
    })

    failure_rate = (
        round(len(failed_events) / total_events * 100, 2)
        if total_events > 0 else 0
    )

    alerts = [
        {
            "severity": "HIGH",
            "type": "REPEATED_FAILED_AUTHENTICATION",
            "ip": ip,
            "attempts": count,
            "description": (
                f"IP {ip} registered {count} failed "
                "authentication attempts."
            )
        }
        for ip, count in suspicious_ips.items()
    ]

    return {
        "total_events": total_events,
        "failed_attempts": len(failed_events),
        "successful_attempts": len(successful_events),
        "failure_rate": failure_rate,
        "failed_by_ip": dict(failed_by_ip),
        "suspicious_ips": suspicious_ips,
        "affected_users": affected_users,
        "alerts": alerts
    }
