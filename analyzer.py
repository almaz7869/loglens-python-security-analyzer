"""Small, dependency-free Apache access-log analyzer used by LogLens."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime
from pathlib import PurePosixPath
import re
from urllib.parse import unquote

LOG_PATTERN = re.compile(
    r'^(?P<ip>\S+)\s+\S+\s+\S+\s+\[(?P<time>[^]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<size>\d+|-)'
)

SUSPICIOUS_MARKERS = ("../", "%2e%2e", ".env", "wp-admin", "wp-login", "admin.php", "/etc/passwd", "cmd=")


def parse_line(line: str) -> dict | None:
    """Parse a Common/Combined Log Format request, returning None if malformed."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    row = match.groupdict()
    try:
        timestamp = datetime.strptime(row["time"], "%d/%b/%Y:%H:%M:%S %z")
    except ValueError:
        return None
    path = unquote(row["path"].split("?", 1)[0])
    return {
        "ip": row["ip"],
        "timestamp": timestamp.isoformat(),
        "method": row["method"],
        "path": path,
        "status": int(row["status"]),
        "bytes": int(row["size"]) if row["size"].isdigit() else 0,
    }


def analyze_text(text: str) -> dict:
    """Analyze Apache access-log text and return serializable metrics/findings."""
    lines = [line for line in text.splitlines() if line.strip()]
    rows, malformed = [], 0
    for line in lines:
        parsed = parse_line(line)
        if parsed is None:
            malformed += 1
        else:
            rows.append(parsed)

    by_ip = Counter(row["ip"] for row in rows)
    failed_auth = Counter(row["ip"] for row in rows if row["status"] in (401, 403))
    not_found = Counter(row["ip"] for row in rows if row["status"] == 404)
    server_errors = sum(row["status"] >= 500 for row in rows)
    total_bytes = sum(row["bytes"] for row in rows)
    findings = []

    for ip, count in failed_auth.most_common():
        if count >= 5:
            findings.append({"severity": "HIGH", "title": "Repeated authentication failures", "ip": ip,
                             "detail": f"{count} requests returned 401/403. Review the source, account lockouts, and authentication telemetry."})
    for row in rows:
        lower_path = row["path"].lower()
        marker = next((marker for marker in SUSPICIOUS_MARKERS if marker in lower_path), None)
        if marker:
            findings.append({"severity": "CRITICAL", "title": "Suspicious path probe", "ip": row["ip"],
                             "detail": f"Request {row['method']} {row['path']} contains a suspicious probe pattern ({marker})."})
    for ip, count in not_found.most_common():
        if count >= 5:
            findings.append({"severity": "MEDIUM", "title": "Possible endpoint enumeration", "ip": ip,
                             "detail": f"{count} requests returned 404. Check for scripted path discovery."})
    for ip, count in by_ip.most_common():
        if count >= 10:
            findings.append({"severity": "MEDIUM", "title": "High request volume", "ip": ip,
                             "detail": f"{count} requests in this log sample. Compare with expected client traffic and rate limits."})
    if len(rows) >= 5 and server_errors / len(rows) >= 0.2:
        findings.append({"severity": "HIGH", "title": "Elevated server error rate", "ip": "—",
                         "detail": f"{server_errors} of {len(rows)} parsed requests returned a 5xx response."})

    priority = {"CRITICAL": 0, "HIGH": 1, "MEDIUM": 2, "LOW": 3}
    findings.sort(key=lambda item: priority[item["severity"]])
    status_counts = Counter(str(row["status"]) for row in rows)
    return {
        "total_lines": len(lines), "parsed": len(rows), "malformed": malformed,
        "unique_ips": len(by_ip), "total_bytes": total_bytes,
        "server_errors": server_errors,
        "status_counts": dict(status_counts),
        "top_ips": [{"ip": ip, "requests": count} for ip, count in by_ip.most_common(5)],
        "findings": findings,
        "rows": rows[-12:][::-1],
    }


def main() -> None:
    """CLI entry point: python analyzer.py access.log [--json]."""
    import argparse
    import json
    from pathlib import Path

    parser = argparse.ArgumentParser(description="Analyze Apache access logs for common traffic risks.")
    parser.add_argument("logfile", type=Path, help="Path to a Common/Combined Log Format file")
    parser.add_argument("--json", action="store_true", help="Print a JSON report")
    args = parser.parse_args()
    report = analyze_text(args.logfile.read_text(encoding="utf-8", errors="replace"))
    if args.json:
        print(json.dumps(report, indent=2))
    else:
        print(f"Parsed {report['parsed']}/{report['total_lines']} lines · {report['unique_ips']} unique IPs · {len(report['findings'])} findings")
        for finding in report["findings"]:
            print(f"[{finding['severity']}] {finding['title']} — {finding['ip']}: {finding['detail']}")


if __name__ == "__main__":
    main()
