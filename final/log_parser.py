"""
Simple parser for Linux sshd auth logs (/var/log/auth.log).

Finds failed SSH logins and groups them by source IP.

Run with:  uv run log_parser.py sample_logs/auth.log
"""

import re
import sys

# "Failed password for root from 1.2.3.4 port 22 ssh2"
# "Failed password for invalid user admin from 1.2.3.4 port 22 ssh2"
FAILED_RE = re.compile(r"Failed password for (?:invalid user )?(\S+) from (\S+) port")

# "Invalid user admin from 1.2.3.4 port 22"
INVALID_RE = re.compile(r"Invalid user (\S*) from (\S+) port")


def parse_auth_log(path: str) -> dict:
    """
    Read an sshd auth log and return failed login info per IP.

    Returns a dict like:
        {"1.2.3.4": {"failed_attempts": 3, "usernames": ["admin", "root"]}}

    failed_attempts counts "Failed password" lines. "Invalid user" lines are
    only used for usernames, since sshd logs a "Failed password" line for the
    same attempt and counting both would double count it.
    """
    results = {}

    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            failed = FAILED_RE.search(line)
            invalid = INVALID_RE.search(line)
            match = failed or invalid
            if not match:
                continue

            user, ip = match.groups()
            entry = results.setdefault(ip, {"failed_attempts": 0, "usernames": set()})
            if failed:
                entry["failed_attempts"] += 1
            if user:
                entry["usernames"].add(user)

    # turn the sets into sorted lists so the result is easy to print / send as JSON
    for entry in results.values():
        entry["usernames"] = sorted(entry["usernames"])

    return results


if __name__ == "__main__":
    log_path = sys.argv[1] if len(sys.argv) > 1 else "sample_logs/auth.log"
    data = parse_auth_log(log_path)

    # show the noisiest IPs first
    by_attempts = sorted(
        data.items(), key=lambda item: item[1]["failed_attempts"], reverse=True
    )
    for ip, info in by_attempts:
        users = ", ".join(info["usernames"])
        print(f"{ip:<16} {info['failed_attempts']:>3} failed   users: {users}")
