"""LogSentry - parse authentication logs and detect brute-force logins.

Only use this on logs you own or have written permission to analyse.
"""
import argparse
import re
from collections import Counter, defaultdict
from datetime import datetime, timedelta

# ---------------- Configuration (change detection settings here) ----------------
FAIL_THRESHOLD = 5          # failures needed to flag an IP...
WINDOW_SECONDS = 120        # ...within this many seconds (2 minutes)
SPRAY_USER_THRESHOLD = 5    # stretch: distinct usernames failed by one IP...
SPRAY_WINDOW_SECONDS = 300  # ...within this many seconds (5 minutes)
TOP_N = 5
# --------------------------------------------------------------------------------

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"sshd: (?P<status>Accepted|Failed) password for "
    r"(?P<user>\w+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_line(line):
    """Return a dict of fields (with a datetime in 'time'), or None."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    entry = match.groupdict()
    entry["status"] = "success" if entry["status"] == "Accepted" else "failed"
    try:
        entry["time"] = datetime.strptime(entry["timestamp"], TIME_FORMAT)
    except ValueError:  # e.g. month 13 - treat as malformed
        return None
    return entry


def parse_lines(lines):
    entries, malformed = [], 0
    for line in lines:
        entry = parse_line(line)
        if entry is None:
            malformed += 1
        else:
            entries.append(entry)
    return entries, malformed


def parse_file(path):
    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()
    entries, malformed = parse_lines(lines)
    return entries, len(lines), malformed


def failed_by_ip(entries):
    """Counter of failed logins per IP."""
    return Counter(e["ip"] for e in entries if e["status"] == "failed")


def failed_by_user(entries):
    """Counter of failed logins per username."""
    return Counter(e["user"] for e in entries if e["status"] == "failed")


def detect_bruteforce(entries, threshold=FAIL_THRESHOLD, window_seconds=WINDOW_SECONDS):
    """Flag IPs with >= threshold failures inside any window_seconds period.

    Returns {ip: (max_failures_in_window, window_start, window_end)}.
    """
    window = timedelta(seconds=window_seconds)
    times = defaultdict(list)
    for e in entries:
        if e["status"] == "failed":
            times[e["ip"]].append(e["time"])

    flagged = {}
    for ip, ts in times.items():
        ts.sort()                      # sliding window needs time order
        start = 0
        best = None
        for end in range(len(ts)):
            while ts[end] - ts[start] > window:   # drop events outside window
                start += 1
            count = end - start + 1
            if count >= threshold and (best is None or count > best[0]):
                best = (count, ts[start], ts[end])
        if best:
            flagged[ip] = best
    return flagged


def detect_spraying(entries, min_users=SPRAY_USER_THRESHOLD,
                    window_seconds=SPRAY_WINDOW_SECONDS):
    """Stretch: flag IPs failing against many different usernames in a window.

    Returns {ip: (distinct_users, window_start, window_end)}.
    """
    window = timedelta(seconds=window_seconds)
    events = defaultdict(list)
    for e in entries:
        if e["status"] == "failed":
            events[e["ip"]].append((e["time"], e["user"]))

    flagged = {}
    for ip, evs in events.items():
        evs.sort()
        start = 0
        best = None
        for end in range(len(evs)):
            while evs[end][0] - evs[start][0] > window:
                start += 1
            users = {u for _, u in evs[start:end + 1]}
            if len(users) >= min_users and (best is None or len(users) > best[0]):
                best = (len(users), evs[start][0], evs[end][0])
        if best:
            flagged[ip] = best
    return flagged


def main():
    parser = argparse.ArgumentParser(description="LogSentry log analyser")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log")
    args = parser.parse_args()

    try:
        entries, total, malformed = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}")
        return

    success = sum(1 for e in entries if e["status"] == "success")
    failed = sum(1 for e in entries if e["status"] == "failed")
    print("--- Summary ---")
    print(f"Total lines:         {total}")
    print(f"Parsed lines:        {len(entries)}")
    print(f"Successful logins:   {success}")
    print(f"Failed logins:       {failed}")
    print(f"Malformed (skipped): {malformed}")

    print(f"\n--- Top {TOP_N} IPs by failed logins ---")
    for ip, n in failed_by_ip(entries).most_common(TOP_N):
        print(f"{ip:<15} {n}")

    print(f"\n--- Top {TOP_N} usernames by failed logins ---")
    for user, n in failed_by_user(entries).most_common(TOP_N):
        print(f"{user:<15} {n}")

    print(f"\n--- ALERTS: {FAIL_THRESHOLD}+ failures within {WINDOW_SECONDS}s ---")
    alerts = detect_bruteforce(entries)
    if not alerts:
        print("No brute-force activity detected.")
    for ip, (n, first, last) in sorted(alerts.items()):
        print(f"[ALERT] {ip}: {n} failures between {first:%H:%M:%S} and {last:%H:%M:%S}")

    print(f"\n--- ALERTS: password spraying ({SPRAY_USER_THRESHOLD}+ users within {SPRAY_WINDOW_SECONDS}s) ---")
    spray = detect_spraying(entries)
    if not spray:
        print("No password spraying detected.")
    for ip, (n, first, last) in sorted(spray.items()):
        print(f"[ALERT] {ip}: {n} different usernames between {first:%H:%M:%S} and {last:%H:%M:%S}")


if __name__ == "__main__":
    main()
