"""LogSentry - parse authentication logs and detect brute-force logins.

Supported formats (--format):
  simple  YYYY-MM-DD HH:MM:SS sshd: Failed password for <user> from <ip>
  auth    Linux/syslog style as found in /var/log/auth.log (sshd lines)

Only use this on logs you own or have written permission to analyse.
"""
import argparse
import csv
import json
import re
import sys
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path

# ---------------- Configuration (change detection settings here) ----------------
FAIL_THRESHOLD = 5          # failures needed to flag an IP...
WINDOW_SECONDS = 120        # ...within this many seconds (2 minutes)
SPRAY_USER_THRESHOLD = 5    # one IP failing against this many distinct usernames...
SPRAY_WINDOW_SECONDS = 300  # ...within this many seconds (5 minutes)
TOP_N = 5
DEFAULT_FILES = {"simple": "sample_auth.log", "auth": "sample_linux_auth.log"}
# --------------------------------------------------------------------------------

TIME_FORMAT = "%Y-%m-%d %H:%M:%S"
IGNORED = object()  # a valid log line that is simply not a login attempt

# ---- format 1: "simple" (Week 1-2) ----
SIMPLE_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"sshd: (?P<status>Accepted|Failed) password for "
    r"(?P<user>\w+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)

# ---- format 2: Linux auth.log / syslog ----
# Dec  9 23:58:01 demo-vm sshd[1234]: Failed password for invalid user admin from 192.168.1.200 port 40022 ssh2
SYSLOG_PATTERN = re.compile(
    r"^(?P<mon>[A-Z][a-z]{2})\s+(?P<day>\d{1,2}) (?P<clock>\d{2}:\d{2}:\d{2}) "
    r"(?P<host>\S+) (?P<proc>[\w./-]+)(?:\[\d+\])?: (?P<msg>.*)$"
)
SSH_EVENT_PATTERN = re.compile(
    r"^(?P<result>Accepted|Failed) (?P<method>[\w-]+) for (?:invalid user )?"
    r"(?P<user>\S+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3}|[0-9a-fA-F:]{2,}) port \d+"
)


class LogFileError(Exception):
    """A problem with the log file that we can explain in one friendly message."""


@dataclass
class ParseResult:
    entries: list = field(default_factory=list)
    total: int = 0
    malformed: int = 0   # looked like a log line but could not be read
    ignored: int = 0     # fine line, but not a login attempt (CRON, sudo, blank...)


# ----------------------------------- parsing -----------------------------------
def parse_simple_line(line, year=None):
    """Entry dict, IGNORED (blank line) or None (malformed)."""
    line = line.strip()
    if not line:
        return IGNORED
    match = SIMPLE_PATTERN.match(line)
    if not match:
        return None
    entry = match.groupdict()
    entry["status"] = "success" if entry["status"] == "Accepted" else "failed"
    try:
        entry["time"] = datetime.strptime(entry["timestamp"], TIME_FORMAT)
    except ValueError:  # e.g. month 13
        return None
    return entry


def parse_auth_line(line, year=None):
    """Parse one auth.log line. Syslog has no year, so `year` is assumed."""
    line = line.strip()
    if not line:
        return IGNORED
    header = SYSLOG_PATTERN.match(line)
    if not header:
        return None                              # not even a syslog line
    if not header["proc"].startswith("sshd"):
        return IGNORED                           # CRON, sudo, systemd...
    msg = header["msg"]
    event = SSH_EVENT_PATTERN.match(msg)
    if not event:
        if msg.startswith(("Accepted ", "Failed ")):
            return None                          # a login line, but cut off/garbled
        return IGNORED                           # e.g. "Connection closed by ..."
    year = year or datetime.now().year
    try:
        when = datetime.strptime(
            f"{year} {header['mon']} {header['day']} {header['clock']}",
            "%Y %b %d %H:%M:%S",
        )
    except ValueError:                           # e.g. "Feb 30"
        return None
    return {
        "timestamp": when.strftime(TIME_FORMAT),
        "status": "success" if event["result"] == "Accepted" else "failed",
        "user": event["user"],
        "ip": event["ip"],
        "time": when,
    }


PARSERS = {"simple": parse_simple_line, "auth": parse_auth_line}
parse_line = parse_simple_line  # backwards-compatible name from Week 1


def parse_lines(lines, fmt="simple", year=None):
    parse = PARSERS[fmt]
    year = year or datetime.now().year
    result = ParseResult(total=len(lines))
    for line in lines:
        parsed = parse(line, year)
        if parsed is IGNORED:
            result.ignored += 1
        elif parsed is None:
            result.malformed += 1
        else:
            result.entries.append(parsed)
    return result


def read_log_lines(path):
    """Read a file, turning common problems into a LogFileError with a hint."""
    try:
        # errors="replace": a few undecodable bytes must not crash the run
        with open(path, "r", encoding="utf-8", errors="replace") as f:
            lines = f.readlines()
    except FileNotFoundError:
        raise LogFileError(
            f"File not found: {path}\n"
            "  Check the spelling and folder. On Ubuntu the log is usually "
            "/var/log/auth.log."
        ) from None
    except IsADirectoryError:
        raise LogFileError(f"{path} is a folder, not a log file.") from None
    except PermissionError:
        raise LogFileError(
            f"Permission denied: {path}\n"
            "  On Linux try 'sudo', or copy the file somewhere you can read it."
        ) from None
    except OSError as exc:
        raise LogFileError(f"Could not read {path}: {exc.strerror or exc}") from None
    if not any(line.strip() for line in lines):
        raise LogFileError(f"File is empty: {path}\n  There is nothing to analyse.")
    return lines


def parse_file(path, fmt="simple", year=None):
    return parse_lines(read_log_lines(path), fmt, year)


# ---------------------------------- detection ----------------------------------
def failed_by_ip(entries):
    return Counter(e["ip"] for e in entries if e["status"] == "failed")


def failed_by_user(entries):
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
        ts.sort()
        start = 0
        best = None
        for end in range(len(ts)):
            while ts[end] - ts[start] > window:
                start += 1
            count = end - start + 1
            if count >= threshold and (best is None or count > best[0]):
                best = (count, ts[start], ts[end])
        if best:
            flagged[ip] = best
    return flagged


def detect_spraying(entries, min_users=SPRAY_USER_THRESHOLD,
                    window_seconds=SPRAY_WINDOW_SECONDS):
    """Flag IPs failing against many different usernames in a window.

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


def _make_alert(rule, ip, count, start, end, entries):
    users = sorted({e["user"] for e in entries
                    if e["status"] == "failed" and e["ip"] == ip
                    and start <= e["time"] <= end})
    return {"rule": rule, "ip": ip, "user": ", ".join(users), "count": count,
            "window_start": start, "window_end": end}


def build_alerts(entries):
    """Run every rule and return a list of alert dicts, oldest first."""
    alerts = []
    for ip, (n, start, end) in detect_bruteforce(entries).items():
        alerts.append(_make_alert("brute_force", ip, n, start, end, entries))
    for ip, (n, start, end) in detect_spraying(entries).items():
        alerts.append(_make_alert("password_spraying", ip, n, start, end, entries))
    alerts.sort(key=lambda a: (a["window_start"], a["ip"], a["rule"]))
    return alerts


# ----------------------------------- exports -----------------------------------
CSV_FIELDS = ["time", "ip", "user", "count", "rule", "window_end"]


def alert_row(alert):
    return {
        "time": alert["window_start"].strftime(TIME_FORMAT),
        "ip": alert["ip"],
        "user": alert["user"],
        "count": alert["count"],
        "rule": alert["rule"],
        "window_end": alert["window_end"].strftime(TIME_FORMAT),
    }


def csv_safe(value):
    """Usernames come from the log (attacker-controlled). A leading = + - @ makes
    Excel run the cell as a formula, so prefix a quote to keep it plain text."""
    if isinstance(value, str) and value[:1] in ("=", "+", "-", "@", "\t", "\r"):
        return "'" + value
    return value


def export_alerts(alerts, out_dir="."):
    """Write alerts.csv and alerts.json; return their paths."""
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    rows = [alert_row(a) for a in alerts]
    csv_path, json_path = out / "alerts.csv", out / "alerts.json"
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=CSV_FIELDS)
        writer.writeheader()
        for row in rows:
            writer.writerow({k: csv_safe(v) for k, v in row.items()})
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(rows, f, indent=2)
    return csv_path, json_path


# ----------------------------------- display -----------------------------------
def format_table(headers, rows):
    """Plain-text table with aligned columns."""
    rows = [[str(c) for c in row] for row in rows]
    widths = [max(len(h), *(len(r[i]) for r in rows)) if rows else len(h)
              for i, h in enumerate(headers)]
    line = "-+-".join("-" * w for w in widths)
    out = [" | ".join(h.ljust(w) for h, w in zip(headers, widths)), line]
    out += [" | ".join(c.ljust(w) for c, w in zip(r, widths)) for r in rows]
    return "\n".join(out)


def print_report(result, alerts, fmt):
    entries = result.entries
    success = sum(1 for e in entries if e["status"] == "success")
    failed = sum(1 for e in entries if e["status"] == "failed")
    print(f"=== LogSentry report (format: {fmt}) ===")
    print(format_table(["Metric", "Value"], [
        ["Total lines", result.total],
        ["Login events parsed", len(entries)],
        ["Successful logins", success],
        ["Failed logins", failed],
        ["Ignored (not login events)", result.ignored],
        ["Malformed (skipped)", result.malformed],
    ]))

    print(f"\n--- Top {TOP_N} IPs by failed logins ---")
    print(format_table(["IP", "Failures"], failed_by_ip(entries).most_common(TOP_N)))
    print(f"\n--- Top {TOP_N} usernames by failed logins ---")
    print(format_table(["User", "Failures"], failed_by_user(entries).most_common(TOP_N)))

    print(f"\n--- ALERTS ({FAIL_THRESHOLD}+ failures in {WINDOW_SECONDS}s, "
          f"{SPRAY_USER_THRESHOLD}+ usernames in {SPRAY_WINDOW_SECONDS}s) ---")
    if not alerts:
        print("No suspicious activity detected.")
        return
    rows = []
    for a in alerts:
        users = a["user"] if len(a["user"]) <= 28 else a["user"][:25] + "..."
        rows.append([a["window_start"].strftime(TIME_FORMAT), a["ip"], users,
                     a["count"], a["rule"]])
    print(format_table(["Time", "IP", "User(s)", "Count", "Rule"], rows))


# ------------------------------- follow (stretch) -------------------------------
def follow(path, fmt="simple", year=None, poll=1.0, stop=None, out=print):
    """Watch a log file and print alerts as new lines appear (like tail -f)."""
    parse = PARSERS[fmt]
    year = year or datetime.now().year
    keep = timedelta(seconds=max(WINDOW_SECONDS, SPRAY_WINDOW_SECONDS))
    buffer, seen, pos = [], {}, 0
    out(f"Following {path} (format: {fmt}). Press Ctrl+C to stop.")
    while not (stop and stop()):
        try:
            size = Path(path).stat().st_size
        except FileNotFoundError:
            size = 0
        if size < pos:                     # file was rotated or truncated
            pos = 0
            out("[info] log file was reset, reading from the start")
        if size > pos:
            new_entries = []
            with open(path, "r", encoding="utf-8", errors="replace", newline="") as f:
                f.seek(pos)
                while True:
                    line = f.readline()
                    if not line or not line.endswith("\n"):
                        break              # leave a half-written line for next poll
                    pos = f.tell()
                    parsed = parse(line, year)
                    if parsed not in (None, IGNORED):
                        new_entries.append(parsed)
            if new_entries:
                buffer.extend(new_entries)
                newest = max(e["time"] for e in buffer)
                buffer = [e for e in buffer if newest - e["time"] <= keep]
                for alert in build_alerts(buffer):
                    key = (alert["rule"], alert["ip"])
                    if key in seen and alert["window_start"] <= seen[key]:
                        continue           # same incident, already reported
                    seen[key] = alert["window_end"]
                    out(f"[ALERT] {alert['window_start']:%H:%M:%S} {alert['rule']} "
                        f"ip={alert['ip']} user(s)={alert['user']} count={alert['count']}")
        time.sleep(poll)


# ------------------------------------- CLI -------------------------------------
def build_parser():
    p = argparse.ArgumentParser(description="LogSentry log analyser")
    p.add_argument("logfile", nargs="?", help="path to the log file "
                   "(default: the sample file for the chosen format)")
    p.add_argument("--format", choices=sorted(PARSERS), default="simple",
                   help="log format: simple (default) or auth (Linux auth.log)")
    p.add_argument("--year", type=int, help="year to assume for auth.log lines "
                   "(syslog has no year; default: current year)")
    p.add_argument("--output-dir", default=".", help="where to write alerts.csv "
                   "and alerts.json (default: current folder)")
    p.add_argument("--no-export", action="store_true", help="do not write CSV/JSON")
    p.add_argument("--follow", action="store_true",
                   help="watch the file and print alerts as new lines appear")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    path = args.logfile or DEFAULT_FILES[args.format]

    if args.follow:
        if not Path(path).exists():
            print(f"Error: File not found: {path}", file=sys.stderr)
            return 1
        try:
            follow(path, args.format, args.year)
        except KeyboardInterrupt:
            print("\nStopped.")
        return 0

    try:
        result = parse_file(path, args.format, args.year)
    except LogFileError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1

    if not result.entries:
        other = "auth" if args.format == "simple" else "simple"
        print(f"Error: no login events found in {path} using --format {args.format}.\n"
              f"  Wrong format? Try --format {other}.", file=sys.stderr)
        return 1

    alerts = build_alerts(result.entries)
    print_report(result, alerts, args.format)

    if not args.no_export:
        try:
            csv_path, json_path = export_alerts(alerts, args.output_dir)
        except OSError as exc:
            print(f"\nError: could not write alerts: {exc.strerror or exc}", file=sys.stderr)
            return 1
        print(f"\nExported {len(alerts)} alert(s) to {csv_path} and {json_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
