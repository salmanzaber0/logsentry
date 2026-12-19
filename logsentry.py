"""LogSentry - Week 1: parse authentication logs into structured data.

Only use this on logs you own or have written permission to analyse.
"""
import argparse
import re

LOG_PATTERN = re.compile(
    r"^(?P<timestamp>\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2}) "
    r"sshd: (?P<status>Accepted|Failed) password for "
    r"(?P<user>\w+) from (?P<ip>\d{1,3}(?:\.\d{1,3}){3})$"
)


def parse_line(line):
    """Return a dict of fields, or None if the line doesn't match."""
    match = LOG_PATTERN.match(line.strip())
    if not match:
        return None
    entry = match.groupdict()
    entry["status"] = "success" if entry["status"] == "Accepted" else "failed"
    return entry


def parse_file(path):
    entries, malformed, total = [], 0, 0
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            total += 1
            entry = parse_line(line)
            if entry is None:
                malformed += 1
                continue
            entries.append(entry)
    return entries, total, malformed


def main():
    parser = argparse.ArgumentParser(description="LogSentry log parser")
    parser.add_argument("logfile", nargs="?", default="sample_auth.log",
                        help="path to the log file (default: sample_auth.log)")
    args = parser.parse_args()

    try:
        entries, total, malformed = parse_file(args.logfile)
    except FileNotFoundError:
        print(f"Error: file not found: {args.logfile}")
        return

    for e in entries:
        print(f"{e['timestamp']} | {e['user']:<6} | {e['ip']:<14} | {e['status']}")

    success = sum(1 for e in entries if e["status"] == "success")
    failed = sum(1 for e in entries if e["status"] == "failed")
    print("\n--- Summary ---")
    print(f"Total lines:        {total}")
    print(f"Parsed lines:       {len(entries)}")
    print(f"Successful logins:  {success}")
    print(f"Failed logins:      {failed}")
    print(f"Malformed (skipped): {malformed}")


if __name__ == "__main__":
    main()
