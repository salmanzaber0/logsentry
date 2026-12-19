"""Make a real auth.log safe to share: swap real IPs, usernames and hostnames
for fake ones, and drop every non-sshd line (sudo/CRON lines can leak names).

    sudo grep sshd /var/log/auth.log | tail -n 100 > raw.log
    python sanitize_log.py raw.log > sample_real_style.log

The same real value always maps to the same fake value, so patterns (one IP
failing many times) survive. Check the output by eye before committing it, and
never commit raw.log.
"""
import re
import sys

HEADER = re.compile(r"^(?P<ts>[A-Z][a-z]{2}\s+\d{1,2} \d{2}:\d{2}:\d{2}) (?P<host>\S+) (?P<rest>sshd.*)$")
IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
USER = re.compile(r"(?P<pre>(?:\bfor|[Ii]nvalid user)\s+(?:invalid user\s+)?)(?P<user>\S+)(?P<post>\s+from\s)")
KEEP_USERS = {"root"}  # system account, not personal data


def sanitize(lines):
    ips, users = {}, {}

    def fake_ip(match):
        real = match.group(0)
        ips.setdefault(real, f"192.168.1.{len(ips) % 250 + 1}")
        return ips[real]

    def fake_user(match):
        real = match.group("user")
        if real in KEEP_USERS:
            return match.group(0)
        users.setdefault(real, f"user{len(users) + 1}")
        return match.group("pre") + users[real] + match.group("post")

    for line in lines:
        m = HEADER.match(line.strip())
        if not m:
            continue
        rest = USER.sub(fake_user, m["rest"])
        rest = IP.sub(fake_ip, rest)
        yield f"{m['ts']} demo-vm {rest}"


if __name__ == "__main__":
    source = open(sys.argv[1], encoding="utf-8", errors="replace") if len(sys.argv) > 1 else sys.stdin
    for out_line in sanitize(source):
        print(out_line)
