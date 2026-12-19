# LogSentry: Brute-force Login Detector

LogSentry reads authentication logs and turns raw lines into structured data
(timestamp, username, IP address, result). Week 1 covers the parser; later
weeks build detection on top of it.

## Legal and Ethical Note
Scanning or attacking systems you do not own or have written permission to
test is illegal. This project uses **only generated sample logs** with made-up
users and private IP addresses (`192.168.1.x`). Only analyse logs from systems
you own or have explicit written permission to use.

## Files
- `sample_auth.log` - 60 valid generated log lines plus a few malformed ones
- `logsentry.py` - the parser

## Log format
`YYYY-MM-DD HH:MM:SS sshd: Accepted|Failed password for <user> from <ip>`

## Usage
```
python logsentry.py                 # uses sample_auth.log
python logsentry.py path/to/file.log
```

## How it works
1. Opens the file with `with open(...)` and reads it line by line.
2. A regex with named groups extracts `timestamp`, `status`, `user`, `ip`.
3. Each match becomes a dictionary stored in a list.
4. Lines that don't match are counted and skipped, never crashing the script.
5. A summary prints total, successful, failed and malformed counts.
