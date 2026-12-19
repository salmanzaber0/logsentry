# LogSentry: Brute-force Login Detector

LogSentry reads authentication logs, turns raw lines into structured data and
flags suspicious login behaviour.

- **Week 1:** parse log lines into timestamp, user, IP and status.
- **Week 2:** count failed logins, detect brute-force bursts with a sliding
  time window, and detect password spraying (stretch goal).

## Legal and Ethical Note
Scanning or attacking systems you do not own or have written permission to
test is illegal. This project uses **only generated sample logs** with made-up
users and private IP addresses (`192.168.1.x`). Only analyse logs from systems
you own or have explicit written permission to use.

## Files
- `logsentry.py` - parser and detection rules
- `test_logsentry.py` - pytest tests
- `sample_auth.log` - generated log (82 lines, includes malformed lines and
  three planted scenarios, below)

## Log format
`YYYY-MM-DD HH:MM:SS sshd: Accepted|Failed password for <user> from <ip>`

## Usage
```
python logsentry.py                 # uses sample_auth.log
python logsentry.py path/to/file.log
python -m pytest                    # run the tests
```

## Detection rules
| Rule | Default | Meaning |
|------|---------|---------|
| Brute force | `FAIL_THRESHOLD = 5`, `WINDOW_SECONDS = 120` | 5+ failed logins from one IP within 2 minutes |
| Password spraying | `SPRAY_USER_THRESHOLD = 5`, `SPRAY_WINDOW_SECONDS = 300` | one IP failing against 5+ different usernames within 5 minutes |

All settings are constants at the top of `logsentry.py`; change them in that
one place.

**How the sliding window works:** for each IP, failure times are sorted. Two
pointers (`start`, `end`) move through the list; when the oldest event in the
window is older than the window length, `start` moves forward. If the number of
events in the window reaches the threshold, the IP is flagged.

## Sample data scenarios
| IP | Behaviour | Result |
|----|-----------|--------|
| 192.168.1.200 | 8 failures in 70 seconds | flagged (brute force) |
| 192.168.1.60 | 5 failures spread over one hour | **not** flagged |
| 192.168.1.99 | 6 different usernames in under 2 minutes | flagged (spraying and brute force) |

## Example output
```
--- Top 5 IPs by failed logins ---
192.168.1.200   8
...
[ALERT] 192.168.1.200: 8 failures between 10:00:00 and 10:01:10
[ALERT] 192.168.1.99: 6 different usernames between 10:30:00 and 10:31:40
```

## Tests
12 pytest tests cover: burst flagged, slow failures not flagged, below
threshold, window edge cases (exactly 120s vs 121s), successful logins ignored,
unsorted logs, configurable settings, per-IP separation, password spraying,
and the real sample log.
