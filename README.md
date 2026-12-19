# LogSentry: Brute-force Login Detector

LogSentry reads authentication logs, turns raw lines into structured data and
flags suspicious login behaviour.

- **Week 1:** parse log lines into timestamp, user, IP and status.
- **Week 2:** sliding-window brute-force detection and password-spraying detection.
- **Week 3:** real Linux `auth.log` format, CSV/JSON alert export, safe error
  handling, a log sanitiser and a `--follow` live mode.

## Legal and Ethical Note
Scanning or attacking systems you do not own or have written permission to
test is illegal. Only analyse logs from systems you own or have explicit
written permission to use.

**No real personal data is in this repo.** Every log here is generated, with
made-up users, a fake hostname (`demo-vm`) and private IPs. Real logs contain
usernames and IP addresses of real people, so run them through
`sanitize_log.py` before sharing, and never commit the raw file
(`.gitignore` blocks `raw*.log` and `auth.log` as a safety net).

## Files
| File | Purpose |
|------|---------|
| `logsentry.py` | parsers, detection rules, exports, CLI |
| `sanitize_log.py` | replaces real IPs/usernames/hostnames with fake ones |
| `sample_auth.log` | generated log, `simple` format |
| `sample_linux_auth.log` | generated log, Linux `auth` format (with noise and bad lines) |
| `alerts.csv`, `alerts.json` | example output from `sample_linux_auth.log` |
| `test_logsentry.py`, `test_week3.py` | pytest tests |

## Log formats
```
simple: 2026-12-14 08:15:23 sshd: Failed password for alice from 192.168.1.10
auth:   Dec 10 00:10:05 demo-vm sshd[2210]: Failed password for invalid user admin from 192.168.1.200 port 40001 ssh2
```
For `auth`, only sshd login attempts (`Accepted`/`Failed`) become events. Other
valid lines (CRON, sudo, "Connection closed"...) are **ignored**, while garbled
or truncated login lines are counted as **malformed**. Syslog timestamps have no
year, so LogSentry assumes the current year; use `--year 2026` to set it.

## Usage
```
python logsentry.py                                  # simple format, sample_auth.log
python logsentry.py sample_linux_auth.log --format auth --year 2026
python logsentry.py /var/log/auth.log --format auth  # your own machine (may need sudo)
python logsentry.py file.log --output-dir reports    # choose where exports go
python logsentry.py file.log --no-export             # terminal report only
python logsentry.py live.log --format auth --follow  # watch for new lines
python -m pytest                                     # run the tests
```
Exit code is `0` on success and `1` on a handled error.

## Detection rules
| Rule | Default | Meaning |
|------|---------|---------|
| `brute_force` | `FAIL_THRESHOLD = 5`, `WINDOW_SECONDS = 120` | 5+ failures from one IP within 2 minutes |
| `password_spraying` | `SPRAY_USER_THRESHOLD = 5`, `SPRAY_WINDOW_SECONDS = 300` | one IP failing against 5+ different usernames within 5 minutes |

Change them in the constants at the top of `logsentry.py`.

## Exports
Each alert is written to `alerts.csv` and `alerts.json` with the fields
`time` (window start), `ip`, `user`, `count`, `rule` and `window_end`.
Usernames come from the log, so an attacker could choose a name like
`=HYPERLINK(...)`. The CSV writer prefixes such values with `'` so Excel
never runs them as formulas (CSV injection).

## Error handling
| Situation | Behaviour |
|-----------|-----------|
| Missing file | `Error: File not found...` with a hint, no traceback |
| Empty file | `Error: File is empty...` |
| Folder instead of file / no permission | clear message, suggests `sudo` where relevant |
| Wrong `--format` | `no login events found... Try --format auth` |
| Bad bytes, garbage, truncated lines | counted as malformed and skipped |
| Cannot write exports | `could not write alerts` message |

## Sanitising your own logs
```
sudo grep sshd /var/log/auth.log | tail -n 100 > raw.log
python sanitize_log.py raw.log > sample_real_style.log
```
The same real IP/user always maps to the same fake one, so attack patterns
survive. Non-sshd lines are dropped because sudo/CRON lines can leak names.
Read the output yourself before committing it.

## Live mode (`--follow`)
Reads the existing file, then polls for new lines (like `tail -f`) and prints
an alert the first time a rule fires for an IP. It copes with half-written
lines and log rotation. Stop with `Ctrl+C`.

## Example output
```
Time                | IP            | User(s)                      | Count | Rule
--------------------+---------------+------------------------------+-------+------------------
2026-12-10 00:10:00 | 192.168.1.200 | admin, root                  | 8     | brute_force
2026-12-10 00:30:00 | 192.168.1.99  | git, mysql, oracle, pi, p... | 6     | password_spraying
```
`10.0.0.50` (5 failures spread over almost an hour) is correctly **not** flagged.

## Tests
34 tests: Week 2 detection rules, the auth.log parser (padded days, ignored vs
malformed lines, year handling, day rollover), CSV/JSON export, CSV-injection
protection, every error case above, follow mode and the sanitiser.
