import csv
import json
import threading
import time

from logsentry import (IGNORED, LogFileError, build_alerts, csv_safe, export_alerts,
                       follow, main, parse_auth_line, parse_file, parse_lines,
                       read_log_lines)
from sanitize_log import sanitize

FAILED = "Dec 10 00:10:05 demo-vm sshd[1]: Failed password for invalid user admin from 192.168.1.200 port 40001 ssh2"


# ---------- auth.log parser ----------
def test_auth_failed_invalid_user():
    e = parse_auth_line(FAILED, 2026)
    assert (e["user"], e["ip"], e["status"]) == ("admin", "192.168.1.200", "failed")
    assert e["timestamp"] == "2026-12-10 00:10:05"


def test_auth_accepted_publickey():
    line = "Dec 10 00:01:00 demo-vm sshd[2]: Accepted publickey for alice from 192.168.1.10 port 5 ssh2"
    assert parse_auth_line(line, 2026)["status"] == "success"


def test_auth_single_digit_day_is_padded_with_two_spaces():
    line = "Dec  9 23:58:01 demo-vm sshd[3]: Failed password for bob from 192.168.1.11 port 5 ssh2"
    assert parse_auth_line(line, 2026)["timestamp"] == "2026-12-09 23:58:01"


def test_auth_year_option_changes_timestamp():
    assert parse_auth_line(FAILED, 2024)["timestamp"].startswith("2024-")


def test_non_login_lines_are_ignored_not_malformed():
    cron = "Dec 10 00:05:01 demo-vm CRON[9]: pam_unix(cron:session): session opened for user root"
    closed = "Dec 10 00:05:02 demo-vm sshd[4]: Connection closed by 192.168.1.5 port 22 [preauth]"
    assert parse_auth_line(cron, 2026) is IGNORED
    assert parse_auth_line(closed, 2026) is IGNORED
    assert parse_auth_line("", 2026) is IGNORED


def test_truncated_login_line_is_malformed():
    assert parse_auth_line("Dec 10 00:20:11 demo-vm sshd[5]: Failed password for admin from", 2026) is None


def test_impossible_date_and_garbage_are_malformed():
    assert parse_auth_line("Feb 30 00:25:00 demo-vm sshd[6]: Failed password for x from 192.168.1.5 port 1 ssh2", 2026) is None
    assert parse_auth_line("@@@ garbage", 2026) is None


def test_sample_linux_log_counts_and_alerts():
    result = parse_file("sample_linux_auth.log", "auth", 2026)
    assert result.malformed == 3
    assert result.ignored > 0
    alerts = build_alerts(result.entries)
    flagged = {(a["ip"], a["rule"]) for a in alerts}
    assert ("192.168.1.200", "brute_force") in flagged
    assert ("192.168.1.99", "password_spraying") in flagged
    assert all(a["ip"] != "10.0.0.50" for a in alerts)   # slow attacker not flagged


def test_day_rollover_log_is_sorted_correctly():
    lines = [
        "Dec  9 23:59:50 h sshd[1]: Failed password for a from 192.168.1.1 port 1 ssh2",
        "Dec 10 00:00:10 h sshd[1]: Failed password for a from 192.168.1.1 port 1 ssh2",
    ]
    e = parse_lines(lines, "auth", 2026).entries
    assert (e[1]["time"] - e[0]["time"]).seconds == 20


# ---------- exports ----------
def sample_alerts():
    return build_alerts(parse_file("sample_linux_auth.log", "auth", 2026).entries)


def test_export_writes_csv_and_json(tmp_path):
    csv_path, json_path = export_alerts(sample_alerts(), tmp_path)
    rows = list(csv.DictReader(open(csv_path, encoding="utf-8")))
    data = json.load(open(json_path, encoding="utf-8"))
    assert list(rows[0].keys())[:5] == ["time", "ip", "user", "count", "rule"]
    assert len(rows) == len(data) == 3
    assert {"time", "ip", "user", "count", "rule"} <= set(data[0])


def test_export_creates_missing_folder(tmp_path):
    export_alerts([], tmp_path / "new" / "dir")
    assert (tmp_path / "new" / "dir" / "alerts.csv").exists()


def test_csv_formula_injection_is_neutralised():
    assert csv_safe("=HYPERLINK(\"http://evil\")").startswith("'")
    assert csv_safe("admin") == "admin"
    assert csv_safe(5) == 5


# ---------- error handling ----------
def run(argv, capsys):
    code = main(argv)
    cap = capsys.readouterr()
    return code, cap.out, cap.err


def test_missing_file_is_friendly(capsys):
    code, out, err = run(["nope.log"], capsys)
    assert code == 1 and "File not found" in err and "Traceback" not in err


def test_empty_file_message(tmp_path, capsys):
    f = tmp_path / "empty.log"
    f.write_text("")
    code, _, err = run([str(f), "--no-export"], capsys)
    assert code == 1 and "empty" in err.lower()


def test_directory_instead_of_file(tmp_path, capsys):
    code, _, err = run([str(tmp_path)], capsys)
    assert code == 1 and "Error" in err and "Traceback" not in err


def test_wrong_format_suggests_other_format(capsys):
    code, _, err = run(["sample_linux_auth.log", "--no-export"], capsys)   # default simple
    assert code == 1 and "--format auth" in err


def test_binary_garbage_does_not_crash(tmp_path, capsys):
    f = tmp_path / "bin.log"
    f.write_bytes(b"\xff\xfe\x00\x01garbage\n" + FAILED.encode() + b"\n")
    code, out, _ = run([str(f), "--format", "auth", "--year", "2026", "--no-export"], capsys)
    assert code == 0 and "Malformed" in out


def test_unwritable_output_dir_is_friendly(tmp_path, capsys):
    blocker = tmp_path / "file.txt"
    blocker.write_text("x")                       # a file where a folder is needed
    code, _, err = run(["sample_auth.log", "--output-dir", str(blocker / "sub")], capsys)
    assert code == 1 and "could not write" in err and "Traceback" not in err


def test_full_run_writes_exports(tmp_path, capsys):
    code, out, _ = run(["sample_linux_auth.log", "--format", "auth", "--year", "2026",
                        "--output-dir", str(tmp_path)], capsys)
    assert code == 0 and "192.168.1.200" in out
    assert (tmp_path / "alerts.csv").exists() and (tmp_path / "alerts.json").exists()


def test_read_log_lines_raises_logfileerror(tmp_path):
    try:
        read_log_lines(tmp_path / "missing.log")
    except LogFileError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("expected LogFileError")


# ---------- follow mode ----------
def test_follow_alerts_on_new_lines(tmp_path):
    log = tmp_path / "live.log"
    log.write_text("")
    out = []

    def writer():
        time.sleep(0.2)
        with open(log, "a") as f:
            for i in range(6):
                f.write(f"Dec 10 00:10:{i * 5:02d} demo-vm sshd[1]: Failed password for invalid user admin "
                        f"from 192.168.1.200 port {4000 + i} ssh2\n")

    t = threading.Thread(target=writer)
    t.start()
    deadline = time.time() + 5
    follow(str(log), "auth", 2026, poll=0.05,
           stop=lambda: any("[ALERT]" in o for o in out) or time.time() > deadline,
           out=out.append)
    t.join()
    alerts = [o for o in out if "[ALERT]" in o]
    assert len(alerts) == 1 and "192.168.1.200" in alerts[0]


# ---------- sanitiser ----------
def test_sanitiser_removes_real_data_and_non_sshd_lines():
    raw = [
        "Dec 10 00:10:05 real-laptop-name sshd[1]: Failed password for invalid user maria from 203.0.113.77 port 1 ssh2",
        "Dec 10 00:10:06 real-laptop-name sshd[1]: Failed password for invalid user maria from 203.0.113.77 port 2 ssh2",
        "Dec 10 00:10:07 real-laptop-name sudo: maria : TTY=pts/0 ; COMMAND=/bin/ls",
    ]
    out = list(sanitize(raw))
    text = "\n".join(out)
    assert len(out) == 2                                  # sudo line dropped
    assert "maria" not in text and "203.0.113.77" not in text and "real-laptop-name" not in text
    assert out[0].split("from ")[1].split()[0] == out[1].split("from ")[1].split()[0]  # consistent mapping
