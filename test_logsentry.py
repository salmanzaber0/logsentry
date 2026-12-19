from logsentry import (parse_lines, detect_bruteforce, detect_spraying,
                       failed_by_ip, parse_file)


def make_log(ip, user, seconds_list, word="Failed", date="2026-12-14", base_min=0):
    """Build log lines for one IP; seconds_list = offsets from 08:00:00."""
    lines = []
    for s in seconds_list:
        h, rem = divmod(s, 3600)
        m, sec = divmod(rem, 60)
        lines.append(f"{date} {8 + h:02d}:{m:02d}:{sec:02d} sshd: {word} password for {user} from {ip}")
    return lines


def entries_from(lines):
    entries, _ = parse_lines(lines)
    return entries


def test_burst_is_flagged():
    e = entries_from(make_log("192.168.1.5", "admin", [0, 10, 20, 30, 40]))
    assert "192.168.1.5" in detect_bruteforce(e, threshold=5, window_seconds=120)


def test_failures_spread_over_an_hour_not_flagged():
    e = entries_from(make_log("192.168.1.6", "bob", [0, 900, 1800, 2700, 3600]))
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}


def test_below_threshold_not_flagged():
    e = entries_from(make_log("192.168.1.7", "bob", [0, 10, 20, 30]))
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}


def test_exactly_at_window_edge_is_flagged():
    e = entries_from(make_log("192.168.1.8", "bob", [0, 30, 60, 90, 120]))
    assert "192.168.1.8" in detect_bruteforce(e, threshold=5, window_seconds=120)


def test_just_outside_window_not_flagged():
    e = entries_from(make_log("192.168.1.8", "bob", [0, 30, 60, 90, 121]))
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}


def test_successful_logins_are_ignored():
    e = entries_from(make_log("192.168.1.9", "bob", [0, 5, 10, 15, 20, 25], word="Accepted"))
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}


def test_unsorted_log_still_detected():
    e = entries_from(make_log("192.168.1.10", "bob", [40, 0, 30, 10, 20]))
    assert "192.168.1.10" in detect_bruteforce(e, threshold=5, window_seconds=120)


def test_config_can_change_threshold_and_window():
    e = entries_from(make_log("192.168.1.11", "bob", [0, 100, 200]))
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}
    assert "192.168.1.11" in detect_bruteforce(e, threshold=3, window_seconds=300)


def test_ips_are_counted_separately():
    lines = make_log("192.168.1.20", "a", [0, 10, 20]) + make_log("192.168.1.21", "a", [5, 15])
    e = entries_from(lines)
    assert detect_bruteforce(e, threshold=5, window_seconds=120) == {}
    assert failed_by_ip(e)["192.168.1.20"] == 3


def test_password_spraying_flagged():
    lines = []
    for i, u in enumerate(["alice", "bob", "carol", "dave", "eve"]):
        lines += make_log("192.168.1.30", u, [i * 20])
    e = entries_from(lines)
    assert "192.168.1.30" in detect_spraying(e, min_users=5, window_seconds=300)


def test_same_user_repeated_is_not_spraying():
    e = entries_from(make_log("192.168.1.31", "bob", [0, 10, 20, 30, 40, 50]))
    assert detect_spraying(e, min_users=5, window_seconds=300) == {}


def test_sample_log_flags_attacker_but_not_slow_ip():
    entries, _, _ = parse_file("sample_auth.log")
    flagged = detect_bruteforce(entries, threshold=5, window_seconds=120)
    assert "192.168.1.200" in flagged
    assert "192.168.1.60" not in flagged
    assert "192.168.1.99" in detect_spraying(entries, min_users=5, window_seconds=300)
