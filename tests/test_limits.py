import time

import pytest

import phishing_checker.cli as main
import phishing_checker.reputation as reputation
from conftest import PASSING_AUTH, FakeOpener, all_lines, email_with_urls
from phishing_checker.auth_checks import parse_authentication_results
from phishing_checker.limits import AnalysisLimits, describe_limit
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report
from phishing_checker.analysis import analyze_email


class FakeClock:
    def __init__(self):
        self.now = 0.0
        self.sleeps = []

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.sleeps.append(seconds)
        self.now += seconds


@pytest.fixture
def clock(monkeypatch):
    fake = FakeClock()
    monkeypatch.setattr(reputation, "_now", fake.time)
    monkeypatch.setattr(reputation, "_sleep", fake.sleep)
    return fake


def _limit(result, name):
    return next(record for record in result["limits_exceeded"] if record["limit"] == name)


def _write_emails(folder, count):
    for number in range(count):
        (folder / f"m{number:02}.eml").write_text("From: a@shop.example\nSubject: hi\n\nhello\n", encoding="utf-8")


def _links(*domains):
    return [f"https://{domain}/" for domain in domains]


# --- Authentication-Results parsing ---

def test_deeply_nested_comments_are_parsed_in_linear_time():
    depth = 200_000
    value = "mx.example.com; spf=fail " + "(" * depth + ")" * depth + "; dkim=pass"

    started = time.perf_counter()
    result = parse_authentication_results(value)

    assert result == {"spf": "fail", "dkim": "pass"}
    assert time.perf_counter() - started < 2


def test_comment_stripping_respects_quotes_and_escapes():
    value = (
        'mx.example.com; spf=pass (comment with ; and "quote") smtp.mailfrom="a(b)c@x.example"; '
        "dkim=fail (x \\) y); dmarc=none"
    )

    assert parse_authentication_results(value) == {"spf": "pass", "dkim": "fail", "dmarc": "none"}


# --- Files per run ---

def test_only_max_files_are_analyzed_and_reported(tmp_path, capsys):
    folder = tmp_path / "emails"
    folder.mkdir()
    _write_emails(folder, 23)
    output = tmp_path / "report.txt"

    main.main([str(folder), "--offline", "--output", str(output)])
    report = output.read_text(encoding="utf-8")
    stderr = capsys.readouterr().err

    expected = "Files per run: 23 found, limit 20 - only the first 20 files were analyzed (raise with --max-files)"
    assert "Total emails processed: 20" in report
    assert expected in report
    assert "m22.eml" in report and "m19.eml" in report
    assert f"Warning: {expected}" in stderr


def test_max_files_flag_raises_the_limit(tmp_path):
    folder = tmp_path / "emails"
    folder.mkdir()
    _write_emails(folder, 23)
    output = tmp_path / "report.txt"

    main.main([str(folder), "--offline", "--max-files", "25", "--output", str(output)])
    report = output.read_text(encoding="utf-8")

    assert "Total emails processed: 23" in report
    assert "Files per run" not in report


def test_invalid_limit_values_are_rejected(tmp_path):
    with pytest.raises(SystemExit):
        main.main([str(tmp_path), "--max-urls", "0"])


def test_missing_path_is_reported_without_traceback(tmp_path, capsys):
    code = main.main([str(tmp_path / "missing.eml"), "--offline"])

    assert code == 2
    assert capsys.readouterr().err.strip().endswith(f"Error: File not found: {tmp_path / 'missing.eml'}")


def test_folder_without_emails_is_reported_without_traceback(tmp_path, capsys):
    code = main.main([str(tmp_path), "--offline"])

    assert code == 2
    assert "Error: No .eml files found in the provided paths." in capsys.readouterr().err


def test_unwritable_report_path_is_reported_without_traceback(tmp_path, capsys):
    eml = tmp_path / "a.eml"
    eml.write_text("From: a@shop.example\nSubject: hi\n\nhello\n", encoding="utf-8")

    code = main.main([str(eml), "--offline", "--output", str(tmp_path / "no" / "dir" / "r.txt")])

    assert code == 2
    assert "Error: cannot write the report to" in capsys.readouterr().err


# --- File size ---

def test_oversized_file_is_reported_and_not_analyzed(tmp_path):
    eml = tmp_path / "big.eml"
    eml.write_bytes(b"From: a@shop.example\n\n" + b"x" * 2000)

    result = main.analyze_email_file(str(eml), offline=True, limits=AnalysisLimits(max_file_size=1000))
    report = render_report(result)

    assert result["status"] == "error"
    assert _limit(result, "max_file_size")["value"] == eml.stat().st_size
    assert "Result: not analyzed" in report
    assert "the file was not analyzed (raise with --max-size)" in report
    assert "clean" not in report
    assert "Indicators:" not in report


def test_oversized_file_is_never_read(tmp_path, monkeypatch):
    eml = tmp_path / "big.eml"
    eml.write_bytes(b"x" * 2000)
    monkeypatch.setattr(main, "read_email_file", lambda path: pytest.fail("oversized file was read"))

    result = main.analyze_email_file(str(eml), offline=True, limits=AnalysisLimits(max_file_size=1000))

    assert result["limits_exceeded"][0]["limit"] == "max_file_size"


# --- Content limits: text part size, links, URL length, MIME parts ---

def test_large_text_part_is_cut_reported_and_never_clean():
    raw = "From: a@shop.example\nSubject: x\nContent-Type: text/plain\n\n" + "a" * 200 + " http://10.0.0.1/hidden\n"
    limits = AnalysisLimits(max_text_part_size=100)

    parsed = parse_email(raw, limits)
    result = analyze_email(parsed, external_checks=False, limits=limits)

    assert parsed["urls"] == []
    assert _limit(result, "max_text_part_size")["detail"] == "part 1 (text/plain)"
    assert result["status"] == "indicators"
    assert "Analysis incomplete: Text part size limit exceeded" in result["signal_summary"]["medium"]


def test_link_limit_is_reported_and_never_clean():
    links = " ".join(f"https://site{number}.example.net/" for number in range(5))
    raw = f"From: a@shop.example\nSubject: x\n\n{links}\n"
    limits = AnalysisLimits(max_urls=3)

    parsed = parse_email(raw, limits)
    result = analyze_email(parsed, external_checks=False, limits=limits)
    record = _limit(result, "max_urls")

    assert len(parsed["urls"]) == 3
    assert (record["value"], record["max"]) == (5, 3)
    assert result["status"] == "indicators"
    assert describe_limit(record) == "Links: 5 found, limit 3 - only the first 3 were checked (raise with --max-urls)"


def test_overlong_url_is_not_analyzed_but_flagged():
    url = "http://10.0.0.1/" + "a" * 100
    email = {"from": "a@shop.example", **PASSING_AUTH, "urls": [url]}

    result = analyze_email(email, external_checks=False, limits=AnalysisLimits(max_url_length=50))

    assert not any("raw IP" in line for line in all_lines(result))
    assert any(item.startswith("Abnormally long URL was not analyzed") for item in result["signal_summary"]["medium"])
    assert _limit(result, "max_url_length")["action"] == "1 link(s) longer than the limit were not analyzed"


def test_mime_part_limit_is_reported():
    attachments = "".join(
        f'--b\nContent-Type: application/octet-stream\nContent-Disposition: attachment; filename="f{n}.exe"\n\nAAAA\n'
        for n in range(10)
    )
    raw = f'From: a@shop.example\nSubject: x\nMIME-Version: 1.0\nContent-Type: multipart/mixed; boundary="b"\n\n{attachments}--b--\n'
    limits = AnalysisLimits(max_mime_parts=4)

    parsed = parse_email(raw, limits)
    record = _limit(parsed, "max_mime_parts")

    assert parsed["attachments"] == ["f0.exe", "f1.exe", "f2.exe"]  # the container is part 1
    assert (record["value"], record["max"]) == (11, 4)


def test_report_shows_exceeded_limits_block():
    links = " ".join(f"https://site{number}.example.net/" for number in range(5))
    limits = AnalysisLimits(max_urls=3)
    result = analyze_email(parse_email(f"From: a@shop.example\nSubject: x\n\n{links}\n", limits), external_checks=False, limits=limits)
    result["file"] = "spam.eml"

    single = render_report(result)
    batch = render_batch_report([result])

    line = "- Links: 5 found, limit 3 - only the first 3 were checked (raise with --max-urls)"
    assert "LIMITS EXCEEDED (analysis is incomplete):" in single and line in single
    assert "Limits exceeded: 1" in batch and f"  {line}" in batch


# --- Error isolation ---

def test_broken_file_does_not_stop_the_batch(tmp_path, monkeypatch, capsys):
    folder = tmp_path / "emails"
    folder.mkdir()
    (folder / "bad.eml").write_text("From: a@shop.example\nSubject: BROKEN\n\nx\n", encoding="utf-8")
    (folder / "good.eml").write_text("From: a@shop.example\nSubject: hi\n\nhello\n", encoding="utf-8")
    real_parse = main.parse_email

    def flaky_parse(raw, limits):
        if b"BROKEN" in raw:
            raise RecursionError("too deep")
        return real_parse(raw, limits)

    monkeypatch.setattr(main, "parse_email", flaky_parse)
    output = tmp_path / "report.txt"

    main.main([str(folder), "--offline", "--output", str(output)])
    report = output.read_text(encoding="utf-8")
    stderr = capsys.readouterr().err

    assert "Not analyzed: 1" in report
    assert "Error: analysis failed: RecursionError: too deep" in report
    assert "- File: good.eml" in report and "With indicators: 1" in report
    assert "Warning: 1 file(s) could not be analyzed:" in stderr


# --- VirusTotal budget ---

def test_vt_requests_per_run_are_limited(opener):
    result = analyze_email(email_with_urls(*_links(*(f"site{n}-example.net" for n in range(6)))))
    record = _limit(result, "vt_max_requests")

    assert len(opener.requests) == 4
    assert record["action"] == "2 domain(s) of this email were not checked in VirusTotal"
    assert record["hint"] == "use --vt-wait to check all domains"
    assert "VirusTotal request limit per run reached; some domains were not checked" in result["signal_summary"]["note"]


def test_cached_domains_do_not_use_the_budget(opener):
    reputation.configure_virustotal(max_requests=1)

    first = analyze_email(email_with_urls(*_links("evil-domain.com")))
    second = analyze_email(email_with_urls(*_links("login.evil-domain.com")))

    assert len(opener.requests) == 1
    assert not first["limits_exceeded"] and not second["limits_exceeded"]


def test_most_suspicious_domains_are_checked_first(opener):
    reputation.configure_virustotal(max_requests=1)
    email = {"from": "news@paypal.com", **PASSING_AUTH,
             "urls": ["https://cdn.other-site.net/logo", "https://paypal-secure-login.ru/"]}

    analyze_email(email)

    assert opener.urls == [reputation.VT_DOMAIN_ENDPOINT + "paypal-secure-login.ru"]


def test_sender_domain_is_skipped_only_when_dmarc_passes(opener):
    analyze_email({"from": "news@paypal.com", **PASSING_AUTH, "urls": ["https://www.paypal.com/"]})
    assert opener.requests == []

    analyze_email({"from": "news@paypal.com", "spf": "pass", "dkim": "pass", "dmarc": "fail",
                 "urls": ["https://www.paypal.com/"]})
    assert opener.urls == [reputation.VT_DOMAIN_ENDPOINT + "paypal.com"]


def test_vt_domains_per_email_limit(opener):
    reputation.configure_virustotal(max_requests=50)

    result = analyze_email(email_with_urls(*_links(*(f"site{n}-example.net" for n in range(12)))))
    record = _limit(result, "max_vt_domains_per_email")

    assert len(opener.requests) == 10
    assert (record["value"], record["max"]) == (12, 10)


def test_vt_wait_checks_every_domain_and_spaces_requests(opener, clock):
    reputation.configure_virustotal(max_requests=1, wait=True, requests_per_minute=4)

    result = analyze_email(email_with_urls(*_links("one-site.com", "two-site.com", "three-site.com")))

    assert len(opener.requests) == 3
    assert clock.sleeps == [15.0, 15.0]
    assert not result["limits_exceeded"]


def test_vt_wait_estimate():
    parsed = [email_with_urls(*_links("a-site.com", "b-site.com")), email_with_urls(*_links("b-site.com", "c-site.com", "d-site.com"))]

    count, seconds = main.estimate_vt_wait(parsed, AnalysisLimits(vt_requests_per_minute=4))

    assert (count, seconds) == (4, 45.0)


# --- Time for external checks ---

def test_external_time_limit_stops_lookups(monkeypatch, clock):
    class SlowOpener(FakeOpener):
        def open(self, req, timeout=None):
            clock.now += 20
            return super().open(req, timeout)

    slow = SlowOpener()
    monkeypatch.setattr(reputation, "_OPENER", slow)
    monkeypatch.setenv("VT_API_KEY", "test-vt-key")
    reputation.configure_virustotal(max_requests=10)

    result = analyze_email(
        email_with_urls(*_links("one-site.com", "two-site.com", "three-site.com")),
        limits=AnalysisLimits(max_external_seconds=30),
    )
    record = _limit(result, "max_external_seconds")

    assert len(slow.requests) == 2
    assert record["action"] == "1 external lookup(s) were skipped"
    assert "External checks stopped by the time limit; some lookups were skipped" in result["signal_summary"]["note"]
