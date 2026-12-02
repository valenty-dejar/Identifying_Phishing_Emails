import time

import pytest

import phishing_checker.cli as main
from conftest import PASSING_AUTH, all_lines
from phishing_checker.auth_checks import parse_authentication_results
from phishing_checker.limits import AnalysisLimits, describe_limit
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report
from phishing_checker.analysis import analyze_email


def _limit(result, name):
    return next(record for record in result["limits_exceeded"] if record["limit"] == name)


def _write_emails(folder, count):
    for number in range(count):
        (folder / f"m{number:02}.eml").write_text("From: a@shop.example\nSubject: hi\n\nhello\n", encoding="utf-8")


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

    main.main([str(folder), "--output", str(output)])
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

    main.main([str(folder), "--max-files", "25", "--output", str(output)])
    report = output.read_text(encoding="utf-8")

    assert "Total emails processed: 23" in report
    assert "Files per run" not in report


def test_invalid_limit_values_are_rejected(tmp_path):
    with pytest.raises(SystemExit):
        main.main([str(tmp_path), "--max-urls", "0"])


def test_missing_path_is_reported_without_traceback(tmp_path, capsys):
    code = main.main([str(tmp_path / "missing.eml")])

    assert code == 2
    assert capsys.readouterr().err.strip().endswith(f"Error: File not found: {tmp_path / 'missing.eml'}")


def test_folder_without_emails_is_reported_without_traceback(tmp_path, capsys):
    code = main.main([str(tmp_path)])

    assert code == 2
    assert "Error: No .eml files found in the provided paths." in capsys.readouterr().err


def test_unwritable_report_path_is_reported_without_traceback(tmp_path, capsys):
    eml = tmp_path / "a.eml"
    eml.write_text("From: a@shop.example\nSubject: hi\n\nhello\n", encoding="utf-8")

    code = main.main([str(eml), "--output", str(tmp_path / "no" / "dir" / "r.txt")])

    assert code == 2
    assert "Error: cannot write the report to" in capsys.readouterr().err


# --- File size ---

def test_oversized_file_is_reported_and_not_analyzed(tmp_path):
    eml = tmp_path / "big.eml"
    eml.write_bytes(b"From: a@shop.example\n\n" + b"x" * 2000)

    result = main.analyze_email_file(str(eml), limits=AnalysisLimits(max_file_size=1000))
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

    result = main.analyze_email_file(str(eml), limits=AnalysisLimits(max_file_size=1000))

    assert result["limits_exceeded"][0]["limit"] == "max_file_size"


# --- Content limits: text part size, links, URL length, MIME parts ---

def test_large_text_part_is_cut_reported_and_never_clean():
    raw = "From: a@shop.example\nSubject: x\nContent-Type: text/plain\n\n" + "a" * 200 + " http://10.0.0.1/hidden\n"
    limits = AnalysisLimits(max_text_part_size=100)

    parsed = parse_email(raw, limits)
    result = analyze_email(parsed, limits=limits)

    assert parsed["urls"] == []
    assert _limit(result, "max_text_part_size")["detail"] == "part 1 (text/plain)"
    assert result["status"] == "indicators"
    assert "Analysis incomplete: Text part size limit exceeded" in result["signal_summary"]["medium"]


def test_link_limit_is_reported_and_never_clean():
    links = " ".join(f"https://site{number}.example.net/" for number in range(5))
    raw = f"From: a@shop.example\nSubject: x\n\n{links}\n"
    limits = AnalysisLimits(max_urls=3)

    parsed = parse_email(raw, limits)
    result = analyze_email(parsed, limits=limits)
    record = _limit(result, "max_urls")

    assert len(parsed["urls"]) == 3
    assert (record["value"], record["max"]) == (5, 3)
    assert result["status"] == "indicators"
    assert describe_limit(record) == "Links: 5 found, limit 3 - only the first 3 were checked (raise with --max-urls)"


def test_overlong_url_is_not_analyzed_but_flagged():
    url = "http://10.0.0.1/" + "a" * 100
    email = {"from": "a@shop.example", **PASSING_AUTH, "urls": [url]}

    result = analyze_email(email, limits=AnalysisLimits(max_url_length=50))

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
    result = analyze_email(parse_email(f"From: a@shop.example\nSubject: x\n\n{links}\n", limits), limits=limits)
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

    main.main([str(folder), "--output", str(output)])
    report = output.read_text(encoding="utf-8")
    stderr = capsys.readouterr().err

    assert "Not analyzed: 1" in report
    assert "Error: analysis failed: RecursionError: too deep" in report
    assert "- File: good.eml" in report and "With indicators: 1" in report
    assert "Warning: 1 file(s) could not be analyzed:" in stderr
