import pytest

from conftest import PASSING_AUTH, PROJECT_ROOT, all_lines, lines_for
from phishing_checker.cli import collect_email_files
from phishing_checker.auth_checks import parse_authentication_results
from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.domain_utils import check_reply_to_mismatch, extract_domain, registered_domain
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report
from phishing_checker.analysis import analyze_email
from phishing_checker.url_checks import classify_url


def test_parse_email_extracts_text_and_html_links():
    raw_email = """From: security@bank.example
To: user@example.com
Subject: Urgent action required
Reply-To: alerts@bank-support.example
MIME-Version: 1.0
Content-Type: multipart/alternative; boundary=\"boundary\"

--boundary
Content-Type: text/plain; charset=utf-8

Hello user,
This is urgent.
--boundary
Content-Type: text/html; charset=utf-8

<html>
  <body>
    <p>Verify your account <a href="https://secure-bank-login.example/verify">now</a></p>
  </body>
</html>
--boundary--
"""

    result = parse_email(raw_email)

    assert "urgent" in result["body_text"].lower()
    assert any("secure-bank-login.example" in url for url in result["urls"])
    assert "https://secure-bank-login.example/verify" in result["urls"]


def test_collect_email_files_from_directory(tmp_path):
    folder = tmp_path / "emails"
    folder.mkdir()
    (folder / "one.eml").write_text("From: a@example.com\nSubject: hi\n\nhello", encoding="utf-8")
    (folder / "two.txt").write_text("not email", encoding="utf-8")
    (folder / "three.eml").write_text("From: b@example.com\nSubject: hi\n\nhello", encoding="utf-8")

    collected = collect_email_files([str(folder)])

    assert [path.name for path in collected] == ["one.eml", "three.eml"]


def _signal(technique: str, check: str, message: str, indicator: str = "") -> dict:
    return {"technique": technique, "check": check, "message": message, "indicator": indicator, "kind": "text"}


def test_render_batch_report():
    result = [
        {"file": "one.eml", "status": "indicators", "signals": [_signal("T1684.002", "Sender authentication", "SPF failed")]},
        {"file": "two.eml", "status": "clean", "signals": []},
        {"file": "three.eml", "status": "error", "error": "broken"},
    ]

    report = render_batch_report(result)

    assert "Total emails processed: 3" in report
    assert "With indicators: 1" in report
    assert "Clean: 1" in report
    assert "Not analyzed: 1" in report
    assert "Emails with indicators:\n- one.eml (1 indicator: T1684.002)" in report
    assert "Clean emails:\n- two.eml" in report
    assert "Not analyzed:\n- three.eml" in report
    assert "phishing:" not in report.lower()
    assert "suspicious" not in report.lower()


def test_analyze_email_marks_each_indicator_with_a_technique():
    email_data = {
        "from": "security@bank.example",
        "reply_to": "support@bank.example",
        "urls": ["https://example.com/login"],
        "body_text": "urgent action required",
        "attachments": [],
        "spf": "fail",
        "dkim": "pass",
        "dmarc": "pass",
    }

    result = analyze_email(email_data)

    assert result["status"] == "indicators"
    assert lines_for(result, "T1684.002") == ["SPF failed"]
    assert any("Urgency keywords" in item for item in lines_for(result, "T1684"))
    assert any("different domain" in item for item in lines_for(result, "T1566.002"))
    assert {signal["check"] for signal in result["signals"]} == {"Sender authentication", "Link check", "Urgency phrases"}


def test_any_indicator_means_not_clean_and_there_is_no_verdict():
    one_link = {"from": "a@bank.example", "urls": ["https://site-x.com/"], **PASSING_AUTH}
    nothing = {"from": "a@bank.example", **PASSING_AUTH}

    link_result = analyze_email(one_link)
    clean_result = analyze_email(nothing)

    assert all_lines(link_result)
    assert link_result["status"] == "indicators"
    assert clean_result["status"] == "clean"
    assert "verdict" not in link_result
    assert "reasons" not in link_result
    assert "total_score" not in link_result


BENIGN_EMAIL = """From: Alice <alice@gmail.com>
To: bob@example.com
Subject: lunch
Date: Mon, 16 Nov 2026 10:00:00 +0000

See you at noon.
"""


def test_benign_email_without_auth_headers_has_only_the_missing_results_indicator():
    result = analyze_email(parse_email(BENIGN_EMAIL))

    assert result["status"] == "indicators"
    assert all_lines(result) == ["No SPF/DKIM/DMARC results in headers"]


def test_sample_clean_eml_is_clean():
    result = analyze_email(parse_email((PROJECT_ROOT / "sample_clean.eml").read_text(encoding="utf-8")))

    assert result["status"] == "clean"
    assert all_lines(result) == []


def test_sample_eml_indicators_match_their_techniques():
    result = analyze_email(parse_email((PROJECT_ROOT / "sample.eml").read_text(encoding="utf-8")))

    assert result["status"] == "indicators"
    assert {"SPF failed", "DMARC failed"} <= set(lines_for(result, "T1684.002"))
    assert lines_for(result, "T1684.001") == ["From and Reply-To domains do not match"]


def test_parse_authentication_results_header():
    value = (
        "mx.google.com; spf=fail (google.com: domain of a@paypal.com (x) does not designate) "
        "smtp.mailfrom=paypal.com; dkim=none; dmarc=fail (p=REJECT) header.from=paypal.com"
    )

    assert parse_authentication_results(value) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_parse_authentication_results_without_authserv_id():
    # Microsoft 365 writes the header without an authserv-id.
    value = (
        "spf=fail (sender IP is 203.0.113.9) smtp.mailfrom=bank.com; dkim=none (message not signed) "
        "header.d=none;dmarc=fail action=quarantine header.from=bank.com;compauth=fail reason=000"
    )

    assert parse_authentication_results(value) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


def test_nested_links_are_analyzed():
    raw = (
        "From: a@shop.example\nSubject: t\nContent-Type: text/html\n\n"
        '<a href="https://evil.example/login"><a href="https://bank.example">Your bank</a></a> Go to https://evil2.example\n'
    )
    parsed = parse_email(raw)

    assert set(parsed["urls"]) == {"https://evil.example/login", "https://bank.example", "https://evil2.example"}


def test_authserv_id_is_not_read_as_a_result():
    assert parse_authentication_results("spf.example.com; dkim=pass") == {"dkim": "pass"}


def test_parse_authentication_results_any_valid_dkim_signature_passes():
    value = "mx.example.com; dkim=fail header.d=evil.example; dkim=pass header.d=bank.example"

    assert parse_authentication_results(value)["dkim"] == "pass"


def test_only_topmost_authentication_results_header_is_trusted():
    raw = """Authentication-Results: mx.example.com; spf=fail smtp.mailfrom=bank.example; dkim=none; dmarc=fail
Authentication-Results: forged.example; spf=pass; dkim=pass; dmarc=pass
From: security@bank.example
Subject: hi

hello
"""
    parsed = parse_email(raw)

    assert (parsed["spf"], parsed["dkim"], parsed["dmarc"]) == ("fail", "none", "fail")


def test_received_spf_is_used_when_authentication_results_missing():
    raw = """Received-SPF: Softfail (mailfrom) identity=mailfrom; client-ip=203.0.113.5
From: security@bank.example
Subject: hi

hello
"""
    parsed = parse_email(raw)
    result = analyze_email(parsed)

    assert parsed["spf"] == "softfail"
    assert "SPF result: softfail" in lines_for(result, "T1684.002")


def test_auth_pass_produces_no_auth_signals():
    email_data = {"from": "a@bank.example", "spf": "pass", "dkim": "pass", "dmarc": "pass"}

    result = analyze_email(email_data)

    assert result["status"] == "clean"
    assert all_lines(result) == []


@pytest.mark.parametrize(
    "address, expected",
    [
        ("security@paypal.com", "paypal.com"),
        ("PayPal <security@paypal.com>", "paypal.com"),
        ('"security@paypal.com" <attacker@evil.ru>', "evil.ru"),
        ("PAYPAL <Security@PayPal.COM>", "paypal.com"),
        ("not an address", ""),
        ("", ""),
    ],
)
def test_extract_domain(address, expected):
    assert extract_domain(address) == expected


def test_reply_to_mismatch_with_display_names():
    assert check_reply_to_mismatch("PayPal <security@paypal.com>", "Support <help@outlook.com>")


def test_reply_to_same_organization_is_not_mismatch():
    assert not check_reply_to_mismatch("Bank <news@mail.bank.co.uk>", "Bank <help@bank.co.uk>")


def test_registered_domain_handles_multi_label_suffixes():
    assert registered_domain("mail.paypal.com") == "paypal.com"
    assert registered_domain("www.bank.co.uk") == "bank.co.uk"
    assert registered_domain("victim.github.io") == "victim.github.io"
    assert registered_domain("mail.bank.example") == "bank.example"
    assert registered_domain("10.0.0.1") == "10.0.0.1"


@pytest.mark.parametrize(
    "url, expected_technique",
    [
        ("https://paypal.com.evil.ru/login", "T1583.001"),
        ("https://www.paypa1.com/login", "T1583.001"),
        ("http://10.0.0.1/login", "T1566.002"),
        ("http://[2001:db8::1]/login", "T1566.002"),
        ("javascript:alert(1)", "T1566.002"),
        ("data:text/html;base64,PHNjcmlwdD4=", "T1566.002"),
        ("https://bit.ly/abc", "T1566.002"),
        ("ftp://files.example.net/a.zip", "T1566.002"),
        ("https://paypal-secure-login.ru/", "T1583.001"),
        ("https://cdn.example.net/logo", "T1566.002"),
        ("https://www.paypal.com/signin", None),
        ("https://help.paypal.com/", None),
        ("mailto:support@paypal.com", None),
        ("#top", None),
    ],
)
def test_classify_url(url, expected_technique):
    signal = classify_url(url, "paypal.com")

    assert (signal[0] if signal else None) == expected_technique


def test_sender_subdomain_links_to_parent_domain_are_trusted():
    assert classify_url("https://www.paypal.com/", "mail.paypal.com") is None


def test_attacker_github_io_is_not_victim_github_io():
    assert classify_url("https://attacker.github.io/", "victim.github.io")[1] == "URL points to a different domain than the sender"


def test_schemeless_www_links_are_normalized_and_checked():
    raw = """From: security@paypal.com
Subject: hi

Go to www.paypal.com.evil.ru/login now
"""
    parsed = parse_email(raw)
    result = analyze_email(parsed)

    assert "http://www.paypal.com.evil.ru/login" in parsed["urls"]
    assert any("imitates the sender domain" in item for item in lines_for(result, "T1583.001"))


def test_render_report_includes_file_and_received_at():
    result = {
        "file": "sample.eml",
        "received_at": "2024-11-15T12:30:00+00:00",
        "status": "indicators",
        "signals": [
            _signal("T1684.002", "Sender authentication", "SPF failed"),
            _signal("T1684", "Urgency phrases", "Urgency keywords found", "urgent"),
            _signal("", "Analysis limit", "Analysis incomplete: Links limit exceeded"),
        ],
    }

    report = render_report(result)

    assert "File: sample.eml" in report
    assert "Received at: 2024-11-15T12:30:00+00:00" in report
    assert "Result: indicators found (3)" in report
    assert (
        "Indicators:\n"
        "- T1684 Social Engineering | Urgency phrases: Urgency keywords found: urgent\n"
        "- T1684.002 Email Spoofing | Sender authentication: SPF failed\n"
        "- No technique | Analysis limit: Analysis incomplete: Links limit exceeded"
    ) in report


def test_report_has_no_verdict_risk_level_or_score():
    result = {"file": "sample.eml", "status": "indicators", "signals": [_signal("T1684.002", "Sender authentication", "SPF failed")]}

    report = render_report(result)

    for removed in ("Verdict:", "Risk level:", "Score:", "phishing (", "suspicious"):
        assert removed not in report


def test_clean_report_says_the_message_is_clean_and_lists_artifacts():
    raw = (PROJECT_ROOT / "sample_clean.eml").read_text(encoding="utf-8")
    result = analyze_email(parse_email(raw))
    result["file"] = "sample_clean.eml"

    report = render_report(result)

    assert "Result: clean - no indicators found" in report
    assert "- None: every check passed, the message is clean." in report
    assert "Hard:" not in report
    assert "Artifacts:" in report
    assert "Links (2):\n- hxxps://github[.]com/dashboard" in report
    assert "Link domains (1):\n- github[.]com" in report


def test_artifacts_list_everything_found_in_the_message():
    raw = (PROJECT_ROOT / "sample.eml").read_text(encoding="utf-8")
    result = analyze_email(parse_email(raw))
    artifacts = result["artifacts"]

    assert artifacts["sender_domain"] == "paypal.com"
    assert artifacts["reply_to_domain"] == "outlook.com"
    assert artifacts["sender_ip"] == "203.0.113.45"
    assert artifacts["authentication"] == {"spf": "fail", "dkim": "none", "dmarc": "fail"}
    assert artifacts["urls"] == ["http://10.0.0.1/login"]
    assert artifacts["link_ips"] == ["10.0.0.1"]
    assert artifacts["link_domains"] == []

    report = render_report(result)
    assert "Sending server IP: 203[.]0[.]113[.]45" in report
    assert "Reply-To: paypa1-security@outlook[.]com (domain outlook[.]com)" in report
    assert "IP addresses in links (1):\n- 10[.]0[.]0[.]1" in report
    assert "Authentication: SPF fail, DKIM none, DMARC fail" in report


def test_short_url_hosts_are_loaded_from_config():
    assert "bit.ly" in SHORT_URL_HOSTS
    assert "tinyurl.com" in SHORT_URL_HOSTS
    assert "t.co" in SHORT_URL_HOSTS
