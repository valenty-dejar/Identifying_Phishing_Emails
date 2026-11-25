import pytest

import phishing_checker.dns_checks as dns_checks
from conftest import PROJECT_ROOT
from main import collect_email_files
from phishing_checker.auth_checks import parse_authentication_results
from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.domain_utils import check_reply_to_mismatch, extract_domain, registered_domain
from phishing_checker.parser import parse_email
from phishing_checker.report import render_batch_report, render_report
from phishing_checker.reputation import check_external_reputation
from phishing_checker.scoring import score_email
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


def test_external_reputation_unavailable_without_config():
    result = check_external_reputation("https://example.com/login")

    assert result["status"] == "not_configured"
    assert "external intel unavailable" in result["reason"].lower()


def test_score_email_skips_external_checks_for_suspicious_url(monkeypatch):
    calls = []

    def fake_external_check(url):
        calls.append(url)
        return {"status": "clean", "score": 0, "reason": "should not be called"}

    monkeypatch.setattr("phishing_checker.scoring.check_external_reputation", fake_external_check)

    email_data = {
        "from": "security@bank.example",
        "reply_to": "alerts@bank.example",
        "urls": ["http://10.0.0.1/login"],
        "body_text": "",
        "attachments": [],
    }

    result = score_email(email_data)

    assert calls == []
    assert any("raw IP address" in reason for reason in result["signal_summary"]["hard"])


def test_collect_email_files_from_directory(tmp_path):
    folder = tmp_path / "emails"
    folder.mkdir()
    (folder / "one.eml").write_text("From: a@example.com\nSubject: hi\n\nhello", encoding="utf-8")
    (folder / "two.txt").write_text("not email", encoding="utf-8")
    (folder / "three.eml").write_text("From: b@example.com\nSubject: hi\n\nhello", encoding="utf-8")

    collected = collect_email_files([str(folder)])

    assert [path.name for path in collected] == ["one.eml", "three.eml"]


def test_render_batch_report():
    result = [
        {"file": "one.eml", "verdict": "phishing", "reasons": ["SPF failed"]},
        {"file": "two.eml", "verdict": "clean", "reasons": []},
    ]

    report = render_batch_report(result)

    assert "Total emails processed: 2" in report
    assert "phishing: 1" in report
    assert "one.eml" in report


def test_score_email_uses_hard_medium_soft_classification():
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

    result = score_email(email_data)

    assert result["verdict"] == "phishing"
    assert result["signal_summary"]["hard"] == ["SPF failed"]
    assert any("Urgency keywords" in item for item in result["signal_summary"]["medium"])
    assert any("different domain" in item for item in result["signal_summary"]["soft"])


def test_verdict_follows_the_most_severe_signal_not_a_numeric_score():
    many_soft = {"from": "a@bank.example", "urls": [f"https://site{n}-x.com/" for n in range(20)]}
    one_hard = {"from": "a@bank.example", "spf": "fail", "dkim": "pass", "dmarc": "pass"}

    soft_result = score_email(many_soft, external_checks=False)
    hard_result = score_email(one_hard, external_checks=False)

    assert len(soft_result["signal_summary"]["soft"]) > 20
    assert soft_result["verdict"] == "clean"
    assert hard_result["verdict"] == "phishing"
    assert "total_score" not in hard_result


BENIGN_EMAIL = """From: Alice <alice@gmail.com>
To: bob@example.com
Subject: lunch
Date: Mon, 16 Nov 2026 10:00:00 +0000

See you at noon.
"""


def test_benign_email_without_auth_headers_is_clean():
    result = score_email(parse_email(BENIGN_EMAIL))

    assert result["verdict"] == "clean"
    assert result["signal_summary"]["hard"] == []
    assert "No SPF/DKIM/DMARC results in headers" in result["signal_summary"]["soft"]


def test_sample_clean_eml_is_clean():
    result = score_email(parse_email((PROJECT_ROOT / "sample_clean.eml").read_text(encoding="utf-8")))

    assert result["verdict"] == "clean"
    assert result["signal_summary"]["hard"] == []
    assert result["signal_summary"]["medium"] == []


def test_sample_eml_is_phishing_for_real_reasons():
    result = score_email(parse_email((PROJECT_ROOT / "sample.eml").read_text(encoding="utf-8")))

    hard = result["signal_summary"]["hard"]
    assert result["verdict"] == "phishing"
    assert "SPF failed" in hard
    assert "DMARC failed" in hard
    assert "From and Reply-To domains do not match" in hard


def test_parse_authentication_results_header():
    value = (
        "mx.google.com; spf=fail (google.com: domain of a@paypal.com (x) does not designate) "
        "smtp.mailfrom=paypal.com; dkim=none; dmarc=fail (p=REJECT) header.from=paypal.com"
    )

    assert parse_authentication_results(value) == {"spf": "fail", "dkim": "none", "dmarc": "fail"}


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
    result = score_email(parsed)

    assert parsed["spf"] == "softfail"
    assert "SPF result: softfail" in result["signal_summary"]["medium"]


def test_auth_pass_produces_no_auth_signals():
    email_data = {"from": "a@bank.example", "spf": "pass", "dkim": "pass", "dmarc": "pass"}

    result = score_email(email_data)

    assert result["verdict"] == "clean"
    assert result["reasons"] == []


def test_missing_dmarc_policy_is_soft_signal():
    email_data = {"from": "a@bank.example", "dmarc_policy": "missing"}

    result = score_email(email_data)

    assert result["verdict"] == "clean"
    assert "Sender domain publishes no DMARC policy" in result["signal_summary"]["soft"]


def test_dns_lookup_skipped_when_message_has_dmarc_result(monkeypatch):
    calls = []
    monkeypatch.setattr(dns_checks, "check_dmarc_policy", lambda domain: calls.append(domain) or "missing")

    dns_checks.enrich_dns_metadata({"from": "a@bank.example", "dmarc": "pass"})
    enriched = dns_checks.enrich_dns_metadata({"from": "a@bank.example", "dmarc": "missing"})

    assert calls == ["bank.example"]
    assert enriched["dmarc_policy"] == "missing"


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
    "url, expected_level",
    [
        ("https://paypal.com.evil.ru/login", "hard"),
        ("https://www.paypa1.com/login", "hard"),
        ("http://10.0.0.1/login", "hard"),
        ("http://[2001:db8::1]/login", "hard"),
        ("javascript:alert(1)", "hard"),
        ("data:text/html;base64,PHNjcmlwdD4=", "hard"),
        ("https://bit.ly/abc", "medium"),
        ("ftp://files.example.net/a.zip", "medium"),
        ("https://paypal-secure-login.ru/", "medium"),
        ("https://cdn.example.net/logo", "soft"),
        ("https://www.paypal.com/signin", None),
        ("https://help.paypal.com/", None),
        ("mailto:support@paypal.com", None),
        ("#top", None),
    ],
)
def test_classify_url(url, expected_level):
    signal = classify_url(url, "paypal.com")

    assert (signal[0] if signal else None) == expected_level


def test_sender_subdomain_links_to_parent_domain_are_trusted():
    assert classify_url("https://www.paypal.com/", "mail.paypal.com") is None


def test_attacker_github_io_is_not_victim_github_io():
    assert classify_url("https://attacker.github.io/", "victim.github.io")[0] == "soft"


def test_schemeless_www_links_are_normalized_and_checked():
    raw = """From: security@paypal.com
Subject: hi

Go to www.paypal.com.evil.ru/login now
"""
    parsed = parse_email(raw)
    result = score_email(parsed)

    assert "http://www.paypal.com.evil.ru/login" in parsed["urls"]
    assert any("imitates the sender domain" in item for item in result["signal_summary"]["hard"])


def test_external_intel_unavailable_reported_once():
    email_data = {
        "from": "a@bank.example",
        "spf": "pass",
        "dkim": "pass",
        "dmarc": "pass",
        "urls": ["https://one.example.net/", "https://two.example.net/"],
    }

    result = score_email(email_data)

    assert result["signal_summary"]["soft"].count("External intel unavailable") == 1


def test_render_report_includes_file_and_received_at():
    result = {
        "file": "sample.eml",
        "received_at": "2024-11-15T12:30:00+00:00",
        "verdict": "phishing",
        "reasons": ["SPF failed", "Urgency keywords found: urgent"],
        "signal_summary": {
            "hard": ["SPF failed"],
            "medium": ["Urgency keywords found: urgent"],
            "soft": [],
        },
    }

    report = render_report(result)

    assert "File: sample.eml" in report
    assert "Received at: 2024-11-15T12:30:00+00:00" in report
    assert "Hard signals" in report
    assert "SPF failed" in report


def test_report_does_not_show_numeric_weight_score():
    result = {
        "file": "sample.eml",
        "received_at": "2024-11-15T12:30:00+00:00",
        "verdict": "phishing",
        "reasons": ["SPF failed"],
        "signal_summary": {
            "hard": ["SPF failed"],
            "medium": [],
            "soft": [],
        },
    }

    report = render_report(result)

    assert "Email score:" not in report
    assert "Score:" not in report
    assert "Verdict: phishing" in report
    assert "Risk level: High" in report


def test_short_url_hosts_are_loaded_from_config():
    assert "bit.ly" in SHORT_URL_HOSTS
    assert "tinyurl.com" in SHORT_URL_HOSTS
    assert "t.co" in SHORT_URL_HOSTS
