import phishing_checker.reputation as rep
from main import collect_email_files
from phishing_checker.parser import parse_email
from phishing_checker.reputation import check_external_reputation
from phishing_checker.report import render_batch_report, render_report
from phishing_checker.config import SHORT_URL_HOSTS
from phishing_checker.scoring import score_email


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


def test_external_reputation_unavailable_without_config(monkeypatch):
    monkeypatch.delenv("VT_API_KEY", raising=False)
    monkeypatch.delenv("ABUSEIPDB_API_KEY", raising=False)

    result = check_external_reputation("https://example.com/login")

    assert result["status"] == "unavailable"
    assert result["score"] == 0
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
    assert any("Suspicious URL detected" in reason for reason in result["reasons"])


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
        {"file": "one.eml", "total_score": 70, "verdict": "phishing", "reasons": ["SPF failed"]},
        {"file": "two.eml", "total_score": 10, "verdict": "clean", "reasons": ["No phishing indicators detected."]},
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
        "flags": [],
    }

    result = score_email(email_data)

    assert result["verdict"] == "phishing"
    assert "hard" in result["signal_summary"]
    assert "medium" in result["signal_summary"]


def test_score_email_uses_severity_levels_not_numeric_weights():
    email_data = {
        "from": "security@bank.example",
        "reply_to": "support@bank.example",
        "urls": ["https://example.com/login"],
        "body_text": "urgent action required",
        "attachments": [],
        "flags": [],
    }

    result = score_email(email_data)

    assert result["verdict"] == "phishing"
    assert result["total_score"] == 5


def test_render_report_includes_file_and_received_at():
    result = {
        "file": "sample.eml",
        "received_at": "2024-11-15T12:30:00+00:00",
        "total_score": 80,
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
        "total_score": 5,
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


def test_short_url_hosts_are_defined_in_rules_module():
    assert "bit.ly" in SHORT_URL_HOSTS
    assert "tinyurl.com" in SHORT_URL_HOSTS
    assert "t.co" in SHORT_URL_HOSTS
