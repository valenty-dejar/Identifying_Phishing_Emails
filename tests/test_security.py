import socket
import unicodedata

import pytest

import phishing_checker.cli as main
import phishing_checker.reputation as reputation
from conftest import PASSING_AUTH, PROJECT_ROOT, NetworkAccessError, all_lines, email_with_urls, vt_stats
from phishing_checker.content_checks import find_risky_attachments, normalize_attachment_name
from phishing_checker.defang import defang_domain, defang_url, format_indicator
from phishing_checker.domain_utils import analyze_address_header, has_mixed_script, numeric_ipv4, to_unicode_host
from phishing_checker.parser import extract_sender_ip, parse_email
from phishing_checker.report import render_batch_report, render_report, sanitize
from phishing_checker.analysis import analyze_email
from phishing_checker.url_checks import classify_url, link_text_mismatch


# --- Test isolation ---

def test_network_is_blocked_in_tests():
    with pytest.raises(NetworkAccessError):
        socket.create_connection(("example.com", 80))
    with pytest.raises(NetworkAccessError):
        socket.getaddrinfo("example.com", 80)


# --- VirusTotal: domain-only lookups ---

def test_only_web_links_reach_virustotal(opener):
    analyze_email(email_with_urls("mailto:support@github.com", "tel:+123", "#top", "/unsubscribe"))

    assert opener.requests == []


def test_virustotal_receives_only_the_organizational_domain(opener):
    analyze_email(email_with_urls("https://victim123.evil-domain.com/reset?token=8f3a91c2&email=anna@company.ru"))

    assert opener.urls == [reputation.VT_DOMAIN_ENDPOINT + "evil-domain.com"]
    assert all(req.get_method() == "GET" for req in opener.requests)
    assert not any("token" in url or "anna" in url or "reset" in url for url in opener.urls)


def test_virustotal_url_endpoints_are_never_used(opener):
    analyze_email(email_with_urls("https://a.evil-domain.com/x", "https://cdn.other-site.net/y"))

    assert opener.urls
    assert all(url.startswith(reputation.VT_DOMAIN_ENDPOINT) for url in opener.urls)
    assert not any("/urls" in url or "/analyses" in url for url in opener.urls)


def test_internal_domains_are_not_sent(opener):
    analyze_email(email_with_urls("https://intranet.corp/login", "https://wiki.company.local/", "https://bank.example/"))

    assert opener.requests == []


def test_each_domain_is_looked_up_once_per_run(opener):
    analyze_email(email_with_urls("https://a.evil-domain.com/1", "https://b.evil-domain.com/2"))
    analyze_email(email_with_urls("https://evil-domain.com/3"))

    assert len(opener.requests) == 1


@pytest.mark.parametrize(
    "response, level, message",
    [
        (vt_stats(malicious=2), "hard", "VirusTotal flagged the domain as malicious: evil-domain[.]com"),
        (vt_stats(malicious=1), "medium", "VirusTotal flagged the domain as suspicious: evil-domain[.]com"),
        (vt_stats(suspicious=3), "medium", "VirusTotal flagged the domain as suspicious: evil-domain[.]com"),
        ((404, {}), "soft", "VirusTotal has no report for the domain: evil-domain[.]com"),
    ],
)
def test_virustotal_verdict_thresholds(opener, response, level, message):
    opener.default = response

    result = analyze_email(email_with_urls("https://evil-domain.com/login"))

    assert message in result["signal_summary"][level]


def test_clean_virustotal_domain_adds_no_signal(opener):
    opener.default = vt_stats()

    result = analyze_email(email_with_urls("https://shop.example.com/"))

    assert not any("VirusTotal" in line for line in all_lines(result))


def test_virustotal_rate_limit_stops_further_lookups(opener):
    opener.default = (429, {})

    result = analyze_email(email_with_urls("https://one-site.com/", "https://two-site.com/", "https://three-site.com/"))

    assert len(opener.requests) == 1
    assert result["signal_summary"]["note"].count(
        "VirusTotal rate limit reached; remaining domains were not checked"
    ) == 1


def test_redirects_are_refused_so_api_keys_stay_on_the_api_host():
    handler = reputation._RefuseRedirects()

    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example/") is None


# --- Defanged indicators in reports ---

@pytest.mark.parametrize(
    "url, expected",
    [
        ("http://10.0.0.1/login", "hxxp://10[.]0[.]0[.]1/login"),
        ("https://paypal.com.evil.ru/a.b?x=1.2", "hxxps://paypal[.]com[.]evil[.]ru/a.b?x=1.2"),
        ("HTTPS://Evil.Example", "hxxps://Evil[.]Example"),
        ("ftp://files.evil.ru/a.zip", "fxp://files[.]evil[.]ru/a.zip"),
        ("javascript:alert(1)", "javascript[:]alert(1)"),
        ("data:text/html;base64,AAAA", "data[:]text/html;base64,AAAA"),
    ],
)
def test_defang_url(url, expected):
    assert defang_url(url) == expected


def test_defang_domain():
    assert defang_domain("evil.example.com") == "evil[.]example[.]com"


def test_report_contains_only_defanged_urls():
    raw = (PROJECT_ROOT / "sample.eml").read_text(encoding="utf-8")
    result = analyze_email(parse_email(raw), external_checks=False)
    report = render_report(result)

    assert "hxxp://10[.]0[.]0[.]1/login" in report
    assert "http://10.0.0.1" not in report
    # Raw indicators remain available for programmatic use.
    assert any(signal["indicator"] == "http://10.0.0.1/login" for signal in result["signals"])


# --- Attachment name evasion ---

@pytest.mark.parametrize(
    "name",
    [
        "invoice.exe",
        "invoice.exe ",
        "invoice.exe.",
        "invoice.exe . .",
        "invoice.exe\n",
        "invoice.EXE::$DATA",
        "invoice.ｅｘｅ",  # fullwidth "exe"
        "invoice.ex\u200be",  # zero-width space inside the extension
        "photo\u202egpj.exe",
        "payload.ps1",
        "update.msix",
        "search.searchConnector-ms",
        "budget.xll",
        "invoice.html.exe",
    ],
)
def test_risky_attachment_names_are_detected(name):
    assert find_risky_attachments([name]) == [("hard", name)]


@pytest.mark.parametrize(
    "name",
    [
        "invoice.iso",
        "Statement.IMG",
        "notes.one",
        "secure_message.html",
        "fax.svg",
        "docs.7z",
        "archive.zip ",
        "invoice.pdf.htm",
    ],
)
def test_suspicious_attachment_names_are_medium(name):
    assert find_risky_attachments([name]) == [("medium", name)]


@pytest.mark.parametrize(
    "name",
    ["report.gzip", "invoice.pdf", "notes.txt", "report.docx", "table.xlsx", "photo.jpg", "page.htmlx", "logo.png"],
)
def test_safe_attachment_names_are_not_flagged(name):
    assert find_risky_attachments([name]) == []


def test_attachment_extension_levels():
    base = {"from": "a@shop.example", **PASSING_AUTH}

    medium = analyze_email({**base, "attachments": ["statement.html"]})
    hard = analyze_email({**base, "attachments": ["statement.html", "setup.exe"]})

    assert medium["signal_summary"]["hard"] == []
    assert 'Attachment type often used in phishing: "statement.html"' in medium["signal_summary"]["medium"]
    assert 'Risky attachment: "setup.exe"' in hard["signal_summary"]["hard"]


def test_missing_rule_file_is_an_error(monkeypatch, tmp_path):
    from phishing_checker import config

    monkeypatch.setattr(config, "DATA_DIR", tmp_path)
    (tmp_path / "empty.txt").write_text("# only a comment\n", encoding="utf-8")

    with pytest.raises(RuntimeError, match="missing or empty"):
        config._load_extensions("missing.txt")
    with pytest.raises(RuntimeError, match="missing or empty"):
        config._load_extensions("empty.txt")


def test_normalize_attachment_name():
    assert normalize_attachment_name("  invoice.exe . ") == "invoice.exe"
    assert normalize_attachment_name("photo\u202egpj.exe") == "photogpj.exe"


def test_bidi_override_in_attachment_name_is_hard_signal():
    result = analyze_email({"from": "a@shop.example", **PASSING_AUTH, "attachments": ["photo\u202egnp.js"]})

    report = render_report(result)

    assert any("text-direction override" in item for item in result["signal_summary"]["hard"])
    assert 'Attachment name uses text-direction override characters: "photo\\u202egnp.js"' in report
    assert "\u202e" not in report


def test_hidden_trailing_characters_are_medium_signal():
    result = analyze_email({"from": "a@shop.example", **PASSING_AUTH, "attachments": ["invoice.pdf "]})

    assert 'Attachment name contains hidden or trailing characters: "invoice.pdf "' in result["signal_summary"]["medium"]


# --- Unparseable or deceptive From headers ---

def _from_signals(from_value, **extra):
    result = analyze_email({"from": from_value, **PASSING_AUTH, **extra})
    return result["signal_summary"]


def test_multiple_from_headers_are_hard_signal():
    raw = """From: security@paypal.com
From: attacker@evil.ru
Subject: hi

hello
"""
    parsed = parse_email(raw)
    summary = analyze_email(parsed)["signal_summary"]

    assert parsed["from_header_count"] == 2
    assert "Message has more than one From header" in summary["hard"]


def test_missing_from_is_medium_signal():
    assert "From header is missing" in _from_signals("")["medium"]


@pytest.mark.parametrize(
    "from_value",
    [
        "security@paypal.com <attacker@evil.ru>",
        "alice@paypal.com)<attacker@evil.ru>",
        "PayPal",
    ],
)
def test_unparseable_from_is_medium_signal(from_value):
    medium = _from_signals(from_value)["medium"]

    assert any(item.startswith("From header cannot be parsed reliably") for item in medium)


@pytest.mark.parametrize(
    "from_value",
    ["security@paypal.com <attacker@evil.ru>", "alice@paypal.com)<attacker@evil.ru>", "PayPal"],
)
def test_malformed_address_header_returns_no_untrusted_addresses(from_value):
    # Python misparses the first two values as paypal.com; that domain must not be exposed.
    assert analyze_address_header(from_value) == {"addresses": [], "malformed": True}


def test_valid_address_header_returns_its_address():
    assert analyze_address_header("PayPal <security@paypal.com>") == {
        "addresses": [("PayPal", "paypal.com")],
        "malformed": False,
    }


def test_from_with_several_addresses_is_medium_signal():
    medium = _from_signals("attacker@evil.ru, security@paypal.com")["medium"]

    assert any(item.startswith("From header contains more than one address") for item in medium)


def test_display_name_with_foreign_domain_is_medium_signal():
    medium = _from_signals('"security@paypal.com" <attacker@evil.ru>')["medium"]

    assert "From display name shows a different domain than the real address evil[.]ru: paypal[.]com" in medium


@pytest.mark.parametrize("from_value", ["PayPal <security@paypal.com>", "security@mail.paypal.com", '"PayPal (paypal.com)" <a@paypal.com>'])
def test_normal_from_headers_add_no_sender_signals(from_value):
    summary = _from_signals(from_value)

    assert not any("From" in item for level in summary.values() for item in level)


def test_unparseable_reply_to_is_soft_signal():
    soft = _from_signals("a@shop.example", reply_to="help@shop.example <x@evil.ru>")["soft"]

    assert any(item.startswith("Reply-To header cannot be parsed reliably") for item in soft)


# --- No DNS beacons, AbuseIPDB only for the sending server, offline mode ---

def test_sender_ip_comes_from_topmost_received_header():
    raw = """Received: from mail.attacker.example (unknown [198.51.100.7]) by mx.example.com; Mon, 16 Nov 2026 10:25:00 +0000
Received: from forged.example ([8.8.8.8]) by relay.example; Mon, 16 Nov 2026 10:24:00 +0000
From: a@shop.example
Subject: hi

hello
"""
    message = parse_email(raw)

    assert message["sender_ip"] == "198.51.100.7"


def test_sender_ip_supports_ipv6_and_received_spf_fallback():
    from email import message_from_string

    ipv6 = message_from_string("Received: from host ([IPv6:2001:db8::5]) by mx.example.com\n\nx")
    spf = message_from_string("Received-SPF: Pass (mx) client-ip=192.0.2.9; envelope-from=a@b.example\n\nx")

    assert extract_sender_ip(ipv6) == "2001:db8::5"
    assert extract_sender_ip(spf) == "192.0.2.9"


def test_link_domains_are_never_resolved(opener, monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "gethostbyname", lambda host: calls.append(host))

    analyze_email(email_with_urls("https://evil-domain.com/a"))

    assert calls == []
    assert not any("abuseipdb" in url for url in opener.urls)


def test_abuseipdb_receives_only_public_sender_ip(opener):
    opener.routes = {"abuseipdb": (200, {"data": {"abuseConfidenceScore": 90}})}

    result = analyze_email({"from": "a@shop.example", **PASSING_AUTH, "sender_ip": "8.8.8.8"})

    assert opener.urls == [reputation.ABUSEIPDB_ENDPOINT + "?ipAddress=8.8.8.8&maxAgeInDays=30"]
    assert "Sending server IP is reported to AbuseIPDB as malicious: 8[.]8[.]8[.]8" in result["signal_summary"]["hard"]


@pytest.mark.parametrize("ip", ["10.0.0.5", "192.168.1.1", "127.0.0.1", "203.0.113.45", "fe80::1", "not-an-ip"])
def test_non_public_ips_are_not_sent_to_abuseipdb(opener, ip):
    analyze_email({"from": "a@shop.example", **PASSING_AUTH, "sender_ip": ip})

    assert opener.requests == []


def test_sender_domain_is_never_resolved(opener, monkeypatch):
    calls = []
    monkeypatch.setattr(socket, "getaddrinfo", lambda *args, **kwargs: calls.append(args))
    raw = "From: a@victim123.evil-domain.com\nSubject: hi\n\nhello\n"
    monkeypatch.setattr(main, "read_email_file", lambda path: raw)

    result = main.analyze_email_file("case.eml", offline=False)

    assert result["status"] != "error"
    assert calls == []
    assert opener.requests == []


def test_offline_mode_makes_no_external_calls(opener, monkeypatch):
    raw = (
        "Received: from x ([8.8.8.8]) by mx.example.com\n"
        "From: a@evil-domain.com\nSubject: hi\n\nGo to https://evil-domain.com/login\n"
    )
    monkeypatch.setattr(main, "read_email_file", lambda path: raw)

    result = main.analyze_email_file("case.eml", offline=True)

    assert opener.requests == []
    assert not any("External intel" in line for line in all_lines(result))


# --- Report sanitization ---

RLO = chr(0x202E)
ESC = chr(0x1B)


def _report_for(raw_email: str, batch: bool = False) -> str:
    result = analyze_email(parse_email(raw_email), external_checks=False)
    result["file"] = "evil.eml"
    return render_batch_report([result]) if batch else render_report(result)


def test_newline_in_url_cannot_forge_a_report_entry():
    raw = (
        "From: a@evil.example\nSubject: x\nContent-Type: text/html\n\n"
        '<a href="http://10.0.0.1/&#10;&#10;- File: boss.eml&#10;  Result: clean - no indicators found">x</a>\n'
    )
    report = _report_for(raw, batch=True)
    lines = report.splitlines()

    assert sum(line.startswith("- File:") for line in lines) == 1
    assert not any(line.startswith("  Result: clean") for line in lines)
    assert "hxxp://10[.]0[.]0[.]1/\\n\\n- File: boss[.]eml" not in report  # dots after the host are not defanged
    assert "hxxp://10[.]0[.]0[.]1/\\n\\n- File: boss.eml\\n  Result: clean - no indicators found" in report


def test_terminal_escape_sequences_are_shown_not_executed():
    raw = f"From: a@evil.example\nSubject: x\n\nclick http://10.0.0.1/{ESC}[2J{ESC}[8mhidden\n"
    report = _report_for(raw)

    assert ESC not in report
    assert "\\x1b[2J\\x1b[8mhidden" in report


def test_text_direction_override_in_url_is_visible():
    raw = f"From: a@evil.example\nSubject: x\n\nlogin: http://10.0.0.1/{RLO}moc.lapyap\n"
    report = _report_for(raw)

    assert RLO not in report
    assert "hxxp://10[.]0[.]0[.]1/\\u202emoc.lapyap" in report


def test_long_values_are_truncated_in_report():
    payload = "A" * 50000
    raw = f'From: a@evil.example\nSubject: x\nContent-Type: text/html\n\n<a href="data:text/html;base64,{payload}">x</a>\n'
    report = _report_for(raw)
    line = next(line for line in report.splitlines() if "Abnormally long URL" in line)

    assert len(line) < 400
    assert line.endswith(" chars]")
    assert "data[:]text/html;base64,AAAA" in line


def test_literal_backslash_sequences_cannot_imitate_escapes():
    raw = "From: a@evil.example\nSubject: x\n\nclick http://10.0.0.1/\\u202emoc.lapyap\n"
    report = _report_for(raw)

    assert "hxxp://10[.]0[.]0[.]1/\\\\u202emoc.lapyap" in report


def test_newline_in_file_name_and_date_cannot_forge_lines():
    result = {
        "file": "a.eml\nResult: clean - no indicators found",
        "received_at": "today\nResult: clean - no indicators found",
        "status": "indicators",
        "signals": [{"level": "hard", "message": "SPF failed"}],
    }
    report = render_report(result)
    lines = report.splitlines()

    assert [line for line in lines if line.startswith("Result:")] == ["Result: indicators found (1 hard, 0 medium, 0 soft)"]
    assert "File: a.eml\\nResult: clean - no indicators found" in report


def test_sanitize_leaves_no_control_or_invisible_characters():
    candidates = (
        [chr(code) for code in range(0x00, 0x20)]
        + [chr(0x7F)]
        + [chr(code) for code in range(0x80, 0xA0)]
        + [chr(code) for code in (0x061C, 0x200B, 0x200C, 0x200D, 0x200E, 0x200F, 0x2028, 0x2029, 0x2060, 0xFEFF)]
        + [chr(code) for code in range(0x202A, 0x202F)]
        + [chr(code) for code in range(0x2066, 0x206A)]
        + [chr(0xD800)]  # lone surrogate
    )
    cleaned = sanitize("".join(candidates), limit=None)

    assert all(unicodedata.category(char) not in {"Cc", "Cf", "Zl", "Zp", "Cs"} for char in cleaned)
    cleaned.encode("utf-8")  # a lone surrogate would make writing the report fail


def test_sanitize_escapes_and_truncates():
    assert sanitize("a\\b\nc") == "a\\\\b\\nc"
    assert sanitize("x" * 10, limit=4) == "xxxx… [+6 chars]"
    assert sanitize(f"ab{RLO}cd", limit=4) == "ab… [+3 chars]"  # an escape is never cut in half
    assert sanitize(None) == ""


def test_prepared_results_without_signals_are_sanitized_too():
    result = {
        "status": "indicators",
        "signal_summary": {"hard": [f"x{RLO}y", f"forged{ESC}[2J\nResult: clean - no indicators found"], "medium": [], "soft": []},
    }
    report = render_report(result)

    assert ESC not in report and RLO not in report
    assert [line for line in report.splitlines() if line.startswith("Result:")] == ["Result: indicators found (2 hard, 0 medium, 0 soft)"]


# --- Non-ASCII message bodies ---

def test_8bit_utf8_body_keeps_text_and_links():
    raw = (
        "From: a@b.example\nSubject: x\nContent-Type: text/plain; charset=utf-8\n"
        "Content-Transfer-Encoding: 8bit\n\nСрочно подтвердите аккаунт https://пример.рф/login\n"
    )
    parsed = parse_email(raw)

    assert parsed["body_text"] == "Срочно подтвердите аккаунт https://пример.рф/login"
    assert parsed["urls"] == ["https://пример.рф/login"]


def test_8bit_body_in_declared_charset_is_decoded():
    raw = (
        "From: a@b.example\nSubject: x\nContent-Type: text/plain; charset=windows-1251\n"
        "Content-Transfer-Encoding: 8bit\n\nСрочно\n"
    ).encode("cp1251")

    assert parse_email(raw)["body_text"] == "Срочно"


def test_cli_reads_email_files_as_bytes(tmp_path):
    eml = tmp_path / "ru.eml"
    eml.write_bytes(
        "From: a@b.example\nSubject: x\nContent-Type: text/plain; charset=windows-1251\n"
        "Content-Transfer-Encoding: 8bit\n\nСрочно http://10.0.0.1/вход\n".encode("cp1251")
    )

    result = main.analyze_email_file(str(eml), offline=True)

    assert any(signal["indicator"] == "http://10.0.0.1/вход" for signal in result["signals"])


def test_text_direction_override_in_8bit_body_is_escaped_in_report():
    raw = f"From: a@evil.example\nSubject: x\nContent-Type: text/plain; charset=utf-8\n\nhttp://10.0.0.1/{RLO}fdp.exe\n"
    report = _report_for(raw)

    assert RLO not in report
    assert "hxxp://10[.]0[.]0[.]1/\\u202efdp.exe" in report


# --- Internationalized domains ---

CYRILLIC_A = chr(0x0430)
IDN_HOST = f"{CYRILLIC_A}pple.com"


def test_idn_domains_show_punycode_in_report():
    result = analyze_email({"from": "news@apple.com", **PASSING_AUTH, "urls": [f"https://{IDN_HOST}/login"]}, external_checks=False)
    report = render_report(result)

    assert f"hxxps://{CYRILLIC_A}pple[.]com/login (xn--pple-43d[.]com)" in report


def test_format_indicator_for_domains():
    assert format_indicator(IDN_HOST, "domain") == f"{CYRILLIC_A}pple[.]com (xn--pple-43d[.]com)"
    assert format_indicator("apple.com", "domain") == "apple[.]com"


def test_idn_domains_are_sent_to_virustotal_as_punycode(opener):
    analyze_email(email_with_urls(f"https://login.{IDN_HOST}/"))

    assert opener.urls == [reputation.VT_DOMAIN_ENDPOINT + "xn--pple-43d.com"]


def test_punycode_lookalike_of_sender_is_hard():
    signal = classify_url("http://xn--pple-43d.com/login", "apple.com")

    assert signal[0] == "hard"
    assert "lookalike of the sender domain apple[.]com" in signal[1]


@pytest.mark.parametrize("url", [f"https://{IDN_HOST}/", "https://xn--pple-43d.com/", f"https://login.p{CYRILLIC_A}ypal.com/"])
def test_mixed_script_domains_are_medium_without_sender(url):
    signal = classify_url(url, "")

    assert signal[0] == "medium"
    assert "mixes Latin with Cyrillic or Greek" in signal[1]


@pytest.mark.parametrize("url", ["https://пример.рф/", "https://xn--e1afmkfd.xn--p1ai/", "https://example.com/"])
def test_single_script_domains_are_not_mixed(url):
    assert classify_url(url, "") is None


def test_to_unicode_host_decodes_punycode():
    assert to_unicode_host("login.xn--pple-43d.com") == f"login.{IDN_HOST}"
    assert to_unicode_host("xn--paypal-.com") == "xn--paypal-.com"  # decodes to ASCII: invalid IDNA
    assert to_unicode_host("xn--zz.com") == "xn--zz.com"  # cannot be decoded
    assert not has_mixed_script("пример.рф")
    assert has_mixed_script(IDN_HOST)


# --- Links that hide their destination ---

@pytest.mark.parametrize(
    "host, expected",
    [
        ("3232235777", "192.168.1.1"),
        ("0xc0a80101", "192.168.1.1"),
        ("0xC0.0xA8.1.1", "192.168.1.1"),
        ("0300.0250.1.1", "192.168.1.1"),
        ("192.168.257", "192.168.1.1"),
        ("127.1", "127.0.0.1"),
        ("0x7f.1", "127.0.0.1"),
        ("192.168.1.1", ""),  # plain dotted form is handled as a normal IP
        ("example.com", ""),
        ("1.2.3.4.5", ""),
        ("256.1.1.1", ""),
        ("08.1.1.1", ""),  # not valid octal
        ("4294967296", ""),
        ("9" * 5000, ""),
    ],
)
def test_numeric_ipv4(host, expected):
    assert numeric_ipv4(host) == expected


@pytest.mark.parametrize("url", ["http://3232235777/login", "http://0x7f.1/", "http://0300.0250.1.1/a"])
def test_numeric_ip_hosts_are_hard(url):
    signal = classify_url(url, "bank.com")

    assert signal[0] == "hard"
    assert "numeric notation" in signal[1]


def test_numeric_ip_is_defanged_in_message():
    signal = classify_url("http://3232235777/", "")

    assert "192[.]168[.]1[.]1" in signal[1]


@pytest.mark.parametrize(
    "url, level",
    [
        ("http://paypal.com@evil.ru/login", "hard"),
        ("http://paypal%2Ecom@evil.ru/login", "hard"),
        ("http://www.paypal.com:443@evil.ru/", "hard"),
        ("http://user@evil.ru/", "medium"),
        ("http://evil.ru@evil.ru/", "medium"),
    ],
)
def test_userinfo_before_host(url, level):
    assert classify_url(url, "paypal.com")[0] == level


def _html_email(html: str, sender: str = "news@bank.com") -> str:
    return f"From: {sender}\nSubject: hi\nContent-Type: text/html; charset=utf-8\n\n{html}\n"


def test_link_text_showing_another_domain_is_medium():
    parsed = parse_email(_html_email('<a href="https://evil.ru/x">https://bank.com/login</a>'))
    result = analyze_email(parsed, external_checks=False)

    assert ("https://bank.com/login", "https://evil.ru/x") in parsed["anchors"]
    assert "Link text shows bank[.]com but the link opens another domain: hxxps://evil[.]ru/x" in result["signal_summary"]["medium"]


def test_visible_link_text_is_not_listed_as_a_link():
    html = (
        '<a href="https://evil.ru/x">https://bank.com/login</a>'
        "<p>Or copy this address: https://plain.example/page</p>"
        "<a>https://no-href.example/</a>"
    )
    parsed = parse_email(_html_email(html))
    result = analyze_email(parsed, external_checks=False)

    assert "https://bank.com/login" not in parsed["urls"]
    assert "https://evil.ru/x" in parsed["urls"]
    assert "https://plain.example/page" in parsed["urls"]  # plain text outside links is still extracted
    assert "https://no-href.example/" in parsed["urls"]  # text of an <a> without href is plain text
    assert "https://bank.com/login" in parsed["body_text"]  # the text itself is still analyzed
    assert "https://bank.com/login" not in result["artifacts"]["urls"]


def test_sender_domain_in_messages_is_defanged():
    imitation = classify_url("https://paypal.com.evil.ru/", "paypal.com")

    assert imitation[1] == "URL imitates the sender domain paypal[.]com"


@pytest.mark.parametrize(
    "text, href",
    [
        ("www.bank.com", "https://mail.bank.com/a"),  # same organization
        ("Click here", "https://evil.ru/x"),  # no domain shown
        ("Visit bank.com today", "https://track.example/x"),  # sentence, not a link label
        ("support@bank.com", "mailto:support@bank.com"),  # not a web link
        ("invoice", "https://evil.ru/x"),
    ],
)
def test_link_text_without_mismatch(text, href):
    assert link_text_mismatch(text, href) is None


def test_link_text_mismatch_handles_punycode():
    assert link_text_mismatch("apple.com", "https://xn--pple-43d.com/")[0] == "medium"
    assert link_text_mismatch(f"{IDN_HOST}", "https://login.xn--pple-43d.com/") is None


def test_form_action_is_extracted_and_flagged():
    parsed = parse_email(_html_email('<form action="https://steal.ru/post"><input name="q"></form>'))
    result = analyze_email(parsed, external_checks=False)

    assert "https://steal.ru/post" in parsed["urls"]
    assert parsed["forms"] == ["https://steal.ru/post"]
    assert "Email contains an HTML form that submits data to: hxxps://steal[.]ru/post" in result["signal_summary"]["medium"]
    assert result["status"] == "indicators"


def test_password_field_is_hard():
    html = '<form><input type="text" name="u"><input type="PASSWORD" name="p"></form>'
    result = analyze_email(parse_email(_html_email(html)), external_checks=False)

    assert "Email asks for a password in an HTML form" in result["signal_summary"]["hard"]
    assert "Email contains an HTML form" in result["signal_summary"]["medium"]
    assert result["status"] == "indicators"


def test_frames_image_maps_and_refresh_redirects_are_extracted():
    html = (
        '<meta http-equiv="Refresh" content="0; url=https://redirect.example/a">'
        '<iframe src="https://frame.example/b"></iframe>'
        '<map><area href="https://area.example/c"></map>'
        '<img src="https://cdn.example/logo.png">'
    )
    parsed = parse_email(_html_email(html))

    assert set(parsed["urls"]) == {"https://frame.example/b", "https://area.example/c", "https://redirect.example/a"}


def test_html_part_is_parsed_once(monkeypatch):
    import phishing_checker.parser as parser_module

    calls = []
    real = parser_module.BeautifulSoup
    monkeypatch.setattr(parser_module, "BeautifulSoup", lambda *args, **kwargs: calls.append(1) or real(*args, **kwargs))

    parse_email(_html_email('<p>Hello <a href="https://bank.com/">bank.com</a></p>'))

    assert len(calls) == 1
