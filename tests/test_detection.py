import struct
from email.message import EmailMessage

from conftest import PASSING_AUTH, all_lines, lines_for
from phishing_checker.analysis import analyze_email
from phishing_checker.config import REQUEST_PHRASES, URGENCY_KEYWORDS
from phishing_checker.content_checks import content_mismatch, content_type_of
from phishing_checker.defang import defang_url
from phishing_checker.parser import analyze_html, parse_email
from phishing_checker.url_checks import embedded_url, redirect_target, unwrap_link

AUTH_HEADER = "Authentication-Results: mx.corp.example; spf=pass; dkim=pass; dmarc=pass\n"
LONG_TEXT = "Hello, please see the details below and let me know what you think about it before Friday."


def analyze_raw(raw):
    return analyze_email(parse_email(raw))


def message(sender="a@shop.example", text=LONG_TEXT, html=None, attachments=()):
    msg = EmailMessage()
    msg["Authentication-Results"] = "mx.corp.example; spf=pass; dkim=pass; dmarc=pass"
    msg["From"] = sender
    msg["Subject"] = "Notice"
    msg.set_content(text)
    if html:
        msg.add_alternative(html, subtype="html")
    for name, data in attachments:
        msg.add_attachment(data, maintype="application", subtype="octet-stream", filename=name)
    return bytes(msg)


def windows_program():
    data = bytearray(b"MZ" + b"\0" * 0x3E)
    data[0x3C:0x40] = struct.pack("<I", 0x40)
    return bytes(data) + b"PE\0\0" + b"\0" * 20


# --- Sender display name ---

def test_brand_in_display_name_on_another_domain():
    lines = all_lines(analyze_raw(message('"PayPal Security" <alerts@gmail.com>')))

    assert "From display name shows the brand 'PayPal' but the address is on gmail[.]com" in lines


def test_brand_in_display_name_on_its_own_domain_is_not_reported():
    lines = all_lines(analyze_raw(message('"PayPal" <service@intl.paypal.com>')))

    assert not any("brand" in line for line in lines)


def test_brand_written_in_hebrew_is_reported_once():
    lines = all_lines(analyze_raw(message('"Bank Hapoalim" <info@hapoalim-secure.example>')))

    assert [line for line in lines if "brand" in line] == [
        "From display name shows the brand 'Bank Hapoalim' but the address is on hapoalim-secure[.]example"
    ]


def test_brand_must_be_a_whole_word():
    lines = all_lines(analyze_raw(message('"Applebee Kitchen" <news@applebee.example>')))

    assert not any("brand" in line for line in lines)


def test_invisible_characters_in_from_are_reported():
    lines = all_lines(analyze_raw(message('"Bank\u202E moc.knab" <a@evil.example>')))

    assert "From header contains invisible characters (shown as escapes in the From artifact)" in lines


# --- Links inside links ---

def test_link_protection_wrappers_are_unwrapped():
    assert unwrap_link(
        "https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin&data=x"
    ) == "https://evil.example/login"
    assert unwrap_link("https://urldefense.com/v3/__https://evil.example/a?b=1__;!!x$") == "https://evil.example/a?b=1"
    assert unwrap_link("https://urldefense.proofpoint.com/v2/url?u=https-3A__evil.example_login&d=x") == (
        "https://evil.example/login"
    )
    assert unwrap_link("https://shop.example/?url=https://evil.example/") == "https://shop.example/?url=https://evil.example/"


def test_safelinks_message_is_checked_by_the_original_address():
    html = (
        '<a href="https://eur01.safelinks.protection.outlook.com/?url=https%3A%2F%2Fevil.example%2Flogin">'
        "https://bank.com/login</a>"
    )
    result = analyze_raw(message("it@corp.example", html=html))

    assert result["artifacts"]["urls"] == ["https://evil.example/login"]
    assert any("Link text shows bank[.]com" in line for line in all_lines(result))


def test_redirect_target_is_checked_and_reported():
    html = '<a href="https://www.google.com/url?q=https://evil.example/login">Open</a>'
    result = analyze_raw(message("it@corp.example", html=html))
    lines = all_lines(result)

    assert "https://evil.example/login" in result["artifacts"]["urls"]
    assert "URL forwards through www[.]google[.]com to another address: hxxps://evil[.]example/login" in lines


def test_redirect_inside_the_same_organization_is_not_reported():
    assert redirect_target("https://click.shop.example/?url=https://www.shop.example/sale") == ""
    assert embedded_url("https://click.shop.example/?url=https://www.shop.example/sale") == "https://www.shop.example/sale"


def test_embedded_addresses_are_defanged():
    assert defang_url("https://www.google.com/url?q=https://evil.example/login&x=1") == (
        "hxxps://www[.]google[.]com/url?q=hxxps://evil[.]example/login&x=1"
    )


# --- HTML ---

def test_base_href_resolves_relative_links():
    details = analyze_html('<base href="https://evil.example/app/"><a href="login">Log in</a><a href="#top">Top</a>')

    assert "https://evil.example/app/login" in details["links"]
    assert "#top" in details["links"]


def test_relative_links_without_base_stay_relative():
    assert analyze_html('<a href="/unsubscribe">Unsubscribe</a>')["links"] == ["/unsubscribe"]


def test_hidden_text_is_reported_and_left_out_of_the_visible_text():
    html = (
        f"<p>{LONG_TEXT}</p><div style='display: none'>urgent verify immediately</div>"
        "<span style='font-size:0px'>paypal</span><p hidden>secret</p><span style='opacity:0.5'>shown</span>"
    )
    details = analyze_html(html)

    assert details["hidden_text"] == ["urgent verify immediately", "paypal", "secret"]
    assert "shown" in details["text"] and "urgent" not in details["text"]

    lines = all_lines(analyze_raw(message(text="", html=html)))
    assert "HTML contains hidden text: urgent verify immediately | paypal | secret" in lines
    assert not any("Urgency" in line for line in lines)


def test_message_of_images_is_reported():
    html = '<img src="cid:qr" width="300"><p>Scan the code</p>'
    lines = all_lines(analyze_raw(message(text="Scan the code", html=html)))

    assert "Message is mostly images: text or a QR code inside them was not analyzed" in lines


def test_tracking_pixel_does_not_make_a_message_of_images():
    html = f'<p>{LONG_TEXT} {LONG_TEXT}</p><img src="https://t.example/p.gif" width="1" height="1">'
    lines = all_lines(analyze_raw(message(html=html)))

    assert not any("mostly images" in line for line in lines)


# --- Request phrases ---

def test_request_phrase_lists_cover_every_urgency_language():
    assert set(REQUEST_PHRASES) == set(URGENCY_KEYWORDS)


def test_callback_and_payment_requests_are_reported():
    lines = all_lines(analyze_email({
        "from": "billing@shop.example", **PASSING_AUTH,
        "body_text": "Your subscription has been renewed. To cancel call +1 888 555 0199. Вы на месте? Сменились реквизиты.",
    }))

    assert "Request for payment, data or a call found (en): Your subscription has been renewed, To cancel call" in lines
    assert "Request for payment, data or a call found (ru): Вы на месте, Сменились реквизиты" in lines


# --- Attachment content ---

def test_content_types_are_recognized_from_the_first_bytes():
    assert content_type_of(windows_program()) == "exe"
    assert content_type_of(b"PK\x03\x04rest") == "zip"
    assert content_type_of(b"%PDF-1.7") == "pdf"
    assert content_type_of(b"\xef\xbb\xbf  <!DOCTYPE html><html>") == "html"
    assert content_type_of(b"<?xml version='1.0'?><svg></svg>") == "svg"
    assert content_type_of(b"MZ is just text " * 5) == ""
    assert content_type_of(b"plain text") == ""


def test_program_named_as_a_document_is_reported():
    result = analyze_raw(message(attachments=[("invoice.pdf", windows_program())]))

    assert lines_for(result, "T1036.008") == ['Attachment named as .pdf contains a Windows program (.exe): "invoice.pdf"']


def test_other_content_mismatch_is_reported():
    assert content_mismatch("invoice.pdf", "zip") == (
        "T1036.008", "Attachment named as .pdf contains a ZIP archive (.zip, .docx, .xlsx...)", '"invoice.pdf"'
    )
    assert content_mismatch("note", "html") == ("T1036.008", "Attachment without an extension contains an HTML page", '"note"')


def test_matching_content_is_not_reported():
    assert content_mismatch("report.docx", "zip") is None
    assert content_mismatch("old.xls", "doc") is None
    assert content_mismatch("photo.JPEG", "jpg") is None
    assert content_mismatch("notes.txt", "") is None


# --- ATT&CK techniques ---

def test_every_technique_used_in_the_code_has_a_name():
    import re

    from conftest import PROJECT_ROOT
    from phishing_checker.techniques import TECHNIQUES

    source = "".join(path.read_text(encoding="utf-8") for path in (PROJECT_ROOT / "phishing_checker").glob("*.py"))
    used = set(re.findall(r'"~?(T1\d{3}(?:\.\d{3})?)"', source))

    assert used and used <= set(TECHNIQUES)


def test_technique_that_matches_only_in_part_is_labeled_so():
    from phishing_checker.techniques import technique_label

    assert technique_label("T1027") == "T1027 Obfuscated Files or Information"
    assert technique_label("~T1027") == "~ no exact technique, may be part of T1027 Obfuscated Files or Information"
    assert technique_label("") == "No technique"
