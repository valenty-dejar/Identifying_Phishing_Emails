import pytest

from conftest import PASSING_AUTH
from phishing_checker.analysis import analyze_email
from phishing_checker.config import URGENCY_KEYWORDS
from phishing_checker.content_checks import analyze_attachments
from phishing_checker.parser import parse_email
from phishing_checker.pdf_report import _Document, render_pdf_report
from phishing_checker.urgency import _build_index, find_urgency_phrases

# Invisible characters are written as escapes, so none of them sits literally in this file.
ZWSP = "\\u200b".encode().decode("unicode_escape")
RLM = "\\u200f".encode().decode("unicode_escape")
RLO = "\\u202e".encode().decode("unicode_escape")
LRM = "\\u200e".encode().decode("unicode_escape")
NIQQUD_DAGESH = "\\u05bc".encode().decode("unicode_escape")
DAMMATAN = "\\u064c".encode().decode("unicode_escape")
FATHATAN = "\\u064b".encode().decode("unicode_escape")
TATWEEL = "\\u0640".encode().decode("unicode_escape")


def test_all_five_languages_are_loaded():
    assert set(URGENCY_KEYWORDS) == {"ar", "en", "he", "ru", "uk"}


# --- Matching rules ---

@pytest.mark.parametrize(
    "text, language, expected",
    [
        ("URGENT: your account was Suspended", "en", ["URGENT", "Suspended"]),
        ("Срочно! Учётная запись заблокирована", "ru", ["Срочно", "заблокирована"]),
        ("Терміново! Обліковий запис заблоковано", "uk", ["Терміново", "заблоковано"]),
        (f"ד{NIQQUD_DAGESH}חוף! והחשבון שלך ננעל", "he", [f"ד{NIQQUD_DAGESH}חוף", "ננעל"]),
        (f"عاجل{DAMMATAN}: يرجى تأكيد حسابك فورا{FATHATAN}", "ar", [f"عاجل{DAMMATAN}", "تأكيد حسابك", f"فورا{FATHATAN}"]),
    ],
)
def test_phrases_match_with_case_endings_and_diacritics(text, language, expected):
    assert find_urgency_phrases(text) == {language: expected}


def test_words_are_matched_whole_not_as_substrings():
    assert find_urgency_phrases("The file is unlocked, nothing is blocked. Pay nowhere.") == {}


def test_attached_hebrew_and_arabic_prefixes_are_ignored():
    assert find_urgency_phrases("יש לאמת את פרטיך") == {"he": ["לאמת את פרטיך"]}
    assert find_urgency_phrases("وحسابك معلق والتحقق من حسابك") == {"ar": ["وحسابك معلق", "والتحقق من حسابك"]}


def test_invisible_characters_cannot_hide_a_phrase():
    assert find_urgency_phrases(f"сро{ZWSP}чно") == {"ru": ["срочно"]}
    assert find_urgency_phrases(f"ع{TATWEEL}{TATWEEL}اجل") == {"ar": [f"ع{TATWEEL}{TATWEEL}اجل"]}


def test_arabic_indic_digits_equal_western_digits():
    assert find_urgency_phrases("خلال ٢٤ ساعة") == {"ar": ["خلال ٢٤ ساعة"]}


def test_a_phrase_inside_a_longer_match_is_not_repeated():
    assert find_urgency_phrases("חשבונך נחסם") == {"he": ["חשבונך נחסם"]}
    assert find_urgency_phrases("Срочно срочно СРОЧНО") == {"ru": ["Срочно"]}


def test_a_new_language_needs_only_a_phrase_list():
    index = _build_index({"de": ["dringend", "gesperrt*"]})

    assert find_urgency_phrases("Ihr Konto wurde gesperrt. Dringend!", index) == {"de": ["gesperrt", "Dringend"]}


def test_urgency_indicator_is_reported_per_language():
    body = "Urgent! Срочно! דחוף! عاجل"
    medium = analyze_email({"from": "a@b.example", **PASSING_AUTH, "body_text": body}, external_checks=False)["signal_summary"]["medium"]

    assert medium == [
        "Urgency keywords found (en): Urgent",
        "Urgency keywords found (ru): Срочно",
        "Urgency keywords found (he): דחוף",
        "Urgency keywords found (ar): عاجل",
    ]


# --- Encodings without a declared charset ---

@pytest.mark.parametrize(
    "text, encoding",
    [
        ("Срочно! Ваша учетная запись заблокирована. Подтвердите данные в течение 24 часов.", "cp1251"),
        ("Терміново! Ваш обліковий запис заблоковано. Підтвердіть дані протягом 24 годин.", "cp1251"),
        ("דחוף! החשבון שלך ננעל. יש לאמת את פרטיך תוך 24 שעות אחרת הגישה תיחסם.", "cp1255"),
        ("عاجل: تم تعليق حسابك. يرجى تأكيد حسابك خلال 24 ساعة وإلا سيتم إغلاق الوصول.", "cp1256"),
    ],
)
def test_body_without_declared_charset_is_detected(text, encoding):
    raw = b"From: a@b.example\nSubject: x\nContent-Type: text/plain\nContent-Transfer-Encoding: 8bit\n\n" + text.encode(encoding)

    assert parse_email(raw)["body_text"] == text


# --- Direction characters in attachment names ---

def test_direction_marks_in_hebrew_names_are_hidden_characters_not_overrides():
    findings = analyze_attachments([f"חשבונית{RLM}.pdf"])

    assert [level for level, _, _ in findings] == ["medium"]


def test_direction_override_in_a_name_is_hard():
    findings = analyze_attachments([f"photo{RLO}gpj.exe"])

    assert [level for level, _, _ in findings] == ["hard"]


# --- PDF layout of Hebrew and Arabic ---

def _ordered(text):
    from fpdf import line_break
    from fpdf.enums import Align

    doc = _Document()
    doc.pdf.set_font("DejaVu", "", 10)
    fragments = doc.pdf._preload_bidirectional_text(doc.safe(text), False)
    line = line_break.TextLine(fragments=fragments, text_width=0, number_of_spaces=0, align=Align.L, height=0, max_width=0)
    return [fragment.string.strip() for fragment in line.get_ordered_fragments()]


def test_numbers_stay_inside_right_to_left_phrases():
    # Left to right on the page: "שעות 24 תוך", which reads right to left as "תוך 24 שעות".
    assert _ordered("found: תוך 24 שעות") == ["found:", "שעות", "24", "תוך"]
    assert _ordered("found: خلال ٢٤ ساعة") == ["found:", "ساعة", "٢٤", "خلال"]


def test_lines_stay_left_to_right_when_a_value_starts_with_hebrew():
    assert _ordered("בנק לאומי <a@b.example>") == ["בנק לאומי", "<a@b.example>"]


def test_hebrew_and_arabic_side_by_side_are_shaped_separately():
    doc = _Document()

    assert doc.safe("דחוף / عاجل") == f"דחוף / {LRM}عاجل"
    assert doc.safe("דחוף bank عاجل") == "דחוף bank عاجل"


def test_multilingual_pdf_renders():
    result = analyze_email(
        {"from": "בנק <a@b.example>", "subject": "דחוף / عاجل", "body_text": "Срочно! Терміново! דחוף 24 שעות. عاجل ٢٤"},
        external_checks=False,
    )

    assert render_pdf_report(result).startswith(b"%PDF-")
