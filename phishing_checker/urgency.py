# Urgency phrases (data/urgency/<language>.txt) and request phrases (data/requests/<language>.txt) in several languages.
#
# Text and phrases are compared word by word after the same normalization:
# - invisible format characters are removed, so "сро\u200bчно" still matches "срочно";
# - letters are compared without case and without diacritics: Hebrew niqqud, Arabic harakat and
#   hamza, "ё" = "е"; Arabic tatweel is dropped and "ى" = "ي", "ة" = "ه";
# - a phrase word ending with "*" matches any ending ("заблокир*" matches "заблокирована");
# - Hebrew and Arabic prefixes written together with the word ("ו", "ה", "ال", "و"...) are ignored.
import re
import unicodedata
from dataclasses import dataclass

from phishing_checker.config import REQUEST_PHRASES, URGENCY_KEYWORDS

_FORMAT_CHARS_RE = re.compile("[\u00ad\u061c\u180e\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]")
# Letters, digits, combining marks and apostrophes inside words (Ukrainian "пам'ять").
_WORD_RE = re.compile(
    "[\\w\u0300-\u036f\u0483-\u0489\u0591-\u05c7\u0610-\u061a\u064b-\u065f\u0670\u06d6-\u06ed'\u2019\u02bc]+"
)
_APOSTROPHES = str.maketrans({"’": "'", "ʼ": "'"})
_ARABIC_LETTERS = str.maketrans({"ى": "ي", "ة": "ه", "ـ": None})

# Prefixes written together with the next word, longest first.
_PROCLITICS = {
    "he": ("וכש", "ושה", "וה", "וב", "ול", "ומ", "וש", "שה", "שב", "של", "כש", "מה", "ו", "ה", "ב", "ל", "מ", "ש", "כ"),
    "ar": ("وال", "فال", "بال", "كال", "لل", "ال", "و", "ف", "ب", "ل", "ك"),
}

# Longest piece of a matched word shown in the report.
MAX_SHOWN_WORD = 40


def _plain_char(char: str) -> str:
    category = unicodedata.category(char)
    if category == "Mn":
        return ""
    if category == "Nd":  # Arabic-Indic and other digits: "٢٤" = "24"
        return str(unicodedata.decimal(char))
    return char


def normalize_word(word: str) -> str:
    decomposed = unicodedata.normalize("NFKD", word.translate(_APOSTROPHES))
    letters = "".join(_plain_char(char) for char in decomposed)
    return letters.casefold().translate(_ARABIC_LETTERS).strip("'")


@dataclass(frozen=True)
class Phrase:
    language: str
    words: tuple[tuple[str, bool], ...]  # (normalized word, matches any ending)


def _parse(language: str, line: str) -> Phrase | None:
    words = tuple(
        (normalize_word(word.rstrip("*")), word.endswith("*"))
        for word in line.split()
        if normalize_word(word.rstrip("*"))
    )
    return Phrase(language, words) if words else None


def _build_index(keywords: dict[str, list[str]]) -> dict[str, dict[str, list[Phrase]]]:
    index: dict[str, dict[str, list[Phrase]]] = {}
    for language, lines in keywords.items():
        by_first_letter = index.setdefault(language, {})
        for line in lines:
            phrase = _parse(language, line)
            if phrase:
                by_first_letter.setdefault(phrase.words[0][0][:1], []).append(phrase)
    return index


_INDEX = _build_index(URGENCY_KEYWORDS)
_REQUEST_INDEX = _build_index(REQUEST_PHRASES)
_NORMALIZED_PROCLITICS = {language: tuple(normalize_word(p) for p in prefixes) for language, prefixes in _PROCLITICS.items()}
_PROCLITIC_FIRST_LETTERS = {language: {p[:1] for p in prefixes} for language, prefixes in _NORMALIZED_PROCLITICS.items()}


# The token itself, plus the token without each attached prefix of the language.
def _variants(token: str, language: str) -> list[str]:
    variants = [token]
    if token[:1] in _PROCLITIC_FIRST_LETTERS.get(language, ()):
        for prefix in _NORMALIZED_PROCLITICS[language]:
            if token.startswith(prefix) and len(token) - len(prefix) >= 2:
                variants.append(token[len(prefix):])
    return variants


def _word_matches(token: str, word: str, any_ending: bool, language: str) -> bool:
    return any(variant == word or (any_ending and variant.startswith(word)) for variant in _variants(token, language))


def _phrase_at(tokens: list[str], start: int, phrase: Phrase) -> bool:
    if start + len(phrase.words) > len(tokens):
        return False
    return all(
        _word_matches(tokens[start + offset], word, any_ending, phrase.language)
        for offset, (word, any_ending) in enumerate(phrase.words)
    )


# Urgency phrases found in the text, by language, as written in the email:
# {"ru": ["Срочно", "заблокирована"], "en": ["urgent"]}. Languages are in order of first match.
# Each phrase is reported once; a match that lies inside a longer one already found is skipped.
def find_urgency_phrases(text: str, index: dict[str, dict[str, list[Phrase]]] | None = None) -> dict[str, list[str]]:
    index = _INDEX if index is None else index
    originals = [match.group(0) for match in _WORD_RE.finditer(_FORMAT_CHARS_RE.sub("", text or ""))]
    tokens = [normalize_word(word) for word in originals]
    found: dict[str, list[str]] = {}
    matched: set[Phrase] = set()
    covered: dict[str, int] = {}  # language -> first word position not covered by an earlier match
    for position, token in enumerate(tokens):
        if not token:
            continue
        for language, by_first_letter in index.items():
            candidates = dict.fromkeys(
                phrase
                for variant in _variants(token, language)
                for phrase in by_first_letter.get(variant[:1], ())
            )
            for phrase in sorted(candidates, key=lambda candidate: -len(candidate.words)):
                end = position + len(phrase.words)
                if phrase in matched or end <= covered.get(language, 0) or not _phrase_at(tokens, position, phrase):
                    continue
                matched.add(phrase)
                covered[language] = max(covered.get(language, 0), end)
                shown = " ".join(word[:MAX_SHOWN_WORD] for word in originals[position:end])
                if shown not in found.setdefault(language, []):
                    found[language].append(shown)
    return found


# Requests for money, data or a phone call (data/requests/<language>.txt), found the same way as urgency phrases.
def find_request_phrases(text: str) -> dict[str, list[str]]:
    return find_urgency_phrases(text, _REQUEST_INDEX)
