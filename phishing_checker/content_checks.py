from phishing_checker.config import RISKY_EXTENSIONS, URGENT_KEYWORDS
from phishing_checker.dependencies import List


def find_urgency_keywords(body_text: str) -> List[str]:
    lower_text = body_text.lower()
    matches = []
    for keyword in URGENT_KEYWORDS:
        if keyword in lower_text:
            matches.append(keyword)
    return matches


def find_risky_attachments(attachments: List[str]) -> List[str]:
    risky = []
    for file_name in attachments:
        lower_name = file_name.lower()
        for ext in RISKY_EXTENSIONS:
            if lower_name.endswith(ext):
                risky.append(file_name)
                break
    return risky


def detect_content_flags(body_text: str, attachments: List[str]) -> List[str]:
    flags = []
    if find_urgency_keywords(body_text):
        flags.append("urgency_keyword")
    if find_risky_attachments(attachments):
        flags.append("suspicious_attachment")
    return flags
