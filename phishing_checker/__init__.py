# Phishing email checker package.

from .parser import parse_email
from .scoring import score_email

__all__ = ["parse_email", "score_email"]
