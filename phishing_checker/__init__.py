# Phishing email checker package.
import sys

# Checked before the submodules are imported: their syntax needs Python 3.11+.
if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or newer is required.")

from .parser import parse_email
from .scoring import score_email

__all__ = ["parse_email", "score_email"]
