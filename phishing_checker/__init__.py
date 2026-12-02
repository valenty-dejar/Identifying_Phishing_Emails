# Phishing email checker package.
import sys

# Checked before the submodules are imported: they need Python 3.11+ to work correctly.
if sys.version_info < (3, 11):
    sys.exit("Python 3.11 or newer is required.")

from .analysis import analyze_email
from .parser import parse_email

__all__ = ["analyze_email", "parse_email"]
