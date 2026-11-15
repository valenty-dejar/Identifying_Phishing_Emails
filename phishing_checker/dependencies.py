# Standard library imports
import argparse
import re
from difflib import SequenceMatcher
from email import policy
from email.header import decode_header
from email.parser import Parser
from pathlib import Path
from typing import Any, Dict, List, Optional
from urllib.parse import urlparse

# Third-party libraries
import dns.resolver
from bs4 import BeautifulSoup

# NOTE:
# - argparse:        command-line interface for the project
# - re:              regular expressions for URL and keyword detection
# - SequenceMatcher: lightweight similarity checks for lookalike domains
# - email:           parsing raw .eml messages and message headers
# - Path:            working with file paths in a cross-platform way
# - dns.resolver:    checking SPF, DKIM, DMARC via DNS records
# - BeautifulSoup:   parsing HTML email parts and extracting text/links
