import ipaddress
import json
import os
import time
from typing import Dict, Optional, Tuple
from urllib import error, request
from urllib.parse import quote, urlencode

from phishing_checker.domain_utils import is_public_domain, registered_domain, to_ascii_host
from phishing_checker.url_checks import web_host

# Privacy rules for external lookups:
# - VirusTotal receives only the organizational domain of a link (evil.example), never the URL,
#   its path, query string or tokens, and nothing is submitted for scanning, so VirusTotal never visits the link.
# - AbuseIPDB receives only the public IP of the server that delivered the message.
# - Internal names (no public suffix) and non-public IPs are never sent anywhere.

VT_DOMAIN_ENDPOINT = "https://www.virustotal.com/api/v3/domains/"
ABUSEIPDB_ENDPOINT = "https://api.abuseipdb.com/api/v2/check"
REQUEST_TIMEOUT_SECONDS = 5

# A single engine flagging a domain is a common false positive.
VT_MALICIOUS_MIN_ENGINES = 2
ABUSEIPDB_MALICIOUS_SCORE = 80
ABUSEIPDB_SUSPICIOUS_SCORE = 50

# Statuses after which a service is not called again during this run.
_STOP_STATUSES = {"rate_limited", "unauthorized"}
_SERVICE_NAMES = {"virustotal": "VirusTotal", "abuseipdb": "AbuseIPDB"}

# Patched in tests so that no real waiting happens.
_now = time.monotonic
_sleep = time.sleep

_cache: Dict[Tuple[str, str], dict] = {}
_stopped_services: Dict[str, dict] = {}

# VirusTotal request budget for one run. The free API allows 4 requests per minute:
# by default at most vt_max_requests lookups are made and the rest are reported as not checked;
# with wait=True every lookup is made and requests are spaced to requests_per_minute.
_vt = {"max_requests": 4, "wait": False, "requests_per_minute": 4, "made": 0, "last_request_at": None}

# Time spent in external requests for the current message.
_email_time = {"limit": None, "spent": 0.0}


def configure_virustotal(max_requests: int = 4, wait: bool = False, requests_per_minute: int = 4) -> None:
    _vt.update({"max_requests": max_requests, "wait": wait, "requests_per_minute": requests_per_minute})


def start_email_budget(max_seconds: Optional[float]) -> None:
    _email_time.update({"limit": max_seconds, "spent": 0.0})


def status_response(status: str, reason: str = "external intel unavailable", source: str = "external") -> dict:
    return {
        "status": status,
        "reason": reason,
        "source": source,
    }


# Forget cached results and stopped services (used between test cases or separate runs).
def reset_reputation_state() -> None:
    _cache.clear()
    _stopped_services.clear()
    _vt.update({"max_requests": 4, "wait": False, "requests_per_minute": 4, "made": 0, "last_request_at": None})
    _email_time.update({"limit": None, "spent": 0.0})


class _RefuseRedirects(request.HTTPRedirectHandler):
    # urllib would forward custom headers (x-apikey, Key) to the redirect target.
    # Returning None turns any redirect into an HTTPError instead.
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = request.build_opener(_RefuseRedirects)


# GET a JSON API. Returns (status, payload) where status is "ok", "not_found",
# "rate_limited", "unauthorized" or "unavailable". The time spent counts against the
# per-message limit for external checks.
def _request_json(url: str, headers: Dict[str, str]) -> Tuple[str, Optional[dict]]:
    req = request.Request(url, headers=headers, method="GET")
    started = _now()
    try:
        with _OPENER.open(req, timeout=REQUEST_TIMEOUT_SECONDS) as resp:
            body = resp.read()
            return "ok", json.loads(body.decode("utf-8", errors="replace"))
    except error.HTTPError as exc:
        if exc.code == 404:
            return "not_found", None
        if exc.code == 429:
            return "rate_limited", None
        if exc.code in {401, 403}:
            return "unauthorized", None
        return "unavailable", None
    except (error.URLError, ValueError, OSError):
        # OSError covers timeouts and connection errors.
        return "unavailable", None
    finally:
        _email_time["spent"] += _now() - started


# Enforce the VirusTotal budget before a request: returns a status when the lookup must be
# skipped, otherwise waits if needed (wait mode) and counts the request.
def _take_virustotal_slot() -> Optional[dict]:
    if not _vt["wait"]:
        if _vt["made"] >= _vt["max_requests"]:
            return status_response("budget_exhausted", "VirusTotal request limit per run reached", "VirusTotal")
    else:
        interval = 60.0 / max(1, _vt["requests_per_minute"])
        last = _vt["last_request_at"]
        if last is not None:
            delay = last + interval - _now()
            if delay > 0:
                _sleep(delay)
    _vt["made"] += 1
    _vt["last_request_at"] = _now()
    return None


def _cached_lookup(service: str, key: str, lookup) -> dict:
    if service in _stopped_services:
        return dict(_stopped_services[service])
    cache_key = (service, key)
    if cache_key in _cache:
        # Cached answers cost nothing and do not count against the VirusTotal budget.
        return dict(_cache[cache_key])

    limit = _email_time["limit"]
    if limit is not None and _email_time["spent"] >= limit:
        return status_response("time_budget", "external check time limit reached", _SERVICE_NAMES[service])
    if service == "virustotal":
        skipped = _take_virustotal_slot()
        if skipped:
            return skipped

    result = lookup()
    if result["status"] in _STOP_STATUSES:
        _stopped_services[service] = result
    elif result["status"] != "unavailable":
        # Transient failures are not cached so a later lookup can retry.
        _cache[cache_key] = result
    return dict(result)


# Domain reputation from VirusTotal (GET /domains/{domain}); no URL is ever sent.
def check_virustotal_domain(host: str) -> dict:
    api_key = os.getenv("VT_API_KEY")
    if not api_key:
        return status_response("not_configured", "external intel unavailable: VT_API_KEY is not set", "VirusTotal")
    host = to_ascii_host(host)
    if not is_public_domain(host):
        return status_response("skipped", "internal or non-public domain is not sent", "VirusTotal")

    domain = registered_domain(host)

    def lookup() -> dict:
        status, payload = _request_json(
            VT_DOMAIN_ENDPOINT + quote(domain, safe=""),
            {"x-apikey": api_key, "accept": "application/json"},
        )
        if status == "not_found":
            return status_response("not_found", "VirusTotal has no report for the domain", "VirusTotal")
        if status == "rate_limited":
            return status_response("rate_limited", "VirusTotal rate limit reached", "VirusTotal")
        if status == "unauthorized":
            return status_response("unauthorized", "VirusTotal rejected the API key", "VirusTotal")
        if status != "ok" or not isinstance(payload, dict):
            return status_response("unavailable", "external intel unavailable", "VirusTotal")

        stats = payload.get("data", {}).get("attributes", {}).get("last_analysis_stats", {}) or {}
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        if malicious >= VT_MALICIOUS_MIN_ENGINES:
            return status_response("malicious", f"VirusTotal: {malicious} engines flagged the domain", "VirusTotal")
        if malicious or suspicious:
            return status_response(
                "suspicious",
                f"VirusTotal: {malicious} malicious / {suspicious} suspicious verdicts for the domain",
                "VirusTotal",
            )
        return status_response("clean", "VirusTotal did not flag the domain", "VirusTotal")

    result = _cached_lookup("virustotal", domain, lookup)
    result["domain"] = domain
    return result


# IP reputation from AbuseIPDB. Only public (globally routable) IPs are sent.
def check_abuseipdb(ip: str) -> dict:
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key:
        return status_response("not_configured", "ABUSEIPDB_API_KEY is not set", "AbuseIPDB")
    try:
        address = ipaddress.ip_address((ip or "").strip())
    except ValueError:
        return status_response("skipped", "not an IP address", "AbuseIPDB")
    if not address.is_global:
        return status_response("skipped", "non-public IP is not sent", "AbuseIPDB")

    def lookup() -> dict:
        query = urlencode({"ipAddress": str(address), "maxAgeInDays": 30})
        status, payload = _request_json(
            f"{ABUSEIPDB_ENDPOINT}?{query}",
            {"Key": api_key, "Accept": "application/json"},
        )
        if status == "rate_limited":
            return status_response("rate_limited", "AbuseIPDB rate limit reached", "AbuseIPDB")
        if status == "unauthorized":
            return status_response("unauthorized", "AbuseIPDB rejected the API key", "AbuseIPDB")
        if status != "ok" or not isinstance(payload, dict) or "data" not in payload:
            return status_response("unavailable", "external intel unavailable", "AbuseIPDB")

        score = int(payload["data"].get("abuseConfidenceScore", 0) or 0)
        if score >= ABUSEIPDB_MALICIOUS_SCORE:
            return status_response("malicious", f"AbuseIPDB confidence score {score}", "AbuseIPDB")
        if score >= ABUSEIPDB_SUSPICIOUS_SCORE:
            return status_response("suspicious", f"AbuseIPDB confidence score {score}", "AbuseIPDB")
        return status_response("clean", "AbuseIPDB did not flag the IP", "AbuseIPDB")

    result = _cached_lookup("abuseipdb", str(address), lookup)
    result["ip"] = str(address)
    return result


# Reputation of a link: only http(s) links with a public host are looked up, by domain only.
# mailto:, tel:, relative links and internal hosts never leave the machine.
def check_external_reputation(url: str) -> dict:
    host = web_host(url or "")
    if not host:
        return status_response("skipped", "not a web link", "external")
    return check_virustotal_domain(host)
