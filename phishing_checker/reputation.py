import json
import os
import socket
from urllib import error, request
from urllib.parse import urlparse

def status_response(status: str, score: int = 0, reason: str = "external intel unavailable", source: str = "external"):
    return {
        "status": status,
        "score": score,
        "reason": reason,
        "source": source,
    }

# Resolve a hostname to an IP so we can evaluate the sending host against AbuseIPDB.
def resolve_ip_for_domain(domain: str):
    # Returns the first resolved IP for a domain if available.
    if not domain:
        return None
    try:
        return socket.gethostbyname(domain)
    except Exception:
        return None

# Make sure at least one API key is configured before performing external network calls.
def _has_any_api_key() -> bool:
    return bool(os.getenv("VT_API_KEY") or os.getenv("ABUSEIPDB_API_KEY"))


# Generic request helper for outbound JSON APIs.
def _request_json(url: str, headers=None, payload=None, method="GET"):
    if headers is None:
        headers = {}

    # Convert the payload to JSON bytes when a POST request is used.
    data = None
    if payload is not None:
        data = json.dumps(payload).encode("utf-8")

    req = request.Request(url, data=data, headers=headers, method=method)
    try:
        with request.urlopen(req, timeout=5) as resp:
            body = resp.read()
            return json.loads(body.decode("utf-8", errors="replace"))
    except error.HTTPError as exc:
        if exc.code == 429:
            return {"error": "rate_limited", "message": "API rate limit reached"}
        if exc.code in {401, 403}:
            return {"error": "unauthorized", "message": "Invalid or missing API key"}
        return {"error": "http_error", "message": f"HTTP {exc.code}"}
    except (error.URLError, ValueError, TimeoutError):
        return {"error": "unavailable", "message": "endpoint unavailable or timed out"}


# Check AbuseIPDB for the resolved IP address of the sender's domain.
def check_abuseipdb(ip: str):
    api_key = os.getenv("ABUSEIPDB_API_KEY")
    if not api_key or not ip:
        return status_response("unavailable", 0, "external intel unavailable", "AbuseIPDB")

    url = f"https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=30"
    headers = {
        "Key": api_key,
        "Accept": "application/json",
    }
    payload = _request_json(url, headers=headers)

    # Translate known external errors into status values the scorer can understand.
    if not payload or "data" not in payload:
        if isinstance(payload, dict) and payload.get("error") == "rate_limited":
            return status_response("rate_limited", 0, "AbuseIPDB rate limit reached", "AbuseIPDB")
        if isinstance(payload, dict) and payload.get("error") == "unauthorized":
            return status_response("unauthorized", 0, "AbuseIPDB API key is invalid or missing", "AbuseIPDB")
        return status_response("unavailable", 0, "external intel unavailable", "AbuseIPDB")

    score = payload["data"].get("abuseConfidenceScore", 0)
    if score >= 80:
        return status_response("malicious", 20, "AbuseIPDB flagged IP as malicious", "AbuseIPDB")
    if score >= 50:
        return status_response("suspicious", 10, "AbuseIPDB flagged IP as suspicious", "AbuseIPDB")
    return status_response("clean", 0, "AbuseIPDB did not flag the IP", "AbuseIPDB")


# Check VirusTotal for the suspicious URL itself.
def check_virustotal_url(url: str):
    api_key = os.getenv("VT_API_KEY")
    if not api_key or not url:
        return status_response("unavailable", 0, "external intel unavailable", "VirusTotal")

    vt_url = "https://www.virustotal.com/api/v3/urls"
    payload = {"url": url}
    headers = {
        "x-apikey": api_key,
        "accept": "application/json",
        "content-type": "application/json",
    }
    response = _request_json(vt_url, headers=headers, payload=payload, method="POST")

    # First stage: submit the URL to VirusTotal.
    if not response or "data" not in response:
        if isinstance(response, dict) and response.get("error") == "rate_limited":
            return status_response("rate_limited", 0, "VirusTotal rate limit reached", "VirusTotal")
        if isinstance(response, dict) and response.get("error") == "unauthorized":
            return status_response("unauthorized", 0, "VirusTotal API key is invalid or missing", "VirusTotal")
        return status_response("unavailable", 0, "external intel unavailable", "VirusTotal")

    result_id = response.get("data", {}).get("id")
    if not result_id:
        return status_response("unavailable", 0, "external intel unavailable", "VirusTotal")

    # Second stage: fetch the report for the submitted URL.
    analysis_url = f"https://www.virustotal.com/api/v3/analyses/{result_id}"
    analysis = _request_json(analysis_url, headers=headers)
    if not analysis or "data" not in analysis:
        if isinstance(analysis, dict) and analysis.get("error") == "rate_limited":
            return status_response("rate_limited", 0, "VirusTotal rate limit reached", "VirusTotal")
        if isinstance(analysis, dict) and analysis.get("error") == "unauthorized":
            return status_response("unauthorized", 0, "VirusTotal API key is invalid or missing", "VirusTotal")
        return status_response("unavailable", 0, "external intel unavailable", "VirusTotal")

    attributes = analysis.get("data", {}).get("attributes", {})
    stats = attributes.get("stats", {})
    malicious = stats.get("malicious", 0)
    suspicious = stats.get("suspicious", 0)

    if malicious > 0:
        return status_response("malicious", 20, "VirusTotal flagged the URL as malicious", "VirusTotal")
    if suspicious > 0:
        return status_response("suspicious", 10, "VirusTotal flagged the URL as suspicious", "VirusTotal")
    return status_response("clean", 0, "VirusTotal did not flag the URL", "VirusTotal")


# Wrapper that combines both services and resolves the final risk verdict.
def check_external_reputation(url: str):
    if not url:
        return status_response("unavailable", 0, "external intel unavailable", "external")

    if not _has_any_api_key():
        return status_response("unavailable", 0, "external intel unavailable", "external")

    parsed = urlparse(url)
    domain = parsed.netloc or parsed.path
    ip = resolve_ip_for_domain(domain.split(":")[0])

    # Default values are conservative when an external check is unavailable or fails.
    abuse_result = status_response("unavailable", 0, "external intel unavailable", "AbuseIPDB")
    vt_result = status_response("unavailable", 0, "external intel unavailable", "VirusTotal")

    if ip:
        abuse_result = check_abuseipdb(ip)
    if os.getenv("VT_API_KEY"):
        vt_result = check_virustotal_url(url)

    # Highest severity wins if one service flags the URL or IP as malicious.
    if abuse_result["status"] == "malicious" or vt_result["status"] == "malicious":
        return status_response("malicious", 20, "external intel flagged malicious", "external")
    if abuse_result["status"] == "suspicious" or vt_result["status"] == "suspicious":
        return status_response("suspicious", 10, "external intel flagged suspicious", "external")

    # If both sources are unavailable, rate-limited, or unauthorized, we do not block analysis.
    if abuse_result["status"] in {"rate_limited", "unauthorized", "unavailable"} and vt_result["status"] in {"rate_limited", "unauthorized", "unavailable"}:
        return status_response("unavailable", 0, "external intel unavailable", "external")

    return status_response("clean", 0, "external intel did not flag the URL", "external")
