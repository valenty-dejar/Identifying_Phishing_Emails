<<<<<<< HEAD
# Identifying_Phishing_Emails
=======
# Phishing Email Analyzer

Local utility for triaging suspicious email messages in `.eml` format and classifying them by phishing risk using severity-based checks.

## Overview

This project helps review suspicious emails in a SOC-style workflow. It parses raw `.eml` messages, extracts sender, body, URL, and attachment details, and evaluates common phishing indicators.

The analyzer is intended for offline sample review rather than live mailbox monitoring.

## Checks performed

- SPF, DKIM, and DMARC validation
- `From` vs `Reply-To` domain mismatch
- suspicious or malformed URLs
- urgency and pressure phrases in the message body
- risky attachments and malicious file types
- external reputation checks for URLs that appear otherwise normal

## Verdict model

Signals are grouped by severity:

- `hard` — strong phishing or spoofing evidence
- `medium` — suspicious indicators
- `soft` — weak or informational signals

Final verdict:

- `phishing` if any `hard` signal is present
- `suspicious` if no hard signals remain but at least one `medium` signal exists
- `clean` otherwise

## Features

- analyze a single `.eml` file
- analyze multiple files in one run
- analyze directories recursively
- save a plain-text report to disk
- output a readable severity summary per message

## Project structure

```text
.
├── main.py
├── requirements.txt
├── README.md
├── sample.eml
├── data/
│   ├── urgency_keywords.txt
│   ├── short_url_hosts.txt
│   └── risky_extensions.txt
├── phishing_checker/
│   ├── config.py
│   ├── content_checks.py
│   ├── dependencies.py
│   ├── dns_checks.py
│   ├── parser.py
│   ├── reputation.py
│   ├── report.py
│   ├── scoring.py
│   └── url_checks.py
├── tests/
│   └── test_phishing_checker.py
└── phishing_report.txt
```

## Installation

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

Analyze one file:

```bash
python3 main.py sample.eml
```

Analyze multiple files or directories:

```bash
python3 main.py ./emails ./more_emails
```

Write output to a custom file:

```bash
python3 main.py sample.eml --output phishing_report.txt
```

## Example output

```text
File: sample.eml
Received at: 2026-11-16T10:25:00+00:00
Verdict: phishing
Risk level: High

Severity summary:
Hard signals:
- SPF failed
- From and Reply-To domains do not match
- Suspicious URL detected: http://10.0.0.1/login

Medium signals:
- Urgency keywords found: urgent, action required

Findings:
- SPF failed
- From and Reply-To domains do not match
- Suspicious URL detected: http://10.0.0.1/login
- Urgency keywords found: urgent, action required
```

## Limitations

- This does not monitor live mailboxes or real-time traffic.
- It is designed for local email sample analysis and forensic triage.
- External reputation checks require network access and valid API keys.
- Detection is heuristic and intended for triage, not final incident classification.

## Testing

```bash
python3 -m pytest -q
```
>>>>>>> e23675b (Initial commit)
