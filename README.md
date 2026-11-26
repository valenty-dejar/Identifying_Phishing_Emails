# Phishing Email Analyzer

Local utility for triaging suspicious email messages in `.eml` format: it reports every phishing indicator it finds, grouped by severity, and the links, domains, IPs and attachments of each message. The decision is left to the analyst.

## Overview

This project helps review suspicious emails in a SOC-style workflow. It parses raw `.eml` messages, extracts sender, body, URL, and attachment details, and evaluates common phishing indicators.

The analyzer is intended for offline sample review rather than live mailbox monitoring.

## Checks performed

- SPF, DKIM, and DMARC results recorded by the receiving mail server in the `Authentication-Results` header (with `Received-SPF` as a fallback for SPF)
- `From` header integrity: duplicate `From` headers, unparseable or multi-address `From`, display names that show another domain
- `From` vs `Reply-To` organization mismatch, display-name addresses included (`PayPal <security@paypal.com>`)
- suspicious or malformed URLs: dangerous schemes, raw and numeric IPs (`http://3232235777/`), fake domains before `@`, lookalike and mixed-alphabet domains (punycode included), URL shorteners, and links that imitate the sender domain (`paypal.com.evil.ru`)
- HTML deception: link text that shows another domain than the link opens, forms, and password fields; links are taken from `<a>`, `<area>`, `<form action>`, frames and `<meta>` refresh redirects
- urgency and pressure phrases in the message body
- risky attachments, including names disguised with trailing dots/spaces, invisible characters or text-direction overrides
- domain reputation of links (VirusTotal) and IP reputation of the sending server (AbuseIPDB)

Domains are compared by organization (`mail.paypal.com` and `www.paypal.com` both belong to `paypal.com`; `bank.co.uk` is one organization) using the Public Suffix List bundled with `tldextract`. No list is downloaded at runtime.

### Authentication results

Only the topmost `Authentication-Results` header is trusted: it is added by the last server that received the message. Headers further down could have been written by the sender.

| Result | Severity |
|---|---|
| `pass` | no indicator |
| `fail` | hard |
| `softfail`, `permerror` | medium |
| `none`, `neutral`, `temperror`, header missing | soft |

A message with no authentication headers at all (common for saved samples) gets a single soft indicator, `No SPF/DKIM/DMARC results in headers`.

### URL indicators

| Case | Severity |
|---|---|
| `javascript:`, `data:`, `vbscript:`, `file:` scheme | hard |
| raw IPv4 or IPv6 host | hard |
| IPv4 in a numeric, hex or octal notation that browsers accept (`3232235777`, `0x7f.1`, `0300.0250.1.1`) | hard |
| a domain before `@` that is not the destination (`https://paypal.com@evil.ru/`) | hard |
| lookalike of the sender domain (`paypa1.com`, punycode `xn--pple-43d.com` for `apple.com`) | hard |
| sender domain embedded in a foreign host (`paypal.com.evil.ru`) | hard |
| password field in the HTML | hard |
| URL shortener, unusual scheme, URL without a host, user name before the host | medium |
| domain mixing Latin with Cyrillic or Greek letters (`pаypal.com` with a Cyrillic `а`) | medium |
| link text shows another domain than the link opens (`<a href="https://evil.ru">https://bank.com</a>`) | medium |
| HTML form in the message | medium |
| sender brand on a foreign domain (`paypal-secure-login.ru`) | medium |
| any other domain than the sender's | soft |
| `mailto:`, `tel:`, relative links | ignored |

Punycode domains are compared in their readable form. Link-text mismatches are medium, not hard, because newsletter click tracking also sends links through another domain.

### Sender and attachment indicators

| Case | Severity |
|---|---|
| more than one `From` header | hard |
| `From` missing, unparseable, or with several addresses | medium |
| `From` display name shows another domain (`"security@paypal.com" <x@evil.ru>`) | medium |
| `Reply-To` unparseable | soft |
| risky extension after normalization (`invoice.exe .`, `invoice.EXE::$DATA`, fullwidth `ｅｘｅ`) | hard |
| text-direction override in an attachment name (`photo\u202egnp.js` shown as `photosj.png`) | hard |
| hidden or trailing characters in an attachment name | medium |

### External checks and privacy

External lookups are designed so that the content of an email never leaves the machine:

| Service | What is sent | What is never sent |
|---|---|---|
| VirusTotal | organizational domain of an `http(s)` link (`GET /domains/evil.example`) | URLs, paths, query strings, tokens; nothing is submitted for scanning, so VirusTotal never visits the link |
| AbuseIPDB | public IP of the server that delivered the message (topmost `Received` header) | private, loopback, link-local and documentation IPs |

- Internal names without a public suffix (`intranet.corp`, `host.local`) are never sent anywhere.
- `mailto:`, `tel:` and relative links never reach external services.
- Each domain and IP is looked up once per run. After a rate-limit (429) or rejected-key response, the service is not called again in that run.
- HTTP redirects from the APIs are refused, so API keys cannot be forwarded to another host.
- VirusTotal verdicts: 2+ engines flag the domain → hard; 1 engine or any "suspicious" verdict → medium; no report → soft.
- No DNS queries are made: neither the sender domain nor link domains are ever resolved, so the owner of a domain cannot learn that a message is being analyzed.
- `--offline` disables all external services.

Domain reputation cannot catch a phishing page hosted on a reputable domain (shared documents on large cloud platforms, compromised legitimate sites); the local URL checks cover only part of that gap.

### Report safety

Everything in a report that comes from an email (URLs, domains, file names, header values, the date) is made safe to read:

- **Defanged indicators**: URLs, domains and IPs are not clickable in viewers that auto-link them: `http://10.0.0.1/login` → `hxxp://10[.]0[.]0[.]1/login`.
- **Escaped control characters**: newlines cannot add fake report lines and terminal escape sequences are not executed: a newline is shown as `\n`, ESC as `\x1b`.
- **Invisible characters made visible**: text-direction overrides and zero-width characters are shown as escapes (`\u202e`, `\u200b`). Backslashes from the email are doubled (`\\`), so a literal `\u202e` typed in a message cannot imitate an escape.
- **Truncated long values**: a value longer than 300 characters is cut with a marker: `data[:]text/html;base64,PHNj… [+48210 chars]`. Analysis always uses the full value.
- **Internationalized domains** are followed by their punycode form, so lookalike letters stand out: `аpple[.]com (xn--pple-43d[.]com)`.

`result["signals"]` keeps the raw, unmodified indicators and notes for programmatic use, each with its `level` (`hard`, `medium`, `soft` or `note`). Code that prints them on its own must sanitize them itself, for example with `phishing_checker.report.sanitize()`.

## Report model

The analyzer gives no verdict. For each message it reports:

- **Result**: `indicators found (N hard, N medium, N soft)`, `clean - no indicators found`, or `not analyzed`.
- **Indicators**, grouped by severity:
  - `hard` — strong phishing or spoofing evidence
  - `medium` — suspicious indicators
  - `soft` — weak indicators
- **Notes** about the analysis itself, not the message: missing API keys, VirusTotal and AbuseIPDB quotas, the external check time limit. Notes never make a message unclean.
- **Artifacts**, always listed: subject, `From` and `Reply-To` with their domains, the sending server IP, SPF/DKIM/DMARC results, every link, the link domains, IP addresses in links, and attachment names. All values are defanged and sanitized.

A message is `clean` only when no indicator of any level was found. A batch report starts with the number of messages with indicators, clean and not analyzed, and lists the files in each group.

## Features

- analyze a single `.eml` file
- analyze multiple files in one run
- analyze directories recursively
- save a plain-text report to disk
- list the indicators found per message by severity, plus its links, domains, IPs and attachments

## Project structure

```text
.
├── pyproject.toml
├── requirements.in
├── requirements.lock
├── requirements-dev.in
├── requirements-dev.lock
├── README.md
├── sample.eml
├── sample_clean.eml
├── phishing_checker/
│   ├── data/
│   │   ├── urgency_keywords.txt
│   │   ├── short_url_hosts.txt
│   │   ├── risky_extensions.txt
│   │   └── suspicious_extensions.txt
│   ├── __main__.py
│   ├── auth_checks.py
│   ├── cli.py
│   ├── config.py
│   ├── content_checks.py
│   ├── defang.py
│   ├── domain_utils.py
│   ├── limits.py
│   ├── parser.py
│   ├── reputation.py
│   ├── report.py
│   ├── analysis.py
│   └── url_checks.py
├── tests/
│   ├── conftest.py
│   ├── test_limits.py
│   ├── test_phishing_checker.py
│   └── test_security.py
```

The report is written to `phishing_report.txt` by default (ignored by git).

## Installation

Requires Python 3.11 or newer.

Dependencies are pinned to exact versions with hashes. Install them first, then the analyzer itself:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements.lock   # pinned dependencies
pip install --no-deps .                              # installs the phishing-check command
```

`--no-deps` keeps pip from fetching unpinned dependency versions: they are already installed from the lock file.

For development (tests, editable install):

```bash
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
```

To change dependencies, edit `requirements.in` / `requirements-dev.in` and regenerate the lock files with `pip-tools` (the command is at the top of each `.in` file). Lock files are resolved for the Python version they were generated with; regenerate them after switching Python versions.

### API keys

External reputation checks are optional and read keys from environment variables only:

```bash
export VT_API_KEY=...          # VirusTotal domain reputation
export ABUSEIPDB_API_KEY=...   # AbuseIPDB sending-server IP reputation
```

Without keys the analyzer runs local checks and adds the note `External intel unavailable`.

## Usage

Analyze one file:

```bash
phishing-check sample.eml
```

Analyze multiple files or directories:

```bash
phishing-check ./emails ./more_emails
```

Write output to a custom file:

```bash
phishing-check sample.eml --output phishing_report.txt
```

Local checks only, with no external services:

```bash
phishing-check ./emails --offline
```

Check every link domain in VirusTotal, waiting between requests (free API key: 4 requests per minute):

```bash
phishing-check ./emails --vt-wait
```

`python3 -m phishing_checker` works the same way as `phishing-check`. Run `phishing-check --help` for all options.

## Limits

Limits keep one crafted message (or a huge folder) from stalling the analyzer. Everything below a limit is analyzed in full; anything above it is reported, both in the terminal and in the report, with the limit name, the measured value and the flag that raises it.

| Limit | Default | When exceeded | Flag |
|---|---|---|---|
| Files per run | 20 | only the first 20 files are analyzed; the rest are listed in the report | `--max-files` |
| File size | 50 MB | the file is not read; result `not analyzed` | `--max-size` |
| Text per text/plain or text/html part | 5 MB | only the beginning of the part is analyzed | `--max-text-part-size` |
| Links per message | 1000 | only the first 1000 are checked | `--max-urls` |
| Length of one link | 2048 characters | the link is not parsed | `--max-url-length` |
| MIME parts per message | 500 | parts after the 500th are not analyzed | `--max-mime-parts` |
| VirusTotal domains per message | 10 | the remaining domains are not looked up | `--max-vt-domains` |
| Time for external lookups per message | 30 s | the remaining lookups are skipped | `--max-external-seconds` |
| VirusTotal requests per run | 4 | the remaining domains are not looked up | `--vt-max-requests`, or `--vt-wait` |

- Exceeding a content limit (text part size, links, link length, MIME parts) adds a medium indicator, so a partially analyzed message is never reported as `clean`.
- VirusTotal limits add a note: they reflect the API quota, not the message.
- Without `--vt-wait`, the most suspicious domains are looked up first (links that already raised a local indicator); the sender's own domain is skipped when the message passed DMARC. Cached domains do not count against the budget.
- With `--vt-wait`, every domain is looked up and requests are spaced to `--vt-rpm` (default 4 per minute); the expected waiting time is printed before the analysis starts.
- A file that cannot be parsed is reported as `error (not analyzed)` with the reason; the other files are still analyzed.

Example terminal output:

```text
Warning: Files per run: 22 found, limit 20 - only the first 20 files were analyzed (raise with --max-files)
  2 file(s) were not analyzed; see the report for the list.
Warning: limits exceeded in 2 of 20 file(s):
  - big.eml: File size: 60.0 MB found, limit 50.0 MB - the file was not analyzed (raise with --max-size)
  - links.eml: Links: 1500 found, limit 1000 - only the first 1000 were checked (raise with --max-urls)
```

## Example output

```text
File: sample.eml
Received at: 2026-11-16T10:25:00+00:00
Result: indicators found (4 hard, 1 medium, 1 soft)

Indicators:
Hard:
- SPF failed
- DMARC failed
- From and Reply-To domains do not match
- URL points to a raw IP address: hxxp://10[.]0[.]0[.]1/login
Medium:
- Urgency keywords found: urgent, immediately, locked
Soft:
- DKIM result: none

Artifacts:
Subject: Urgent action required
From: PayPal Security <security@paypal[.]com> (domain paypal[.]com)
Reply-To: paypa1-security@outlook[.]com (domain outlook[.]com)
Sending server IP: 203[.]0[.]113[.]45
Authentication: SPF fail, DKIM none, DMARC fail
Links (1):
- hxxp://10[.]0[.]0[.]1/login
Link domains: none
IP addresses in links (1):
- 10[.]0[.]0[.]1
Attachments: none
```

`sample_clean.eml` is a legitimate newsletter: no indicators are found, so the report says `Result: clean - no indicators found` and still lists its links and domains.

## Limitations

- This does not monitor live mailboxes or real-time traffic.
- It is designed for local email sample analysis and forensic triage.
- SPF/DKIM/DMARC are not re-verified cryptographically; the analyzer relies on the verdicts the receiving server wrote into `Authentication-Results`.
- External reputation checks require network access and valid API keys.
- Detection is heuristic and intended for triage, not final incident classification.

## Testing

```bash
python3 -m pytest -q
```

Tests never use the network: `tests/conftest.py` blocks sockets and name resolution and removes API keys from the environment, so any test that tries to reach an external service fails immediately.
