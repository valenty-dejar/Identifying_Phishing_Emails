# Phishing Email Analyzer

A command-line tool for triaging suspicious `.eml` files. It checks each message for phishing indicators and writes a plain-text report that lists every indicator found by severity, plus the message's links, domains, IPs and attachments. It does not give a verdict: the decision stays with the analyst.

## How it works

1. **Read.** `.eml` files are collected from the given files and folders (folders are searched recursively). A file larger than the size limit is skipped and listed as `not analyzed`.
2. **Parse.** The message is parsed with Python's `email` package. The tool extracts the headers, the text of `text/plain` and `text/html` parts, links (from text, `<a>`, `<area>`, `<form action>`, frames and `<meta>` refresh), forms, password fields and attachment names. Attachments are never opened or saved.
3. **Check.** Local checks run on the headers, links, HTML and attachments (see [Checks](#checks)). With API keys set, link domains are looked up in VirusTotal and the sending server IP in AbuseIPDB.
4. **Report.** Each finding becomes an indicator: `hard`, `medium` or `soft`. A message is `clean` only when no indicator of any level is found.

Domains are compared by organization (`mail.bank.com` and `bank.com` are the same) using the Public Suffix List bundled with `tldextract`.

**What leaves the machine.** No DNS lookups are made. Without API keys, or with `--offline`, nothing is sent anywhere. With keys:

- VirusTotal receives only organizational domains of web links (`evil.example`, never the full URL), at most 10 per message and, without `--vt-wait`, 4 per run, most suspicious first. Links that already raised a hard indicator are not sent, nor is the sender's own domain when the message passed DMARC.
- AbuseIPDB receives the public IP of the server that delivered the message.
- Internal names (`host.local`, `intranet.corp`) and private IPs are never sent.

## Checks

| Area | Check | Level |
|---|---|---|
| Authentication | SPF, DKIM or DMARC `fail` in the topmost `Authentication-Results` header (`Received-SPF` as a fallback for SPF) | hard |
| | `softfail` or `permerror` | medium |
| | `none`, `neutral`, `temperror`, or no result for a method | soft |
| | No SPF/DKIM/DMARC results at all | soft |
| Sender | More than one `From` header | hard |
| | `From` and `Reply-To` belong to different organizations | hard |
| | `From` missing, unparseable, or with several addresses | medium |
| | `From` display name shows another domain (`"security@bank.com" <x@evil.ru>`) | medium |
| | `Reply-To` unparseable | soft |
| Links | `javascript:`, `data:`, `vbscript:` or `file:` scheme | hard |
| | Raw IP address, including numeric, hex or octal forms (`http://3232235777/`) | hard |
| | Fake domain before `@` (`https://bank.com@evil.ru/`) | hard |
| | Lookalike of the sender domain (`paypa1.com`, punycode `xn--pple-43d.com`) | hard |
| | Sender domain inside a foreign host (`bank.com.evil.ru`) | hard |
| | URL shortener, unusual scheme, user name before the host, malformed or too long URL | medium |
| | Domain mixing Latin with Cyrillic or Greek letters (`pаypal.com`) | medium |
| | Sender brand on a foreign domain (`bank-secure-login.ru`) | medium |
| | Link to another domain than the sender's | soft |
| HTML | Password field | hard |
| | Form in the message | medium |
| | Link text shows another domain than the link opens | medium |
| Content | Urgency phrases (`urgent`, `verify now`, `suspended`…) | medium |
| Attachments | Executable, script, shortcut or macro file (`.exe`, `.js`, `.lnk`, `.docm`…) | hard |
| | Text-direction override in the name (`photo‮gnp.js` shown as `photosj.png`) | hard |
| | Archive, disk image, web page or OneNote file (`.zip`, `.iso`, `.html`, `.svg`, `.one`…) | medium |
| | Hidden or trailing characters in the name (`invoice.exe .`) | medium |
| Reputation | VirusTotal: 2+ engines flag the domain | hard |
| | VirusTotal: 1 engine or a "suspicious" verdict | medium |
| | VirusTotal: no report for the domain | soft |
| | AbuseIPDB confidence score 80+ / 50+ for the sending IP | hard / medium |
| Analysis | Part of the message was not analyzed because a limit was exceeded | medium |

The keyword, shortener and extension lists are plain-text files in `phishing_checker/data/`.

## Report

For each message the report contains:

- **Result**: `indicators found (N hard, N medium, N soft)`, `clean - no indicators found`, or `not analyzed`.
- **Indicators** grouped by level, each with the URL, domain, IP or file name it refers to.
- **Notes** about the analysis, not the message: missing API keys, API quotas, the time limit for external checks. Notes never make a message unclean.
- **Artifacts**, always listed: subject, `From` and `Reply-To` with their domains, sending server IP, SPF/DKIM/DMARC results, all links, link domains, IP addresses in links, and attachment names.
- **Exceeded limits**, with the flag that raises each one.

A report for several files starts with the number of messages with indicators, clean and not analyzed, and lists the files in each group.

Everything taken from an email is made safe to read: URLs, domains and IPs are defanged (`hxxp://10[.]0[.]0[.]1/`), control and invisible characters are shown as escapes (`\n`, `‮`), long values are cut at 300 characters, and punycode domains are shown in both forms (`аpple[.]com (xn--pple-43d[.]com)`).

Example (`sample.eml`):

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

## Quick start

Requires Python 3.11+.

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements.lock   # pinned dependencies
pip install --no-deps .                              # the phishing-check command

phishing-check sample.eml                  # one file
phishing-check ./emails --offline          # a folder, local checks only
phishing-check ./emails --output report.txt
```

The report goes to `phishing_report.txt` by default. Optional API keys: `export VT_API_KEY=...` and `export ABUSEIPDB_API_KEY=...`. The free VirusTotal key allows 4 requests per minute: by default only the 4 most suspicious domains per run are looked up, and `--vt-wait` checks all of them, pausing between requests. `phishing-check --help` lists every option, including the limits on files, file size, links and MIME parts.

## Development

```bash
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
python -m pytest -q
```

Tests never use the network. To change dependencies, edit `requirements.in` or `requirements-dev.in` and regenerate the lock files with the `pip-tools` command at the top of each file.
