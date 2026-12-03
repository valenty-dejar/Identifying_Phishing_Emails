# Phishing Email Analyzer

A command-line tool for triaging suspicious `.eml` files. It checks each message for phishing indicators and writes a report for a SOC analyst: the indicators found and the message's links, domains, IPs and attachments. It does not give a verdict: the decision stays with the analyst.

## How it works

1. **Read.** `.eml` files are collected from the given files and folders (folders are searched recursively). A file larger than the size limit is not analyzed and is listed in the report as `not analyzed`.
2. **Parse.** The message is parsed with Python's `email` package. The tool extracts:
   - the headers: `From`, `Reply-To`, subject, date, SPF/DKIM/DMARC results and the IP of the sending server;
   - the text of `text/plain` and `text/html` parts, with text hidden by HTML styles kept apart;
   - links from the text, `<a>`, `<area>`, `<form action>`, frames and `<meta>` refresh. Relative links are completed with `<base href>`, links rewritten by Microsoft Safe Links or Proofpoint are restored to the original address, and the address inside a redirect (`google.com/url?q=...`) is extracted too;
   - forms, password fields and images;
   - attachment names and the real file type of each attachment, found from its first bytes. Attachments are read in memory only, never saved or opened.
3. **Check.** The checks listed below run on the headers, links, HTML, text and attachments.
4. **Report.** Each finding becomes an indicator, marked with the MITRE ATT&CK technique it matches and the check that found it. A message is `clean` only when no indicator is found.

Domains are compared by organization (`mail.bank.com` and `bank.com` are the same organization) using the Public Suffix List in `phishing_checker/data/public_suffix_list.dat`. The analysis needs no network access.

### Languages

Messages in five languages are taken into account: **English, Russian, Ukrainian, Hebrew and Arabic**.

- **Phrases.** Urgency phrases (`phishing_checker/data/urgency/`) and requests for money, data or a call (`phishing_checker/data/requests/`) are listed per language in `<language>.txt` files, and every message is checked against all lists. To check another language, add a `<language>.txt` file to these folders. The Hebrew and Arabic lists have not been reviewed by native speakers: extend or replace them with your own phrases.
- **Matching.** Words are compared whole, without case or diacritics (Hebrew niqqud, Arabic harakat, `ё` = `е`). Arabic-Indic digits equal Western digits (`٢٤` = `24`). A trailing `*` matches any ending (`заблокир*` matches `заблокирована`). Hebrew and Arabic prefixes written together with a word (`ו`, `ה`, `ال`, `و`…) are ignored, and invisible characters inside a word cannot hide it.
- **Encodings.** When a message part has no charset or a wrong one, the encoding is detected from its bytes (for example windows-1251, windows-1255 or windows-1256).
- **Brands.** Brands in the sender's display name are recognized in English, Russian and Hebrew, Israeli banks and services included (`phishing_checker/data/brands.txt`).
- **PDF report.** Hebrew and Arabic are written right to left with joined Arabic letters, and numbers inside them stay in place.

## Checks

| MITRE ATT&CK technique | What is checked and what goes into the report |
|---|---|
| T1684.002 Email Spoofing | SPF, DKIM and DMARC results in the topmost `Authentication-Results` header (`Received-SPF` for SPF); number of `From` headers; `From` missing, unparseable or with several addresses; `Reply-To` unparseable. Report: authentication results, `From` and `Reply-To` with their domains, sending server IP. |
| T1684.001 Impersonation | `From` and `Reply-To` from different organizations; a domain or a brand from `data/brands.txt` in the display name while the address is on another domain. Report: the domain or brand shown. |
| T1027.018 Invisible Unicode | Invisible characters in `From`. Report: `From` with these characters shown as escapes (`\u202E`). |
| T1583.001 Acquire Infrastructure: Domains | Link domains: lookalike of the sender domain (`paypa1.com`, punycode), Latin mixed with Cyrillic or Greek letters, sender domain or brand inside a foreign domain (`bank.com.evil.ru`). Report: the URL, punycode domains in both forms. |
| T1566.002 Spearphishing Link | Every link: raw or numeric IP, user name before the host, URL shortener, unusual or script scheme (`javascript:`, `data:`), malformed or too long URL, redirect to another site (the address inside is checked too), link text showing another domain, link to another domain than the sender's. Microsoft Safe Links and Proofpoint links are checked by their original address, relative links are completed with `<base href>`. Report: the URL; all links, link domains and IPs in links. |
| T1598 Phishing for Information | HTML forms and password fields. Report: the address the form sends data to. |
| T1027 Obfuscated Files or Information | Text hidden with `display:none`, `visibility:hidden`, `font-size:0`, `opacity:0` or the `hidden` attribute; message made mostly of images (fewer than 30 words of text). Report: the hidden text. |
| T1684 Social Engineering | Urgency phrases (`data/urgency/`) and requests for a payment, bank details, gift cards, a password or a phone call (`data/requests/`), in five languages. Report: the phrases found, per language. |
| T1566.001 Spearphishing Attachment | Attachment extensions: programs, scripts, shortcuts and macro files (`data/risky_extensions.txt`); archives, disk images and OneNote files (`data/suspicious_extensions.txt`). Report: the file name; all attachment names. |
| T1027.006 HTML Smuggling | HTML attachments (`.html`, `.htm`…). Report: the file name. |
| T1027.017 SVG Smuggling | SVG attachments. Report: the file name. |
| T1036.002 Right-to-Left Override | Text-direction override in an attachment name. Report: the name, override shown as an escape. |
| T1036.007 Double File Extension | A document extension before a program extension (`invoice.pdf.exe`). Report: the file name. |
| T1036 Masquerading | Hidden or trailing characters in an attachment name (`invoice.exe .`). Report: the name, invisible characters shown as escapes. |
| T1036.008 Masquerade File Type | Real file type from the first bytes of the attachment compared with the extension. Report: the file name and its real type. |
| No technique | Content not analyzed because a limit was exceeded. Report: each exceeded limit and the option that raises it. |

The phrase, brand, shortener and extension lists are plain-text files in `phishing_checker/data/` and can be edited without changing the code.

## Report

The report lists for each message its result, the indicators found (each with its ATT&CK technique, the check that found it and the URL, domain, IP or file name it refers to), and the artifacts: subject, `From` and `Reply-To` with their domains, sending server IP, SPF/DKIM/DMARC results, links, link domains, IP addresses in links and attachment names. A report for several files starts with a summary of all messages. The report is always written as a text file, and with `--pdf` also as a PDF. Everything taken from an email is made safe to read: URLs, domains and IPs are defanged (`hxxp://10[.]0[.]0[.]1/`), and invisible characters are shown as escapes (`\u202E`).

Example reports for the three sample messages (`sample.eml`, `sample_clean.eml` and the multilingual `sample_multilang.eml`) are in [`examples/example_report.txt`](examples/example_report.txt) and [`examples/example_report.pdf`](examples/example_report.pdf).

## Usage

Python 3.11 or newer is required; the tool was developed and tested with Python 3.15. Install it in a virtual environment, with the pinned dependencies from the lock file:

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install --require-hashes -r requirements.lock   # pinned dependencies
pip install --no-deps .                              # the phishing-check command
```

Run it on files or folders:

```bash
phishing-check sample.eml                  # one file
phishing-check ./emails                    # a folder
phishing-check ./emails --pdf              # text and PDF report
phishing-check ./emails --output report    # report.txt instead of a dated name
```

By default the report is named after the date and time of the run (`phishing_report_20261126-153000.txt`), so a new run never replaces an old report. An existing file is replaced only with `--force`. `phishing-check --help` lists every option, including the limits on files, file size, links and MIME parts.

The example reports were generated with:

```bash
phishing-check sample.eml sample_clean.eml sample_multilang.eml --pdf --output examples/example_report
```

To update the Public Suffix List, download it again from the official site; its version is on the `// VERSION:` line at the top of the file:

```bash
curl -o phishing_checker/data/public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
```

To run the tests:

```bash
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
python -m pytest -q
```

Tests never use the network. To change dependencies, edit `requirements.in` or `requirements-dev.in` and regenerate the lock files with the `pip-tools` command at the top of each file.
