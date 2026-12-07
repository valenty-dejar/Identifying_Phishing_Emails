# Phishing Email Analyzer

A command-line tool for triaging suspicious `.eml` files. It checks a message for known phishing indicators, collects the artifacts from it and writes a report for a SOC analyst as a text file and a PDF. Several messages can be checked in one run. Phrase and brand checks work in five languages: English, Russian, Ukrainian, Hebrew and Arabic.

## How it works

1. **Read.** `.eml` files are collected from the given files and folders (folders are searched recursively). A file larger than the size limit is not analyzed.
2. **Parse.** The message is parsed with Python's `email` package into headers, text, HTML, links and attachments. Text hidden by HTML styles is kept apart, links rewritten by Safe Links or Proofpoint are restored, and the address inside a redirect is extracted. The real type of each attachment is found from its first bytes; attachments are read in memory only, never saved or opened.
3. **Check.** The checks from the table below run on the parsed message. Domains are compared by organization (`mail.bank.com` and `bank.com` are one organization) using a local copy of the Public Suffix List. No network access is used.
4. **Report.** Each finding becomes an indicator marked with its MITRE ATT&CK technique. A message is `clean` only when no indicator is found.

## Report

For each message the report shows the result, the indicators with their ATT&CK techniques, and the artifacts: subject, `From` and `Reply-To` with their domains, sending server IP, SPF/DKIM/DMARC results, links, link domains, IPs in links and attachment names. A report for several files starts with a summary of all messages. URLs, domains and IPs are defanged (`hxxp://10[.]0[.]0[.]1/`), and invisible characters are shown as escapes (`\u202E`). In the PDF, Hebrew and Arabic are written right to left.

Examples for the three sample messages: [`examples/example_report.txt`](examples/example_report.txt) and [`examples/example_report.pdf`](examples/example_report.pdf).

## Checks

| What is checked | What goes into the report | MITRE ATT&CK technique |
|---|---|---|
| SPF result in the topmost `Authentication-Results` header (`Received-SPF` when it is missing) | The result; all results under `Authentication` in the artifacts | T1684.002 Email Spoofing |
| DKIM result | The result | T1684.002 Email Spoofing |
| DMARC result | The result | T1684.002 Email Spoofing |
| No SPF, DKIM or DMARC results in the headers | Indicator | ~ no exact technique, may be part of T1684.002 Email Spoofing |
| More than one `From` header | Indicator | T1684.002 Email Spoofing |
| `From` missing, unparseable or with several addresses | The `From` header as written | T1684.002 Email Spoofing |
| `Reply-To` unparseable | The `Reply-To` header as written | T1684.002 Email Spoofing |
| `From` and `Reply-To` from different organizations | Indicator; both addresses with their domains in the artifacts | ~ no exact technique, may be part of T1684.001 Impersonation |
| Domain in the display name differs from the address (`"security@bank.com" <x@evil.ru>`) | The domain shown | T1684.001 Impersonation |
| Brand from `data/brands.txt` in the display name, address on another domain (`"PayPal Security" <x@gmail.com>`) | The brand and the real domain | T1684.001 Impersonation |
| Invisible characters in `From` | Indicator; `From` in the artifacts with these characters shown as escapes (`\u202E`) | T1027.018 Invisible Unicode |
| Link domain looks like the sender domain (`paypa1.com`, punycode `xn--pple-43d.com`) | The URL; punycode domains in both forms | T1583.001 Acquire Infrastructure: Domains |
| Link domain mixes Latin with Cyrillic or Greek letters (`pаypal.com`) | The URL | T1583.001 Acquire Infrastructure: Domains |
| Sender domain inside a foreign domain (`bank.com.evil.ru`) | The URL | T1583.001 Acquire Infrastructure: Domains |
| Sender brand in a foreign domain (`bank-secure-login.ru`) | The URL | T1583.001 Acquire Infrastructure: Domains |
| Raw IP address in a link, including numeric, hex and octal forms (`http://3232235777/`) | The URL and the IP address | T1566.002 Spearphishing Link |
| User name or fake domain before `@` (`https://bank.com@evil.ru/`) | The URL | T1566.002 Spearphishing Link |
| URL shortener from `data/short_url_hosts.txt` | The URL | T1566.002 Spearphishing Link |
| Script or unusual scheme (`javascript:`, `data:`, `vbscript:`, `file:`, `ftp:`) | The URL | T1566.002 Spearphishing Link |
| Malformed URL | The URL | T1566.002 Spearphishing Link |
| URL too long to analyze | The URL | ~ no exact technique, may be part of T1566.002 Spearphishing Link |
| Redirect to another site (`google.com/url?q=https://evil.ru/`) | The address it leads to, also added to the links | T1566.002 Spearphishing Link |
| Link text shows another domain than the link opens | The URL the link opens | T1566.002 Spearphishing Link |
| Link to another domain than the sender's | The URL; all links, link domains and IPs in links in the artifacts | ~ no exact technique, may be part of T1566.002 Spearphishing Link |
| Password field in an HTML form | Indicator | T1598 Phishing for Information |
| HTML form | The address the form sends data to | T1598 Phishing for Information |
| Text hidden with `display:none`, `visibility:hidden`, `font-size:0`, `opacity:0` or the `hidden` attribute | The hidden text | ~ no exact technique, may be part of T1027 Obfuscated Files or Information |
| Message made mostly of images (fewer than 30 words of text) | Indicator | ~ no exact technique, may be part of T1027 Obfuscated Files or Information |
| Urgency phrases from `data/urgency/` in five languages | The phrases found, per language | T1684 Social Engineering |
| Requests for a payment, bank details, gift cards, a password or a phone call from `data/requests/` in five languages | The phrases found, per language | T1684 Social Engineering |
| Program, script, shortcut or macro file (`data/risky_extensions.txt`: `.exe`, `.js`, `.lnk`, `.docm`…) | The file name; all attachment names in the artifacts | T1566.001 Spearphishing Attachment |
| Archive, disk image or OneNote file (`.zip`, `.iso`, `.one`…) | The file name | T1566.001 Spearphishing Attachment |
| HTML attachment (`.html`, `.htm`…) | The file name | ~ no exact technique, may be part of T1027.006 HTML Smuggling |
| SVG attachment | The file name | ~ no exact technique, may be part of T1027.017 SVG Smuggling |
| Text-direction override in an attachment name (`photo\u202Egnp.js` shown as `photosj.png`) | The name, override shown as an escape | T1036.002 Right-to-Left Override |
| Document extension before a program extension (`invoice.pdf.exe`) | The file name | T1036.007 Double File Extension |
| Hidden or trailing characters in an attachment name (`invoice.exe .`) | The name, invisible characters shown as escapes | T1036 Masquerading |
| Extension does not match the real file type found from the first bytes | The file name and its real type | T1036.008 Masquerade File Type |
| Part of the message not analyzed because a limit was exceeded | The exceeded limit and the option that raises it | No technique |

`~ no exact technique, may be part of …` marks a check whose finding can be a sign of the technique but is not the technique itself.

## Installation and usage

Python 3.11 or newer is required. Install it in a virtual environment, with the pinned dependencies from the lock file:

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

### Phrase and brand lists

The lists the checks use are plain-text files in `phishing_checker/data/`. They can be edited, and new languages added, without changing the code:

| File | Contents |
|---|---|
| `urgency/<language>.txt` | Urgency and pressure phrases |
| `requests/<language>.txt` | Requests for money, bank details, a password or a phone call |
| `brands.txt` | Brands in English, Russian and Hebrew with the domains they send from (`Brand name: domain domain ...`) |
| `short_url_hosts.txt` | URL shorteners |
| `risky_extensions.txt`, `suspicious_extensions.txt` | Attachment extensions that run code or are often used in phishing |

There are phrase lists for English (`en`), Russian (`ru`), Ukrainian (`uk`), Hebrew (`he`) and Arabic (`ar`); every message is checked against all of them. To check another language, add a `<language>.txt` file to `urgency/` and `requests/`. The Hebrew and Arabic lists have not been reviewed by native speakers: extend or replace them with your own phrases.

Rules for the phrase files:

- one phrase per line, lines starting with `#` are comments;
- words are compared whole, without case or diacritics (Hebrew niqqud, Arabic harakat, `ё` = `е`), and Arabic-Indic digits equal Western digits;
- a trailing `*` matches any ending (`заблокир*` matches `заблокирована`);
- Hebrew and Arabic prefixes written together with a word (`ו`, `ה`, `ال`, `و`…) are matched automatically.

When a message part has no charset or a wrong one, its encoding is detected from the bytes (for example windows-1251, windows-1255 or windows-1256).

### Public Suffix List

To update the list, download it again from the official site; its version is on the `// VERSION:` line at the top of the file:

```bash
curl -o phishing_checker/data/public_suffix_list.dat https://publicsuffix.org/list/public_suffix_list.dat
```

### Tests


```bash
pip install --require-hashes -r requirements-dev.lock
pip install --no-deps -e .
python -m pytest -q
```