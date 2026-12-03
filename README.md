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
4. **Report.** Each finding becomes an indicator. A message is `clean` only when no indicator is found.

Domains are compared by organization (`mail.bank.com` and `bank.com` are the same organization) using the Public Suffix List in `phishing_checker/data/public_suffix_list.dat`. The analysis needs no network access.

### Languages

Messages in five languages are taken into account: **English, Russian, Ukrainian, Hebrew and Arabic**.

- **Phrases.** Urgency phrases (`phishing_checker/data/urgency/`) and requests for money, data or a call (`phishing_checker/data/requests/`) are listed per language in `<language>.txt` files, and every message is checked against all lists. To check another language, add a `<language>.txt` file to these folders. The Hebrew and Arabic lists have not been reviewed by native speakers: extend or replace them with your own phrases.
- **Matching.** Words are compared whole, without case or diacritics (Hebrew niqqud, Arabic harakat, `ё` = `е`). Arabic-Indic digits equal Western digits (`٢٤` = `24`). A trailing `*` matches any ending (`заблокир*` matches `заблокирована`). Hebrew and Arabic prefixes written together with a word (`ו`, `ה`, `ال`, `و`…) are ignored, and invisible characters inside a word cannot hide it.
- **Encodings.** When a message part has no charset or a wrong one, the encoding is detected from its bytes (for example windows-1251, windows-1255 or windows-1256).
- **Brands.** Brands in the sender's display name are recognized in English, Russian and Hebrew, Israeli banks and services included (`phishing_checker/data/brands.txt`).
- **PDF report.** Hebrew and Arabic are written right to left with joined Arabic letters, and numbers inside them stay in place.

## Checks

| Attack technique: how it is used and what it indicates | What is checked and what goes into the report |
|---|---|
| **Sender spoofing.** The attacker puts a trusted domain in `From`. Failed sender authentication means the message did not come from that domain. | SPF, DKIM and DMARC results in the topmost `Authentication-Results` header (`Received-SPF` for SPF when it is missing). Every result other than `pass`, and a missing result, is an indicator; all results are listed under `Authentication` in the artifacts. |
| **Two `From` headers.** The mail filter checks one, the mail client shows the other, so a forged sender passes DMARC. | Number of `From` headers. More than one is an indicator. |
| **Replies sent to the attacker.** `From` shows the real company, `Reply-To` leads to the attacker's mailbox; common in business email compromise. | Organizations of `From` and `Reply-To`. Different organizations are an indicator; both addresses and their domains are in the artifacts. |
| **Impersonation in the display name.** The name shows a trusted address or brand while the real address is elsewhere: `"security@bank.com" <x@evil.ru>`, `"PayPal Security" <x@gmail.com>`. | Domains in the display name, and brand names from `data/brands.txt`, compared with the real address. A mismatch is an indicator naming the brand or domain shown. |
| **Hidden characters in the sender.** Text-direction overrides and zero-width characters make the sender look different from what it is. | Invisible characters in `From`. An indicator; in the `From` artifact they are shown as escapes (`\u202E`). |
| **Malformed headers.** A `From` or `Reply-To` that parsers read differently hides the real sender. | `From` missing, unparseable or with several addresses; `Reply-To` unparseable. An indicator with the header as written. |
| **Lookalike domains.** Typosquatting (`paypa1.com`), homographs with Cyrillic or Greek letters (`pаypal.com`) and punycode (`xn--pple-43d.com`) imitate a real domain. | Link domains compared with the sender's domain: similar spelling, punycode in its readable form, Latin mixed with Cyrillic or Greek. An indicator with the URL; punycode domains are shown in both forms. |
| **A trusted name inside the attacker's domain.** `bank.com.evil.ru` or `bank-secure-login.ru` look like the bank at a glance. | Sender domain or sender brand inside a foreign link domain. An indicator with the URL. |
| **Hidden link destination.** A raw or numeric IP (`http://3232235777/`), a fake domain before `@` (`https://bank.com@evil.ru/`), a URL shortener or a very long URL hide where the link goes. | Host of every link: IP in any notation, user name before the host, shorteners from `data/short_url_hosts.txt`, length, unusual or malformed URLs. An indicator with the URL. |
| **Redirects through trusted sites.** A link to `google.com/url?q=https://evil.ru/` passes filters that trust Google and then opens the attacker's site. | The address inside the redirect is extracted and checked like any other link. The redirect is an indicator; the address it leads to is added to the artifacts. Links rewritten by Microsoft Safe Links or Proofpoint are checked by their original address. |
| **Misleading link text.** The text shows `https://bank.com/login`, the link opens another site. | Domain shown in the link text compared with the domain the link opens. A mismatch is an indicator with the real URL. |
| **Links to the attacker's site.** Any link to a domain other than the sender's can lead to a phishing page. | Every link domain compared with the sender's organization. An indicator with the URL; all links, link domains and IPs in links are in the artifacts. |
| **Script in a link.** `javascript:`, `data:`, `vbscript:` and `file:` links run code or open a page built into the link. | Link scheme. An indicator with the URL. |
| **Credential harvesting in the message.** An HTML form asks for a password inside the email itself. | Forms and password fields. An indicator with the address the form sends data to. |
| **Hidden text.** Text hidden with styles fools filters: extra harmless words, or brand names the reader does not see. | Elements hidden with `display:none`, `visibility:hidden`, `font-size:0`, `opacity:0` or the `hidden` attribute. An indicator with the hidden text; urgency and request phrases are searched only in the visible text. |
| **Relative links with `<base href>`.** The domain is written once in `<base href>` and links look like `login` or `/path`. | Relative links are completed with `<base href>` and checked as full addresses. |
| **Image or QR code instead of text** (quishing). Text and links inside an image are invisible to filters. | Images in the HTML (tracking pixels left out) with fewer than 30 words of text. An indicator that the message is mostly images and their content was not analyzed. |
| **Pressure.** Urgency and threats (`urgent`, `срочно`, `терміново`, `דחוף`, `عاجل`) push the reader to act without thinking. | Urgency phrases from `data/urgency/` in five languages. An indicator with the phrases found, per language. |
| **Requests for money, data or a call.** Business email compromise, gift card scams and callback phishing ask to pay, change bank details, buy gift cards, enter a password or call a number. | Request phrases from `data/requests/` in five languages (`wire transfer`, `смена реквизитов`, `call this number`…). An indicator with the phrases found, per language. |
| **Malware in attachments.** Programs, scripts, shortcuts and macro documents run code when opened. | Attachment extensions from `data/risky_extensions.txt` (`.exe`, `.js`, `.lnk`, `.docm`…). An indicator with the file name; all attachment names are in the artifacts. |
| **Containers that slip past filters.** Archives and disk images hide the real file; HTML and SVG files carry phishing pages and smuggled files; OneNote files embed scripts. | Extensions from `data/suspicious_extensions.txt` (`.zip`, `.iso`, `.html`, `.svg`, `.one`…). An indicator with the file name. |
| **Disguised file names.** A text-direction override shows `photo\u202Egnp.js` as `photosj.png`; trailing spaces and dots (`invoice.exe .`) or a double extension (`invoice.pdf.exe`) hide the real type. | Attachment names normalized the way they are saved on disk, then checked for direction overrides, hidden or trailing characters and the real extension. An indicator with the name, invisible characters shown as escapes. |
| **Fake extension.** A program or archive renamed to `invoice.pdf`. | Real file type found from the first bytes of the attachment (read in memory, never saved or opened), compared with the extension in the name. An indicator naming the real type. |
| **Oversized content.** Huge messages, thousands of links or MIME parts can make an analyzer give up. | Limits on file size, text size, links, link length and MIME parts. Content beyond a limit is reported as not analyzed, and such a message is never reported as clean. |

The phrase, brand, shortener and extension lists are plain-text files in `phishing_checker/data/` and can be edited without changing the code.

## Report

The report lists for each message its result, the indicators found with the URL, domain, IP or file name they refer to, and the artifacts: subject, `From` and `Reply-To` with their domains, sending server IP, SPF/DKIM/DMARC results, links, link domains, IP addresses in links and attachment names. A report for several files starts with a summary of all messages. The report is always written as a text file, and with `--pdf` also as a PDF. Everything taken from an email is made safe to read: URLs, domains and IPs are defanged (`hxxp://10[.]0[.]0[.]1/`), and invisible characters are shown as escapes (`\u202E`).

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
