# Phishing Email Analyser

**Give it a suspicious email and it tells you, in plain English, whether it's likely to be phishing and exactly why. It does this without ever clicking a link or opening an attachment.**

![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white) ![No dependencies](https://img.shields.io/badge/dependencies-none-2e7d32) [![tests](https://github.com/KrishamA1/phishing-email-analyser/actions/workflows/tests.yml/badge.svg)](https://github.com/KrishamA1/phishing-email-analyser/actions/workflows/tests.yml) ![SPF DKIM DMARC](https://img.shields.io/badge/checks-SPF%20%C2%B7%20DKIM%20%C2%B7%20DMARC-0e5e54)

![HTML report](docs/report-screenshot.png)

---

## Contents
1. [What is this?](#what-is-this)
2. [Why does it matter?](#why-does-it-matter)
3. [What does it check?](#what-does-it-check)
4. [Getting started (step by step)](#getting-started-step-by-step)
5. [Getting an .eml file](#getting-an-eml-file)
6. [How to use it](#how-to-use-it)
7. [How it works (technical)](#how-it-works-technical)
8. [Project structure](#project-structure)
9. [Running the tests](#running-the-tests)
10. [Limitations](#limitations)
11. [Glossary](#glossary)

---

## What is this?

**Phishing** is a fake email that pretends to come from someone you trust, such as your bank, Microsoft or your boss. It tries to trick you into handing over a password, paying a fake invoice or opening a file that infects your computer.

This tool reads a saved email (an `.eml` file) and inspects it the way a trained security analyst would:
- it checks the email's hidden **technical headers**
- it looks at every **link** and **attachment**
- it reads the **wording** for classic pressure tactics

Then it gives a verdict:

| Verdict | Risk score |
|---|---|
| 🔴 **Likely phishing** | 60–100 |
| 🟠 **Suspicious** | 25–59 |
| 🟢 **No strong signs of phishing** | 0–24 |

Every red flag is listed with an explanation, so you learn *why*, not just *what*.

## Why does it matter?

Phishing is the most commonly reported type of cyber attack against UK organisations, according to the government's annual *Cyber Security Breaches Survey*. In a Security Operations Centre, **triaging emails that staff report** is a daily task. This tool automates the first look, and also produces **indicators of compromise (IOCs)** that the security team can block.

## What does it check?

| Area | Red flag | Why it matters |
|---|---|---|
| **Authentication** | SPF, DKIM or DMARC **failed** | The receiving mail server checked whether the email really came from the domain it claims to. A fail means it may be forged. |
| **Sender** | **Look-alike domain** (`micros0ft-support`, `paypa1`, `rnicrosoft`, punycode) | Attackers register domains that look like real brands at a glance |
| | **Reply-To differs** from the sender | Your reply goes to the attacker, not to the company the email pretends to be from |
| | **Fake address in the display name** (`"billing@yourcompany.com" <attacker@evil>`) | Many email apps show only the name, so you see a trusted address |
| | **Brand name in the display name**, but the email comes from an unrelated domain | "PayPal Service" sending from a random shop's domain |
| **Links** | **Text ≠ destination** (shows `microsoftonline.com`, goes elsewhere) | The classic trick: what you see is not where you go |
| | Link to a **look-alike domain** | |
| | Link to a **bare IP address** (`http://192.0.2.10/login`) | Real companies use names, not raw numbers |
| | The **"@" trick** (`https://paypal.com@203.0.113.5/`) | The browser ignores everything before the `@` |
| | **Link shorteners**, **unusual top-level domains** (`.zip`, `.xyz`, …), long subdomain chains, unencrypted `http://` | They hide or disguise the real destination |
| **Attachments** | **Disguised type** (`Invoice.pdf.exe`) | Windows hides known extensions, so it looks like a PDF |
| | **Dangerous types** (`.exe`, `.js`, `.vbs`, `.iso`, `.lnk`, …) and **risky types** (`.html`, `.docm`, `.zip`, …) | These can run programs or show fake login pages |
| **Wording** | **Pressure** ("urgent", "within 24 hours", "account will be suspended") | Rushing you stops you thinking |
| | **Asking for passwords or card details** | Real companies never ask for these by email |
| | **Generic greeting** ("Dear customer") | Companies you deal with usually know your name |

**Safety first:** links are **never visited** and attachments are **never opened**. They're only read as text and fingerprinted with SHA-256. All URLs in the reports are **defanged** (`hxxps://evil[.]example`), so nobody can click them by accident.

## Getting started (step by step)

You need **Python 3.10 or newer** ([python.org](https://www.python.org/downloads/); on Windows tick **"Add Python to PATH"**). **No extra packages are needed.**

```bash
git clone https://github.com/KrishamA1/phishing-email-analyser.git
cd phishing-email-analyser
python -m phishscan samples/*.eml           # try it on the four sample emails
```
(Or click **Code → Download ZIP** on GitHub and unzip it.)

## Getting an .eml file

| Email app | How to save an email |
|---|---|
| **Gmail** | Open the email → **⋮** (More) → **Download message** |
| **Outlook on the web / new Outlook** | Open the email → **…** → **Save as** or **Download** |
| **Classic Outlook (Windows)** | Drag the email from Outlook onto your desktop. This makes a `.msg` file, which isn't supported. Use Outlook on the web instead. |
| **Thunderbird** | **File → Save As → File** |
| **Apple Mail** | **File → Save As**, and choose *Raw Message Source* |

## How to use it

```bash
python -m phishscan suspicious.eml                         # analyse one email
python -m phishscan "inbox/*.eml"                          # analyse many
python -m phishscan suspicious.eml --html report.html      # shareable report
python -m phishscan "inbox/*.eml" --iocs iocs.csv          # all IOCs to a spreadsheet
python -m phishscan suspicious.eml --json                  # for other tools
```

### Example output
```
From     : Microsoft 365 <no-reply@micros0ft-support.example>
Subject  : Action required: your password expires today
Auth     : SPF=fail, DKIM=none, DMARC=fail

VERDICT  : LIKELY PHISHING  (risk score 100/100)

Why:
  ✗ [HIGH   +30] Sender domain imitates a brand
      micros0ft-support[.]example: contains the brand name 'microsoft' but is not an official microsoft domain.
  ✗ [HIGH   +25] DMARC failed
      DMARC (does the domain's own policy accept this email?): fail.
  ✗ [HIGH   +25] Link text hides the real destination
      It shows "hxxps://login[.]microsoftonline[.]com/keep-password" but actually goes to login[.]micros0ft-support[.]example.
  ! [MEDIUM +20] Replies go to a different address
      It says it is from no-reply@micros0ft-support[.]example, but pressing Reply sends your answer to helpdesk@collect-logins[.]example.
  ...
Advice: Do not click links, open attachments or reply. Report it (in the UK forward it to report@phishing.gov.uk) and delete it.
```

### The sample emails
| File | What it shows | Verdict |
|---|---|---|
| `phish_password_expiry.eml` | Fake "Microsoft 365" password expiry: look-alike domain, hidden link, different Reply-To, failed authentication | Likely phishing |
| `phish_invoice_attachment.eml` | Fake invoice with `Invoice_8842.pdf.exe`, a fake address in the sender's name and a shortened link | Likely phishing |
| `phish_paypal_spoof.eml` | Shows **exactly** `service@paypal.com`, but DMARC fails, and it has the "@" trick and IP links | Likely phishing |
| `legit_newsletter.eml` | A normal company newsletter that passes every check | No strong signs |

All attacker domains in the samples end in **`.example`**, a name reserved for documentation that can never be a real website. The "malicious" attachment is a harmless line of text. Regenerate the samples with `python tools/make_samples.py`.

### Protect your own organisation
Add your company to `phishscan/brands.txt`, and look-alikes of **your** domain will be caught too:
```
mycompany: mycompany.co.uk, mycompany.com
```

**Exit codes:**
- `1`: at least one email is "Likely phishing"
- `0`: none are
- `2`: a file is missing

## How it works (technical)

```
.eml ──► parser ──► headers, text, HTML, links, attachments ──► checks ──► score + verdict ──► console / HTML / JSON / IOC CSV
```

- **Parsing (`phishscan/parser.py`).** It uses Python's `email` package with the modern policy:
  - Links are taken from HTML `<a>` tags, which records both what the reader **sees** and the real `href`, and from plain text.
  - Attachments are hashed with SHA-256, never saved or opened.
  - Only the **top `Authentication-Results` header** is trusted. Mail servers add new headers to the top, so anything lower down could have been written by the attacker. A test checks this.
- **Look-alike detection (`phishscan/domains.py`).**
  1. It works out the **registrable domain** (`login.secure.paypal.co.uk` → `paypal.co.uk`), including UK-style `co.uk` and `gov.uk`.
  2. It reverses common character swaps (`0`→`o`, `1`→`l`, `rn`→`m`, `vv`→`w`) and checks for brand names.
  3. It measures **Levenshtein edit distance**, to catch one-letter typos in longer brand names.
  4. It flags **punycode** (`xn--`).

  Brand names must start a label, so `pineapple.com` isn't mistaken for Apple.
- **Scoring (`phishscan/analysis.py`).** Each check adds points by severity, capped at 100. The same problem is reported only once.
- **Output safety (`phishscan/report.py`).** Everything from the email is HTML-escaped in the report, because a malicious email can contain code. URLs and domains are defanged in every output.

## Project structure
```
phishing-email-analyser/
├── phishscan/
│   ├── parser.py        Reads .eml files safely
│   ├── domains.py       Registrable domains, look-alike detection
│   ├── analysis.py      All checks, scoring and IOC collection
│   ├── report.py        Console, HTML, JSON, CSV; defanging
│   ├── brands.txt       Brands to protect (add your own)
│   └── cli.py           Command-line interface
├── samples/             Four safe sample emails
├── tools/make_samples.py
├── docs/                Example HTML report, IOC CSV, screenshot
└── tests/               37 automated tests
```

## Running the tests
```bash
pip install pytest
python -m pytest -v
```
The 37 tests check:
- every individual red flag
- that legitimate domains are **not** flagged (`pineapple.com`, `apply.com`, `bbc.co.uk` and others)
- that a forged lower `Authentication-Results` header is ignored
- that attachments are hashed, not opened
- the defanging
- that the HTML report can't be used for script injection
- the verdict for every sample email

## Limitations
- **It doesn't replace your email provider's filters.** It's a second opinion for emails that got through.
- Look-alike detection uses a built-in brand list and a simplified domain rule, not the full Public Suffix List.
- It doesn't check links or files against threat-intelligence services such as VirusTotal or URLhaus. That would be a natural next step, but it would send data to a third party.
- Clever phishing with none of these signs, such as a message from a real but hacked account, can still get through. Stay alert.

## Glossary
| Term | Meaning |
|---|---|
| **Phishing** | A fake message designed to trick you into giving away information or running malware |
| **SPF** | Sender Policy Framework: the domain publishes which servers may send its email |
| **DKIM** | DomainKeys Identified Mail: a digital signature that proves the email wasn't changed and came from the domain |
| **DMARC** | Tells receiving servers what to do when SPF or DKIM don't line up with the visible sender. A "fail" is a strong sign of spoofing. |
| **Spoofing** | Faking the sender address |
| **Typosquatting / look-alike domain** | Registering a domain that looks like a real one (`paypa1.com`) |
| **Punycode** | How non-Latin letters are written in domain names (`xn--…`). It can hide letters that look Latin but aren't. |
| **IOC** | Indicator of compromise: a URL, domain, IP address or file hash linked to an attack |
| **Defanging** | Changing `https://evil.com` to `hxxps://evil[.]com` so it can't be clicked |
| **.eml** | A standard file format for one complete email |

---
Built by [Krisham Rai](https://github.com/KrishamA1), MSc Advanced Cybersecurity, Cardiff Metropolitan University. Report real phishing in the UK by forwarding it to **report@phishing.gov.uk** (NCSC Suspicious Email Reporting Service).
