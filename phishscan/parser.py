"""Read a saved email (.eml) into a simple structure.

How to save an email as .eml: see "Getting an .eml file" in README.md
(Gmail: More > Download message; Outlook on the web / new Outlook:
... > Save as / Download; Thunderbird: File > Save As > File).

Nothing in the email is ever opened, run or fetched: links are not visited
and attachments are only hashed.
"""

import email
import hashlib
import re
from dataclasses import dataclass, field
from email import policy
from email.utils import getaddresses, parseaddr
from html.parser import HTMLParser
from pathlib import Path


@dataclass
class Link:
    url: str
    text: str = ""          # what the reader SEES (for HTML links)
    source: str = "text"    # "html" or "text"


@dataclass
class Attachment:
    filename: str
    content_type: str
    size: int
    sha256: str


@dataclass
class ParsedEmail:
    subject: str = ""
    date: str = ""
    from_name: str = ""
    from_address: str = ""
    reply_to: list = field(default_factory=list)
    return_path: str = ""
    to: list = field(default_factory=list)
    message_id: str = ""
    auth_results: dict = field(default_factory=dict)   # {"spf": "pass", "dkim": "fail", ...}
    received: list = field(default_factory=list)
    text: str = ""
    html: str = ""
    links: list = field(default_factory=list)
    attachments: list = field(default_factory=list)

    @property
    def from_domain(self):
        return self.from_address.rpartition("@")[2].lower()

    @property
    def visible_text(self):
        return self.text or re.sub(r"\s+", " ", _strip_html(self.html))


class _LinkExtractor(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.links, self.text_parts, self._href, self._buf = [], [], None, []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self._href = dict(attrs).get("href")
            self._buf = []
        elif tag in ("br", "p", "div", "tr", "li"):
            self.text_parts.append(" ")

    def handle_endtag(self, tag):
        if tag == "a" and self._href is not None:
            self.links.append(Link(self._href.strip(), " ".join("".join(self._buf).split()), "html"))
            self._href = None

    def handle_data(self, data):
        self.text_parts.append(data)
        if self._href is not None:
            self._buf.append(data)


def _strip_html(html):
    p = _LinkExtractor()
    p.feed(html)
    return "".join(p.text_parts)


URL_RE = re.compile(r"\b(?:https?://|www\.)[^\s<>\"')\]]+", re.I)


def extract_links(text, html):
    links = []
    if html:
        p = _LinkExtractor()
        p.feed(html)
        links += [l for l in p.links if l.url and not l.url.lower().startswith(("mailto:", "#", "tel:"))]
    seen = {l.url for l in links}
    for m in URL_RE.finditer(text or ""):
        url = m.group(0).rstrip(".,;:!?")
        if url not in seen:
            links.append(Link(url, "", "text"))
            seen.add(url)
    return links


AUTH_RE = re.compile(r"\b(spf|dkim|dmarc)\s*=\s*([a-z]+)", re.I)


def parse_auth_results(values):
    """Read SPF/DKIM/DMARC verdicts from Authentication-Results headers.

    The receiving mail server adds this header. Only the top (most recent)
    one is trusted, since anything below could have been written by the sender.
    """
    results = {}
    if values:
        for mech, verdict in AUTH_RE.findall(str(values[0])):
            results.setdefault(mech.lower(), verdict.lower())
    return results


def parse_bytes(raw):
    msg = email.message_from_bytes(raw, policy=policy.default)
    pe = ParsedEmail()
    pe.subject = str(msg.get("Subject", "") or "")
    pe.date = str(msg.get("Date", "") or "")
    pe.from_name, pe.from_address = parseaddr(str(msg.get("From", "") or ""))
    pe.from_address = pe.from_address.lower()
    pe.reply_to = [a.lower() for _, a in getaddresses([str(v) for v in msg.get_all("Reply-To", [])]) if a]
    pe.return_path = parseaddr(str(msg.get("Return-Path", "") or ""))[1].lower()
    pe.to = [a for _, a in getaddresses([str(v) for v in msg.get_all("To", [])]) if a]
    pe.message_id = str(msg.get("Message-ID", "") or "")
    pe.auth_results = parse_auth_results(msg.get_all("Authentication-Results", []))
    pe.received = [" ".join(str(r).split()) for r in msg.get_all("Received", [])]

    for part in msg.walk():
        if part.is_multipart():
            continue
        filename = part.get_filename()
        disposition = part.get_content_disposition()
        if filename or disposition == "attachment":
            payload = part.get_payload(decode=True) or b""
            pe.attachments.append(Attachment(filename or "(no name)", part.get_content_type(),
                                             len(payload), hashlib.sha256(payload).hexdigest()))
            continue
        ctype = part.get_content_type()
        try:
            content = part.get_content()
        except (LookupError, UnicodeDecodeError):
            content = (part.get_payload(decode=True) or b"").decode("utf-8", "replace")
        if ctype == "text/plain" and not pe.text:
            pe.text = content
        elif ctype == "text/html" and not pe.html:
            pe.html = content

    pe.links = extract_links(pe.text, pe.html)
    return pe


def parse_file(path):
    return parse_bytes(Path(path).read_bytes())
