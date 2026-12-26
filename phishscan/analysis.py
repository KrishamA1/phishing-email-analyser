"""The phishing checks.

Every check produces an Indicator with points and a plain-English
explanation, so the verdict is never a mystery: you can see exactly which
red flags were found and why each one matters.
"""

import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from .domains import lookalike, registrable

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "rebrand.ly",
              "cutt.ly", "shorturl.at", "rb.gy", "tiny.cc", "s.id"}
RISKY_TLDS = {"zip", "mov", "xyz", "top", "click", "country", "gq", "tk", "ml", "cf", "ga", "work",
              "support", "rest", "fit", "cam", "icu", "monster", "beauty", "hair", "quest"}
DANGEROUS_EXT = {"exe", "scr", "com", "pif", "bat", "cmd", "js", "jse", "vbs", "vbe", "wsf", "ps1", "hta",
                 "msi", "jar", "lnk", "iso", "img", "vhd", "cpl", "reg", "dll"}
RISKY_EXT = {"html", "htm", "shtml", "svg", "docm", "xlsm", "pptm", "dotm", "xlam", "one", "zip", "rar",
             "7z", "gz", "ace", "arj"}
URGENCY = [r"urgent", r"immediately", r"within 24 hours", r"within 48 hours", r"account (?:will be )?"
           r"(?:suspended|closed|locked|disabled|terminated)", r"final (?:notice|warning|reminder)",
           r"action required", r"unusual (?:sign[- ]in|activity)", r"verify your (?:account|identity)",
           r"confirm your (?:password|details|identity|account)", r"password (?:will )?expire[sd]?",
           r"failure to", r"limited time", r"last chance"]
CREDENTIAL_ASK = [r"(?:enter|confirm|update|verify|re-?enter) (?:your )?(?:password|login|credentials|"
                  r"bank details|card (?:details|number))", r"sign in to (?:keep|restore|avoid)"]
GENERIC_GREETING = re.compile(r"^\s*(?:dear|hello|hi)\s+(?:valued\s+)?(?:customer|user|client|member|"
                              r"account holder|sir|madam|sir/madam)\b", re.I | re.M)


@dataclass
class Indicator:
    check: str
    severity: str       # "high", "medium", "low", "info"
    points: int
    title: str
    detail: str


@dataclass
class Result:
    verdict: str
    score: int
    indicators: list = field(default_factory=list)
    iocs: dict = field(default_factory=dict)


def domain_of(address):
    return address.rpartition("@")[2].lower()


def host_of(url):
    if url.lower().startswith("www."):
        url = "http://" + url
    try:
        return (urlsplit(url).hostname or "").lower()
    except ValueError:
        return ""


def defang(text):
    """Make a URL or domain unclickable for safe sharing: hxxps://evil[.]example."""
    return re.sub(r"^http", "hxxp", text, flags=re.I).replace(".", "[.]")


# --------------------------------------------------------------------------- checks
def check_authentication(e, add):
    a = e.auth_results
    if not a:
        add("auth_missing", "info", 0, "No authentication results",
            "The email has no Authentication-Results header, so SPF, DKIM and DMARC could not be checked. "
            "Emails saved straight from some apps leave this out.")
        return
    labels = {"spf": "SPF (is this server allowed to send for the domain?)",
              "dkim": "DKIM (is the digital signature valid?)",
              "dmarc": "DMARC (does the domain's own policy accept this email?)"}
    for mech, label in labels.items():
        verdict = a.get(mech)
        if verdict in ("fail", "permerror"):
            add(f"{mech}_fail", "high", 25 if mech == "dmarc" else 15, f"{mech.upper()} failed",
                f"{label}: {verdict}. The email may not really come from {e.from_domain or 'the sender shown'}.")
        elif verdict in ("softfail", "none", "neutral", "temperror"):
            add(f"{mech}_weak", "low", 5, f"{mech.upper()} {verdict}",
                f"{label}: {verdict}. Not proof of forgery, but not a pass either.")


def check_sender(e, add):
    fd = e.from_domain
    for reply in e.reply_to:
        if registrable(domain_of(reply)) != registrable(fd):
            add("reply_to_mismatch", "medium", 20, "Replies go to a different address",
                f"It says it is from {e.from_address}, but pressing Reply sends your answer to {reply}.")
    if e.return_path and fd and registrable(domain_of(e.return_path)) != registrable(fd):
        add("return_path_mismatch", "low", 5, "Bounce address is a different domain",
            f"The technical sender (Return-Path) is {e.return_path}, not {fd}. Common for mailing "
            "services, but also for spoofed mail.")
    hit = lookalike(fd)
    if hit:
        add("sender_lookalike", "high", 30, "Sender domain imitates a brand",
            f"{fd}: {hit[1]}.")
    name = e.from_name or ""
    embedded = re.search(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+", name)
    if embedded and embedded.group(0).lower() != e.from_address:
        add("display_name_address", "high", 25, "Fake address in the sender's name",
            f"The name shown is \"{name}\", but the real address is {e.from_address}.")
    else:
        for word in re.findall(r"[A-Za-z0-9]+", name):
            hit = lookalike(word.lower() + ".invalid")
            if hit and hit[0] != "(unknown)" and not lookalike(fd) and registrable(fd) not in _brand_domains(hit[0]):
                add("display_name_brand", "medium", 15, "Sender name uses a brand it does not come from",
                    f"The name says \"{name}\" but the email comes from {fd}, which is not a {hit[0]} domain.")
                break


def _brand_domains(brand):
    from .domains import brands
    return brands().get(brand, set())


def check_links(e, add):
    for link in e.links:
        host = host_of(link.url)
        if not host:
            continue
        shown = link.url if len(link.url) <= 70 else link.url[:67] + "..."
        if "@" in (urlsplit(link.url).netloc if "://" in link.url else ""):
            add("link_userinfo", "high", 20, "Link uses the '@' trick",
                f"{shown}: everything before '@' is ignored by the browser, so the real destination is {host}.")
        try:
            ipaddress.ip_address(host.strip("[]"))
            add("link_ip", "high", 20, "Link points to a bare IP address",
                f"{shown}: legitimate companies use names, not raw numbers.")
            continue
        except ValueError:
            pass
        hit = lookalike(host)
        if hit:
            add("link_lookalike", "high", 30, "Link to a look-alike domain", f"{host}: {hit[1]}.")
        shown_host = host_of(link.text) if re.match(r"^\s*(?:https?://|www\.)", link.text or "", re.I) else ""
        if not shown_host:
            m = re.search(r"\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})\b", link.text or "", re.I)
            shown_host = m.group(1).lower() if m and "." in m.group(1) else ""
        if shown_host and registrable(shown_host) != registrable(host):
            add("link_text_mismatch", "high", 25, "Link text hides the real destination",
                f"It shows \"{link.text}\" but actually goes to {host}.")
        if registrable(host) in SHORTENERS:
            add("link_shortener", "medium", 10, "Shortened link hides the destination",
                f"{shown}: a link shortener hides where it really goes.")
        if host.rsplit(".", 1)[-1] in RISKY_TLDS:
            add("link_risky_tld", "medium", 10, "Unusual top-level domain",
                f"{host}: .{host.rsplit('.', 1)[-1]} domains are cheap and often used for phishing.")
        if host.count(".") >= 4:
            add("link_many_subdomains", "low", 5, "Very long chain of subdomains",
                f"{host}: long chains are used to push the real domain out of view.")
        if link.url.lower().startswith("http://"):
            add("link_http", "low", 5, "Link is not encrypted (http://)", f"{shown}")


def check_attachments(e, add):
    for a in e.attachments:
        parts = a.filename.lower().rsplit(".", 2)
        ext = parts[-1] if len(parts) > 1 else ""
        if len(parts) == 3 and parts[-2] in {"pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt"} \
                and ext in DANGEROUS_EXT | RISKY_EXT:
            add("attachment_double_ext", "high", 35, "Attachment with a disguised file type",
                f"{a.filename}: looks like a .{parts[-2]} but is really a .{ext} file.")
        elif ext in DANGEROUS_EXT:
            add("attachment_dangerous", "high", 35, "Dangerous attachment",
                f"{a.filename}: .{ext} files can run programs on your computer.")
        elif ext in RISKY_EXT:
            add("attachment_risky", "medium", 15, "Risky attachment type",
                f"{a.filename}: .{ext} files are often used to deliver malware or fake login pages.")


def check_language(e, add):
    body = f"{e.subject}\n{e.visible_text}"
    found = {m.group(0).lower() for p in URGENCY for m in re.finditer(p, body, re.I)}
    found = sorted(f for f in found if not any(f != g and f in g for g in found))  # drop overlaps
    if found:
        add("urgency", "medium", min(10 + 5 * (len(found) - 1), 25), "Pressure to act fast",
            f"Phrases like: {', '.join(repr(f) for f in found[:5])}. Scammers rush you so you do not stop to think.")
    asks = sorted({m.group(0).lower() for p in CREDENTIAL_ASK for m in re.finditer(p, body, re.I)})
    if asks:
        add("credential_request", "high", 20, "Asks for your password or bank details",
            f"Phrases like: {', '.join(repr(a) for a in asks[:3])}. Real companies do not ask for these by email.")
    if GENERIC_GREETING.search(e.visible_text or ""):
        add("generic_greeting", "low", 5, "Generic greeting",
            "It does not use your name (\"Dear customer\"). Companies you deal with usually know your name.")


CHECKS = [check_authentication, check_sender, check_links, check_attachments, check_language]


def collect_iocs(e):
    """Indicators of compromise: things a security team can block or search for."""
    hosts = sorted({host_of(l.url) for l in e.links if host_of(l.url)})
    ips = sorted({h for h in hosts if _is_ip(h)})
    received_ips = []
    for r in e.received:
        received_ips += re.findall(r"\[(\d{1,3}(?:\.\d{1,3}){3})\]", r)
    return {
        "sender": e.from_address,
        "reply_to": e.reply_to,
        "urls": sorted({l.url for l in e.links}),
        "domains": [h for h in hosts if h not in ips],
        "ips": sorted(set(ips) | {ip for ip in received_ips if not _internal(ip)}),
        "attachments": [{"filename": a.filename, "sha256": a.sha256, "size": a.size} for a in e.attachments],
    }


INTERNAL_NETS = [ipaddress.ip_network(n) for n in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16",
                                                     "127.0.0.0/8", "169.254.0.0/16")]


def _internal(ip):
    """Our own network's addresses are not useful indicators. (Python's is_private
    would also hide the documentation ranges used in the samples.)"""
    addr = ipaddress.ip_address(ip)
    return any(addr in n for n in INTERNAL_NETS)


def _is_ip(h):
    try:
        ipaddress.ip_address(h.strip("[]"))
        return True
    except ValueError:
        return False


def analyse(parsed):
    indicators, seen = [], set()

    def add(check, severity, points, title, detail):
        if (check, detail) not in seen:  # report each distinct problem once
            seen.add((check, detail))
            indicators.append(Indicator(check, severity, points, title, detail))

    for check in CHECKS:
        check(parsed, add)
    score = min(sum(i.points for i in indicators), 100)
    if score >= 60:
        verdict = "Likely phishing"
    elif score >= 25:
        verdict = "Suspicious"
    else:
        verdict = "No strong signs of phishing"
    order = {"high": 0, "medium": 1, "low": 2, "info": 3}
    indicators.sort(key=lambda i: (order[i.severity], -i.points))
    return Result(verdict, score, indicators, collect_iocs(parsed))
