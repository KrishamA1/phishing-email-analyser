"""Console, JSON, IOC CSV and HTML output. URLs and domains are always
defanged (hxxps://evil[.]example) so nobody clicks them by accident."""

import csv
import html
import io
import json
import re

from .analysis import defang

ICONS = {"high": "✗", "medium": "!", "low": "·", "info": "i"}
VERDICT_COLOUR = {"Likely phishing": "\033[91m", "Suspicious": "\033[93m", "No strong signs of phishing": "\033[92m"}


def console(path, e, r, colour=True):
    col = VERDICT_COLOUR[r.verdict] if colour else ""
    reset = "\033[0m" if colour else ""
    out = [
        "",
        f"File     : {path}",
        f"From     : {e.from_name + ' ' if e.from_name else ''}<{e.from_address}>",
        f"Subject  : {e.subject}",
        f"Auth     : " + (", ".join(f"{k.upper()}={v}" for k, v in e.auth_results.items()) or "not available"),
        f"Links    : {len(e.links)}    Attachments: {len(e.attachments)}",
        "",
        f"VERDICT  : {col}{r.verdict.upper()}{reset}  (risk score {r.score}/100)",
        "",
    ]
    if r.indicators:
        out.append("Why:")
        for i in r.indicators:
            out.append(f"  {ICONS[i.severity]} [{i.severity.upper():<6} +{i.points:>2}] {i.title}")
            out.append(f"      {defang_text(i.detail)}")
    if r.iocs["domains"] or r.iocs["ips"] or r.iocs["attachments"]:
        out += ["", "Indicators of compromise (defanged):"]
        out += [f"  domain  {defang(d)}" for d in r.iocs["domains"]]
        out += [f"  ip      {defang(ip)}" for ip in r.iocs["ips"]]
        out += [f"  sha256  {a['sha256']}  {a['filename']}" for a in r.iocs["attachments"]]
    out += ["", "Advice: " + ADVICE[r.verdict], ""]
    return "\n".join(out)


ADVICE = {
    "Likely phishing": "Do not click links, open attachments or reply. Report it (in the UK forward it to "
                       "report@phishing.gov.uk) and delete it.",
    "Suspicious": "Be careful. Contact the sender using details you already have (not the ones in this email) "
                  "before doing anything it asks.",
    "No strong signs of phishing": "No strong warning signs were found, but stay alert: no automated check is perfect.",
}


# File extensions that are not also web domains, so "invoice.pdf.exe" is left readable.
FILE_EXTENSIONS = {"exe", "scr", "pdf", "doc", "docx", "xls", "xlsx", "jpg", "png", "txt", "js", "vbs", "bat",
                   "cmd", "ps1", "hta", "msi", "jar", "lnk", "iso", "img", "html", "htm", "docm", "xlsm",
                   "svg", "rar", "7z", "gz", "eml"}


def defang_text(text):
    """Defang URLs and domains inside a sentence: https://a.evil.example -> hxxps://a[.]evil[.]example."""
    text = re.sub(r"https?://", lambda m: m.group(0).replace("http", "hxxp", 1), text, flags=re.I)

    def fix(m):
        word = m.group(0)
        if word.rsplit(".", 1)[-1].lower() in FILE_EXTENSIONS:
            return word
        return word.replace(".", "[.]")
    return re.sub(r"\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b", fix, text, flags=re.I)


def to_json(path, e, r):
    return json.dumps({
        "file": str(path), "subject": e.subject, "from": e.from_address, "from_name": e.from_name,
        "authentication": e.auth_results, "verdict": r.verdict, "score": r.score,
        "indicators": [i.__dict__ for i in r.indicators],
        "iocs": {**r.iocs, "urls_defanged": [defang(u) for u in r.iocs["urls"]]},
    }, indent=2, ensure_ascii=False)


def iocs_csv(results):
    """One row per indicator of compromise, across many emails."""
    buf = io.StringIO()
    w = csv.writer(buf)
    w.writerow(["email_file", "type", "value_defanged", "extra"])
    for path, e, r in results:
        w.writerow([path, "sender", defang(r.iocs["sender"]), ""])
        for u in r.iocs["urls"]:
            w.writerow([path, "url", defang(u), ""])
        for d in r.iocs["domains"]:
            w.writerow([path, "domain", defang(d), ""])
        for ip in r.iocs["ips"]:
            w.writerow([path, "ip", defang(ip), ""])
        for a in r.iocs["attachments"]:
            w.writerow([path, "sha256", a["sha256"], a["filename"]])
    return buf.getvalue()


CSS = """*{box-sizing:border-box}body{margin:0;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;
color:#16212b;background:#f3f6f8;line-height:1.5}.wrap{max-width:900px;margin:0 auto;padding:32px 20px}
.box{background:#fff;border:1px solid #dde3e8;border-radius:12px;padding:18px 20px;margin:14px 0}
.verdict{font-size:1.5rem;font-weight:800;color:var(--c)}.score{height:10px;background:#e6ebef;border-radius:99px}
.score span{display:block;height:100%;border-radius:99px;background:var(--c)}
.v-bad{--c:#c62828}.v-sus{--c:#ef6c00}.v-ok{--c:#2e7d32}
dl{display:grid;grid-template-columns:max-content 1fr;gap:4px 14px;margin:0}dt{font-weight:600}dd{margin:0;word-break:break-all}
.ind{border-left:5px solid var(--c);padding:8px 12px;margin:8px 0;background:#fafbfc;border-radius:6px}
.high{--c:#c62828}.medium{--c:#ef6c00}.low{--c:#0277bd}.info{--c:#90a4ae}
.tag{font-size:.75rem;font-weight:700;color:#fff;background:var(--c);border-radius:99px;padding:1px 8px;margin-right:6px}
code{background:#eef1f4;padding:1px 5px;border-radius:4px;word-break:break-all}"""


def to_html(path, e, r):
    x = html.escape  # email content is attacker-controlled: escape everything
    cls = {"Likely phishing": "v-bad", "Suspicious": "v-sus"}.get(r.verdict, "v-ok")
    parts = [f"<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><title>Phishing analysis</title>"
             f"<meta name='viewport' content='width=device-width,initial-scale=1'><style>{CSS}</style></head>"
             f"<body><div class='wrap'><h1>Phishing analysis</h1>",
             f"<div class='box {cls}'><div class='verdict'>{x(r.verdict)}</div>"
             f"<p>Risk score {r.score}/100</p><div class='score'><span style='width:{r.score}%'></span></div>"
             f"<p>{x(ADVICE[r.verdict])}</p></div>",
             "<div class='box'><dl>",
             f"<dt>File</dt><dd>{x(str(path))}</dd>",
             f"<dt>From</dt><dd>{x(e.from_name)} &lt;{x(e.from_address)}&gt;</dd>",
             f"<dt>Reply-To</dt><dd>{x(', '.join(e.reply_to) or '-')}</dd>",
             f"<dt>Subject</dt><dd>{x(e.subject)}</dd>",
             f"<dt>Date</dt><dd>{x(e.date)}</dd>",
             "<dt>SPF / DKIM / DMARC</dt><dd>" + x(", ".join(f"{k.upper()}={v}" for k, v in e.auth_results.items())
                                                 or "not available") + "</dd></dl></div>",
             "<h2>Red flags</h2>"]
    if not r.indicators:
        parts.append("<p>None found.</p>")
    for i in r.indicators:
        parts.append(f"<div class='ind {i.severity}'><span class='tag'>{x(i.severity)} +{i.points}</span>"
                     f"<b>{x(i.title)}</b><br>{x(defang_text(i.detail))}</div>")
    parts.append("<h2>Indicators of compromise <small>(defanged, safe to copy)</small></h2><div class='box'><dl>")
    for u in r.iocs["urls"]:
        parts.append(f"<dt>URL</dt><dd><code>{x(defang(u))}</code></dd>")
    for ip in r.iocs["ips"]:
        parts.append(f"<dt>IP</dt><dd><code>{x(defang(ip))}</code></dd>")
    for a in r.iocs["attachments"]:
        parts.append(f"<dt>Attachment</dt><dd>{x(a['filename'])}<br><code>SHA-256 {x(a['sha256'])}</code></dd>")
    if not (r.iocs["urls"] or r.iocs["attachments"]):
        parts.append("<dt>-</dt><dd>No links or attachments.</dd>")
    parts.append("</dl></div></div></body></html>")
    return "".join(parts)
