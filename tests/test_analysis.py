from email.message import EmailMessage
from pathlib import Path

from phishscan.analysis import analyse, defang
from phishscan.cli import main
from phishscan.parser import parse_bytes, parse_file
from phishscan.report import defang_text, to_html

SAMPLES = Path(__file__).resolve().parent.parent / "samples"


def make(from_="Alice <alice@apana.example>", subject="Hello", text="Hi Alex, see you at 3pm.",
         html=None, auth="mx; spf=pass; dkim=pass; dmarc=pass", reply_to=None, attachment=None):
    m = EmailMessage()
    if auth:
        m["Authentication-Results"] = auth
    m["From"] = from_
    m["To"] = "alex@apana.example"
    m["Subject"] = subject
    if reply_to:
        m["Reply-To"] = reply_to
    m.set_content(text)
    if html:
        m.add_alternative(html, subtype="html")
    if attachment:
        m.add_attachment(b"harmless", maintype="application", subtype="octet-stream", filename=attachment)
    return analyse(parse_bytes(bytes(m)))


def checks(result):
    return {i.check for i in result.indicators}


def test_clean_email():
    r = make()
    assert r.verdict == "No strong signs of phishing" and r.score == 0


def test_authentication_failures():
    r = make(auth="mx; spf=fail; dkim=fail; dmarc=fail")
    assert {"spf_fail", "dkim_fail", "dmarc_fail"} <= checks(r)


def test_only_top_authentication_header_is_trusted():
    m = EmailMessage()
    m["Authentication-Results"] = "mx.apana.example; spf=fail; dmarc=fail"
    m["Authentication-Results"] = "forged.example; spf=pass; dmarc=pass"   # added by the sender
    m["From"] = "x@y.example"
    m.set_content("hi")
    assert parse_bytes(bytes(m)).auth_results == {"spf": "fail", "dmarc": "fail"}


def test_reply_to_mismatch():
    assert "reply_to_mismatch" in checks(make(reply_to="collect@other.example"))


def test_reply_to_same_organisation_is_fine():
    assert "reply_to_mismatch" not in checks(make(reply_to="support@mail.apana.example"))


def test_fake_address_in_display_name():
    assert "display_name_address" in checks(make(from_='"ceo@apana.example" <ceo.apana@freemail.example>'))


def test_brand_in_display_name_from_unrelated_domain():
    assert "display_name_brand" in checks(make(from_='"PayPal Service" <help@random-shop.example>'))


def test_link_text_mismatch():
    r = make(html='<a href="http://evil.example/login">https://www.barclays.co.uk/login</a>')
    assert "link_text_mismatch" in checks(r)


def test_link_text_matching_destination_is_fine():
    r = make(html='<a href="https://www.apana.example/news">www.apana.example/news</a>')
    assert "link_text_mismatch" not in checks(r)


def test_ip_link_at_trick_shortener_and_risky_tld():
    r = make(text="Go to https://paypal.com@203.0.113.5/x or https://bit.ly/abc or https://pay.zip/now")
    assert {"link_userinfo", "link_ip", "link_shortener", "link_risky_tld"} <= checks(r)


def test_attachments():
    assert "attachment_double_ext" in checks(make(attachment="invoice.pdf.exe"))
    assert "attachment_dangerous" in checks(make(attachment="setup.js"))
    assert "attachment_risky" in checks(make(attachment="Payment.html"))
    assert checks(make(attachment="minutes.pdf")) == set()


def test_attachment_is_hashed_not_opened():
    import hashlib
    r = make(attachment="a.exe")
    assert r.iocs["attachments"][0]["sha256"] == hashlib.sha256(b"harmless").hexdigest()


def test_urgency_and_credential_language():
    r = make(subject="URGENT action required", text="Dear customer, confirm your password within 24 hours "
             "or your account will be suspended.")
    assert {"urgency", "credential_request", "generic_greeting"} <= checks(r)


def test_defanging():
    assert defang("https://evil.example/a") == "hxxps://evil[.]example/a"
    assert defang_text("goes to https://a.evil.example now") == "goes to hxxps://a[.]evil[.]example now"
    assert defang_text("Invoice.pdf.exe") == "Invoice.pdf.exe"


def test_html_report_escapes_email_content():
    e = parse_bytes(bytes(_evil()))
    page = to_html("x.eml", e, analyse(e))
    assert "<script>" not in page and "&lt;script&gt;" in page


def _evil():
    m = EmailMessage()
    m["From"] = '"<script>alert(1)</script>" <a@b.example>'
    m["Subject"] = "<script>alert(2)</script>"
    m.set_content("hi")
    return m


# --------------------------------------------------------------- bundled samples
def test_samples_verdicts():
    verdicts = {p.name: analyse(parse_file(p)).verdict for p in SAMPLES.glob("*.eml")}
    assert verdicts == {
        "legit_newsletter.eml": "No strong signs of phishing",
        "phish_invoice_attachment.eml": "Likely phishing",
        "phish_password_expiry.eml": "Likely phishing",
        "phish_paypal_spoof.eml": "Likely phishing",
    }


def test_cli_outputs(tmp_path, capsys):
    html, iocs = tmp_path / "r.html", tmp_path / "iocs.csv"
    assert main([str(SAMPLES / "phish_password_expiry.eml"), "--html", str(html), "--iocs", str(iocs),
                 "--no-colour"]) == 1
    assert "Likely phishing" in html.read_text(encoding="utf-8")
    csv_text = iocs.read_text(encoding="utf-8")
    assert "login[.]micros0ft-support[.]example" in csv_text
    assert "http://" not in csv_text  # everything defanged
    assert main([str(SAMPLES / "legit_newsletter.eml")]) == 0
