"""Create the sample emails in samples/.

Three are typical phishing emails, one is a normal newsletter. Every
attacker domain ends in .example, a name reserved for documentation
(RFC 2606), so the samples can never point at a real website. The
"malicious" attachment is a harmless line of text.

Usage:  python tools/make_samples.py
"""

import zlib
from email.message import EmailMessage
from pathlib import Path

OUT = Path(__file__).resolve().parent.parent / "samples"
RECEIVED = ("from mail.sender.example (mail.sender.example [{ip}]) by mx.apana.example "
            "with ESMTPS id 4XyZ; {date}")


def base(subject, from_, auth, ip, date="Mon, 21 Dec 2026 08:14:03 +0000", reply_to=None, return_path=None):
    m = EmailMessage()
    m["Authentication-Results"] = auth
    m["Received"] = RECEIVED.format(ip=ip, date=date)
    if return_path:
        m["Return-Path"] = f"<{return_path}>"
    m["From"] = from_
    m["To"] = "Alex Morgan <alex.morgan@apana.example>"
    if reply_to:
        m["Reply-To"] = reply_to
    m["Subject"] = subject
    m["Date"] = date
    m["Message-ID"] = f"<{zlib.crc32(subject.encode())}@sender.example>"
    return m


def password_expiry():
    m = base("Action required: your password expires today",
             '"Microsoft 365" <no-reply@micros0ft-support.example>',
             "mx.apana.example; spf=fail smtp.mailfrom=bulk-mailer.example; dkim=none; "
             "dmarc=fail header.from=micros0ft-support.example",
             "203.0.113.66", reply_to="helpdesk@collect-logins.example", return_path="bounce@bulk-mailer.example")
    m.set_content("Dear user,\n\nYour password will expire within 24 hours. To keep your mailbox, "
                  "verify your account now:\nhttp://login.micros0ft-support.example/verify?u=alex\n\n"
                  "Failure to do so will mean your account will be suspended.\n\nMicrosoft 365 Team\n")
    m.add_alternative("""<html><body style="font-family:Segoe UI,sans-serif">
<p>Dear user,</p>
<p>Your password will expire <b>within 24 hours</b>. To keep your mailbox, verify your account now:</p>
<p><a href="http://login.micros0ft-support.example/verify?u=alex">https://login.microsoftonline.com/keep-password</a></p>
<p>Failure to do so will mean your account will be suspended.</p>
<p>Microsoft 365 Team</p></body></html>""", subtype="html")
    return m


def invoice():
    m = base("URGENT: Final notice - unpaid invoice #8842",
             '"billing@apana.example" <accounts@supplier-invoices.example>',
             "mx.apana.example; spf=softfail smtp.mailfrom=supplier-invoices.example; dkim=pass "
             "header.d=supplier-invoices.example; dmarc=none",
             "198.51.100.23")
    m.set_content("Hello,\n\nPlease find attached the final notice for invoice #8842. Payment must be made "
                  "immediately to avoid legal action.\n\nYou can also view it online: https://bit.ly/3xAmPle\n\n"
                  "Accounts Payable\n")
    m.add_attachment(b"This is a harmless sample file used to test the analyser.\n",
                     maintype="application", subtype="octet-stream", filename="Invoice_8842.pdf.exe")
    return m


def paypal_spoof():
    m = base("Unusual sign-in activity on your account",
             '"PayPal" <service@paypal.com>',
             "mx.apana.example; spf=fail smtp.mailfrom=paypal.com; dkim=fail header.d=paypal.com; "
             "dmarc=fail header.from=paypal.com",
             "192.0.2.150")
    m.set_content("Dear customer,\n\nWe noticed unusual sign-in activity. Please confirm your details "
                  "and re-enter your card details here: https://www.paypal.com@203.0.113.5/secure\n\n"
                  "Or use our backup server: http://192.0.2.10/paypal/login\n")
    return m


def newsletter():
    m = base("Apana Ltd - December staff newsletter",
             '"Apana Ltd" <news@apana.example>',
             "mx.apana.example; spf=pass smtp.mailfrom=apana.example; dkim=pass header.d=apana.example; "
             "dmarc=pass header.from=apana.example",
             "10.20.0.5", return_path="news@apana.example")
    m.set_content("Hi Alex,\n\nHere is this month's news: the office closes on 24 December and reopens "
                  "on 2 January. Read more at https://www.apana.example/news\n\nHave a lovely break!\n")
    m.add_alternative("""<html><body><p>Hi Alex,</p><p>The office closes on 24 December and reopens on
2 January. <a href="https://www.apana.example/news">Read more on the intranet</a>.</p>
<p>Have a lovely break!</p></body></html>""", subtype="html")
    return m


if __name__ == "__main__":
    OUT.mkdir(exist_ok=True)
    for name, make in [("phish_password_expiry.eml", password_expiry), ("phish_invoice_attachment.eml", invoice),
                       ("phish_paypal_spoof.eml", paypal_spoof), ("legit_newsletter.eml", newsletter)]:
        (OUT / name).write_bytes(bytes(make()))
        print(f"wrote samples/{name}")
