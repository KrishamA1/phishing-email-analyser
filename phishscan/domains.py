"""Domain helpers: registrable domain, look-alike (typosquatting) detection.

Attackers register domains that LOOK like a trusted brand:
    micros0ft.com      (zero instead of o)
    rnicrosoft.com     ("rn" looks like "m")
    paypa1.com         (one instead of l)
    paypal-secure.com  (real brand name, unrelated owner)
    xn--pypal-4ve.com  (punycode: non-Latin letters that look Latin)

These checks compare every domain in an email with a list of brands that
are often impersonated.
"""

import re
from functools import lru_cache
from pathlib import Path

# Second-level labels used under country codes, e.g. co.uk, gov.uk, com.au.
# (A full solution would use the Public Suffix List; this covers common cases.)
SECOND_LEVEL = {"co", "com", "gov", "ac", "org", "net", "edu", "nhs", "ltd", "plc", "sch", "police"}

HOMOGLYPHS = [("rn", "m"), ("vv", "w"), ("cl", "d"), ("0", "o"), ("1", "l"), ("3", "e"), ("5", "s"),
              ("@", "a"), ("4", "a"), ("7", "t"), ("8", "b"), ("|", "l"), ("!", "i")]


@lru_cache(maxsize=1)
def brands():
    """Return {brand keyword: set of its legitimate registrable domains}."""
    result = {}
    path = Path(__file__).with_name("brands.txt")
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        keyword, _, domains = line.partition(":")
        result[keyword.strip()] = {d.strip().lower() for d in domains.split(",") if d.strip()}
    return result


def registrable(domain):
    """'login.secure.paypal.co.uk' -> 'paypal.co.uk' (approximate eTLD+1)."""
    labels = domain.lower().strip(".").split(".")
    if len(labels) >= 3 and labels[-2] in SECOND_LEVEL and len(labels[-1]) == 2:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:])


def name_part(domain):
    """'paypal.co.uk' -> 'paypal'."""
    return registrable(domain).split(".")[0]


def normalise(text):
    text = text.lower()
    for fake, real in HOMOGLYPHS:
        text = text.replace(fake, real)
    return text


def levenshtein(a, b):
    """Number of single-character edits to turn a into b."""
    if len(a) < len(b):
        a, b = b, a
    previous = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        current = [i]
        for j, cb in enumerate(b, 1):
            current.append(min(previous[j] + 1, current[j - 1] + 1, previous[j - 1] + (ca != cb)))
        previous = current
    return previous[-1]


def is_legitimate(domain, brand):
    reg = registrable(domain)
    return reg in brands().get(brand, set())


def lookalike(domain):
    """Return (brand, reason) if the domain imitates a known brand, else None."""
    domain = domain.lower().strip(".")
    if not domain:
        return None
    reg = registrable(domain)
    label = reg.split(".")[0]
    for brand, legit in brands().items():
        if reg in legit:
            return None  # it IS the brand
    if label.startswith("xn--") or any(l.startswith("xn--") for l in domain.split(".")):
        return ("(unknown)", "uses punycode (xn--), which can hide look-alike foreign letters")
    norm = normalise(label)
    norm_full = normalise(domain)
    for brand in brands():
        if len(brand) < 4:
            continue
        if norm == brand and label != brand:
            return (brand, f"'{label}' is '{brand}' with look-alike characters swapped in")
        # One-letter typos only for longer names: 'apply' vs 'apple' would be a false alarm.
        if len(brand) >= 6 and levenshtein(norm, brand) == 1:
            return (brand, f"'{label}' is one letter away from '{brand}'")
        # Brand name at the start of a label: 'paypal-secure.com', 'login.paypal.verify.net'.
        # (Not anywhere inside it, or 'pineapple.com' would match 'apple'.)
        if re.search(rf"(^|[.\-]){re.escape(brand)}", norm_full):
            return (brand, f"contains the brand name '{brand}' but is not an official {brand} domain")
    return None
