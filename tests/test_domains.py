import pytest

from phishscan.domains import levenshtein, lookalike, registrable


@pytest.mark.parametrize("domain,expected", [
    ("login.secure.paypal.co.uk", "paypal.co.uk"),
    ("mail.google.com", "google.com"),
    ("www.hmrc.gov.uk", "hmrc.gov.uk"),
    ("evil.example", "evil.example"),
])
def test_registrable(domain, expected):
    assert registrable(domain) == expected


@pytest.mark.parametrize("domain", [
    "micros0ft.com",            # zero for o
    "rnicrosoft.com",           # rn looks like m
    "paypa1.com",               # one for l
    "amazom.co.uk",             # one letter off
    "paypal-secure-login.example",
    "microsoft.com.account-verify.example",
    "xn--pypal-4ve.com",        # punycode
])
def test_lookalikes_caught(domain):
    assert lookalike(domain) is not None


@pytest.mark.parametrize("domain", [
    "microsoft.com", "login.microsoftonline.com", "paypal.co.uk", "www.amazon.co.uk",
    "pineapple.com",            # contains 'apple' but is not imitating it
    "apply.com",                # one letter from 'apple', but too short a brand to judge
    "cardiffmet.ac.uk", "bbc.co.uk",
])
def test_legitimate_and_unrelated_domains_not_flagged(domain):
    assert lookalike(domain) is None


def test_levenshtein():
    assert levenshtein("paypal", "paypai") == 1
    assert levenshtein("kitten", "sitting") == 3
