import pytest

from nightwatch.enrichment import Enricher
from nightwatch.phishing.analyzer import analyze_email, levenshtein, lookalike_of
from nightwatch.storage import Store

from .conftest import ROOT

SAMPLES = ROOT / "samples" / "phishing"


@pytest.fixture(scope="module")
def enricher():
    from nightwatch.enrichment.intel import LocalIntel
    return Enricher(Store(":memory:"), providers=[LocalIntel()])


def analyze(name, enricher):
    return analyze_email((SAMPLES / name).read_bytes(), enricher=enricher)


def test_macro_invoice_is_phishing(enricher):
    r = analyze("01_invoice_macro.eml", enricher)
    assert r["verdict"] == "phishing"
    titles = {f["title"] for f in r["findings"]}
    assert {"SPF fail", "DMARC fail", "Lookalike sender domain", "Dangerous attachment type",
            "Reply-To points elsewhere"} <= titles
    assert r["attachments"][0]["filename"] == "Faktura_2026-1187.docm"


def test_credential_harvest_with_valid_spf_is_still_phishing(enricher):
    r = analyze("02_m365_credential_harvest.eml", enricher)
    assert r["authentication"]["spf"] == "pass"   # attacker's own domain authenticates fine
    assert r["verdict"] == "phishing"
    assert any("link text shows login.microsoftonline.com" in f["detail"] for f in r["findings"])


def test_legit_newsletter_is_benign(enricher):
    r = analyze("03_legit_newsletter.eml", enricher)
    assert r["verdict"] == "likely_benign" and r["score"] < 35


def test_lookalikes():
    assert levenshtein("kitten", "sitting") == 3
    assert lookalike_of("acme-logistlcs.example") == "acme-logistics.example"
    assert lookalike_of("paypa1.com") == "paypal.com"
    assert lookalike_of("login.microsoftonline.com") is None
    assert lookalike_of("outlook.office365.com") is None
    assert lookalike_of("xn--pple-43d.com") == "punycode / IDN homograph"
