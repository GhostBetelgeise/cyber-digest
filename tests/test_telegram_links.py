from models import DigestItem, Severity, Vulnerability
from telegram_publisher import TelegramPublisher


def make():
    sent = []
    publisher = TelegramPublisher("1:x", "@chan", "https://example.org/site/",
                                  post=lambda url, payload: sent.append(payload) or {"ok": True}, sleep=lambda s: None)
    return publisher, sent


def vuln(urls):
    return Vulnerability("CVE-2026-7", "Acme", "Gate", "", Severity.HIGH, 8.1, True, advisory_urls=urls)


def test_cve_links_to_vendor_advisory_or_nvd_and_ignores_unsafe_urls():
    publisher, sent = make()
    publisher.publish("2026-12-10", [], [vuln(["javascript:alert(1)", "https://vendor.test/fix"])])
    assert '<a href="https://vendor.test/fix"><b>CVE-2026-7</b></a>' in sent[0]["text"]
    publisher.publish("2026-12-10", [], [vuln([])])
    assert '<a href="https://nvd.nist.gov/vuln/detail/CVE-2026-7"><b>CVE-2026-7</b></a>' in sent[1]["text"]
    assert "javascript:" not in sent[0]["text"]


def test_news_keep_original_link_and_drop_remarks_about_the_article():
    publisher, sent = make()
    news = DigestItem("S", "Заголовок", "https://orig.test/a", "Суть новости. В тексте не указаны детали.", importance=4)
    publisher.publish("2026-12-10", [news], [])
    text = sent[0]["text"]
    assert '<a href="https://orig.test/a">Заголовок</a>' in text
    assert "Суть новости." in text and "не указаны" not in text
