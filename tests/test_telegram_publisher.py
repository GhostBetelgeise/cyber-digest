import logging

import requests

from models import DigestItem, Severity, Vulnerability
from telegram_publisher import TelegramPublisher

SITE = "https://example.org/site/"


def make(responses=None, **kwargs):
    """Публикатор с заглушками вместо сети и ожидания; возвращает его и списки отправленного."""
    sent, sleeps, queue = [], [], list(responses or [])

    def post(url, payload):
        sent.append((url, payload))
        result = queue.pop(0) if queue else {"ok": True}
        if isinstance(result, Exception):
            raise result
        return result

    return TelegramPublisher("123:SECRET", "@chan", SITE, post=post, sleep=sleeps.append, **kwargs), sent, sleeps


def news(title="Title", importance=3, summary="Первое предложение. Второе предложение."):
    return DigestItem(source="S", title=title, link=f"https://x.test/{title}", summary=summary, importance=importance)


def vuln(cve="CVE-2026-1", score=9.8, severity=Severity.CRITICAL):
    return Vulnerability(cve_id=cve, vendor="Acme", product="Gate", severity=severity,
                         cvss_score=score, exploited=True)


def test_post_has_header_top_news_vulnerabilities_and_site_link():
    publisher, sent, _ = make()
    assert publisher.publish("2026-12-10", [news("Low", 1), news("Top", 5)], [vuln()])
    assert len(sent) == 1
    text = sent[0][1]["text"]
    assert "10.12.2026" in text and "Новостей: 2" in text
    assert text.index("Top") < text.index("Low")
    assert "Первое предложение." in text and "Второе" not in text
    assert "CVE-2026-1" in text and "Критическая (9.8)" in text and "эксплуатируется" in text
    assert f"{SITE}2026-12-10.html" in text


def test_request_targets_channel_with_html_and_without_link_previews():
    publisher, sent, _ = make()
    publisher.publish("2026-12-10", [news()], [])
    url, payload = sent[0]
    assert url.endswith("/sendMessage") and "123:SECRET" in url
    assert payload["chat_id"] == "@chan" and payload["parse_mode"] == "HTML"
    assert payload["link_preview_options"] == {"is_disabled": True}


def test_html_in_titles_is_escaped():
    publisher, sent, _ = make()
    publisher.publish("2026-12-10", [news("A <b>&</b> B")], [])
    assert "A &lt;b&gt;&amp;&lt;/b&gt; B" in sent[0][1]["text"]


def test_only_top_items_are_listed_and_the_rest_are_counted():
    publisher, sent, _ = make(top_news=2)
    publisher.publish("2026-12-10", [news(f"N{i}", i) for i in range(1, 5)], [])
    text = sent[0][1]["text"]
    assert "N4" in text and "N3" in text and "N2" not in text
    assert "новостей: 2" in text


def test_long_post_is_split_into_messages_within_telegram_limit():
    publisher, sent, _ = make(top_news=40)
    long_summary = "Слово " * 40 + "."
    publisher.publish("2026-12-10", [news(f"N{i}", 3, long_summary) for i in range(40)], [])
    assert len(sent) > 1
    assert all(len(p["text"]) <= 4096 for _, p in sent)


def test_nothing_to_publish_sends_nothing():
    publisher, sent, _ = make()
    assert publisher.publish("2026-12-10", [], []) is False
    assert sent == []


def test_telegram_error_returns_false_and_hides_token(caplog):
    publisher, _, _ = make([{"ok": False, "error_code": 403, "description": "Forbidden: bot 123:SECRET is not a member"}])
    with caplog.at_level(logging.WARNING):
        assert publisher.publish("2026-12-10", [news()], []) is False
    assert "403" in caplog.text and "SECRET" not in caplog.text


def test_network_error_returns_false_and_hides_token(caplog):
    publisher, _, _ = make([requests.ConnectionError("failed: /bot123:SECRET/sendMessage")])
    with caplog.at_level(logging.WARNING):
        assert publisher.publish("2026-12-10", [news()], []) is False
    assert "SECRET" not in caplog.text


def test_too_many_requests_waits_and_retries_once():
    publisher, sent, sleeps = make([{"ok": False, "error_code": 429, "parameters": {"retry_after": 3}}])
    assert publisher.publish("2026-12-10", [news()], []) is True
    assert len(sent) == 2 and sleeps == [3]


def test_from_env_is_disabled_without_settings_and_enabled_with_them(monkeypatch):
    monkeypatch.delenv("TELEGRAM_BOT_TOKEN", raising=False)
    monkeypatch.delenv("TELEGRAM_CHAT_ID", raising=False)
    assert TelegramPublisher.from_env(SITE) is None
    monkeypatch.setenv("TELEGRAM_BOT_TOKEN", "1:x")
    monkeypatch.setenv("TELEGRAM_CHAT_ID", "@chan")
    assert isinstance(TelegramPublisher.from_env(SITE), TelegramPublisher)
