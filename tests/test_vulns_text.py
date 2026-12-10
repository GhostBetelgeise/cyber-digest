from datetime import date

from fakes import KEV_DATA, KEV_URL, NVD_URL, FakeChat, FakeHttp
from vulns import (DescriptionTranslator, KevClient, NvdClient, VulnerabilityCollector,
                   clean_description, shorten_description)

CISCO = (
    "A vulnerability in the Anti-Spam engine of Cisco AsyncOS Software could allow an "
    "unauthenticated, remote attacker to execute arbitrary commands with root privileges.\r\n\r\n"
    "This vulnerability is due to insufficient protections in the email headers parsing logic. "
    + "An attacker could exploit this vulnerability by sending a crafted email message. " * 6
    + "Note: Cisco has assigned this security advisory a Security Impact Rating (SIR) of Critical "
    "rather than Medium as the score indicates. The overall impact is the result of a chain of "
    "weaknesses that, if combined,&nbsp;could result in privilege escalation to root."
)


class RecordingChat:
    """Запоминает, что ей отправили, и отвечает заданным текстом."""

    def __init__(self, answer):
        self.answer, self.seen = answer, []

    def complete(self, system, user, max_tokens):
        self.seen.append((user, max_tokens))
        return self.answer


def nvd_record(description, score=6.5, label="MEDIUM"):
    return {"vulnerabilities": [{"cve": {
        "id": "CVE-2026-131530",
        "descriptions": [{"lang": "en", "value": description}],
        "metrics": {"cvssMetricV31": [
            {"type": "Primary", "cvssData": {"baseScore": score, "baseSeverity": label}}]},
        "references": [],
    }}]}


def collector_for(description, chat):
    http = FakeHttp({KEV_URL: KEV_DATA, (NVD_URL, "CVE-2026-131530"): nvd_record(description)})
    return VulnerabilityCollector(
        KevClient(http, KEV_URL), NvdClient(http, NVD_URL, sleep=lambda s: None),
        DescriptionTranslator(chat), max_items=10)


def test_clean_description_removes_entities_and_line_breaks():
    assert clean_description("a&nbsp;b\r\n\r\nc  d") == "a b c d"


def test_shorten_description_cuts_on_sentence_boundary_within_limit():
    short = shorten_description(CISCO)
    assert len(short) <= 600 and short.endswith(".")
    assert short.startswith("A vulnerability in the Anti-Spam engine")
    assert shorten_description("Short text.") == "Short text."


def test_translator_sends_short_text_and_bigger_token_budget():
    chat = RecordingChat("Перевод на русский.")
    assert DescriptionTranslator(chat).translate(CISCO) == "Перевод на русский."
    sent, tokens = chat.seen[0]
    assert len(sent) <= 600 and tokens >= 600


def test_translator_falls_back_when_answer_is_empty_or_not_russian():
    for answer in ("", "Still English."):
        result = DescriptionTranslator(FakeChat(answer)).translate("Code injection.&nbsp;Bad.")
        assert result == "Code injection. Bad."


def test_vendor_severity_note_added_when_vendor_rates_higher_than_nvd():
    row = collector_for(CISCO, FakeChat("Перевод.")).collect({}, date(2026, 12, 9)).vulnerabilities[0]
    assert row.description.startswith("Перевод.")
    assert "«критическая»" in row.description and "NVD" in row.description


def test_no_note_when_vendor_rating_is_not_higher():
    text = "Some flaw. Security Impact Rating (SIR) of Medium as the score indicates."
    row = collector_for(text, FakeChat("Перевод.")).collect({}, date(2026, 12, 9)).vulnerabilities[0]
    assert row.description == "Перевод."
