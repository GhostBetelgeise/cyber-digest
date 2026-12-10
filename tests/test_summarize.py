from fakes import FakeChat
from models import Article
from summarize import ArticleSummarizer

ART = Article("BC", "Cisco flaw CVE-2026-131530", "http://x", "Details about CVE-2026-131530 exploited.")


def test_good_answer_with_extra_text_is_parsed_and_validated():
    answer = ('Вот ответ: {"summary": "Кратко.", "category": "Уязвимости", '
              '"cves": ["cve-2026-131530", "CVE-2099-0001"], "importance": 9}')
    item = ArticleSummarizer(FakeChat(answer)).summarize(ART)
    assert item.category == "уязвимости"
    assert item.importance == 5                      # ограничено сверху
    assert item.cves == ["CVE-2026-131530"]          # выдуманный CVE отброшен


def test_unknown_category_and_bad_importance_get_defaults():
    item = ArticleSummarizer(FakeChat('{"summary": "ок", "category": "что-то", "importance": "много"}')).summarize(ART)
    assert item.category == "прочее" and item.importance == 1


def test_api_error_or_garbage_returns_none_and_counts():
    s = ArticleSummarizer(FakeChat(error=RuntimeError("boom")))
    assert s.summarize(ART) is None
    s2 = ArticleSummarizer(FakeChat("не json"))
    assert s2.summarize(ART) is None
    assert s.stats.failed == 1 and s2.stats.failed == 1
    assert ArticleSummarizer(FakeChat('{"summary": ""}')).summarize(ART) is None
