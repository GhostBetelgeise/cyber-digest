"""Сводка в README: подсчёт, текст и подмена блока (без сети и нейросети)."""
from datetime import date

from models import Digest, DigestItem, Severity, Vulnerability
from readme_stats import (END_MARKER, START_MARKER, ReadmeStatsWriter, ReadmeUpdater,
                          StatsCalculator, StatsMarkdownRenderer, plural_days)


class FakeStore:
    def __init__(self, digests):
        self._d = {d.date: d for d in digests}

    def list_days(self):
        return sorted(self._d, reverse=True)

    def load(self, day):
        return self._d.get(day)


def item(link, category="уязвимости", source="BleepingComputer"):
    return DigestItem(source=source, title=link, link=link, summary="", category=category)


def vuln(cve, exploited=False, severity=Severity.HIGH, score=8.0):
    return Vulnerability(cve_id=cve, vendor="Acme", product="Gate", severity=severity,
                         cvss_score=score, exploited=exploited)


def store():
    return FakeStore([
        Digest("2026-12-01", items=[item("old")]),                       # вне недели
        Digest("2026-12-11", items=[item("a"), item("b", "утечки", "The Hacker News")],
               vulnerabilities=[vuln("CVE-1", exploited=True, severity=Severity.CRITICAL, score=9.8)]),
        Digest("2026-12-13", items=[item("b", "утечки", "The Hacker News"), item("c")],
               vulnerabilities=[vuln("CVE-1"), vuln("CVE-2")]),
    ])


def test_tracking_days_count_from_first_issue_including_today():
    s = StatsCalculator(store()).calculate(date(2026, 12, 15))
    assert s.first_day == date(2026, 12, 1)
    assert s.tracking_days == 15 and s.issues_total == 3


def test_week_window_and_dedup():
    s = StatsCalculator(store()).calculate(date(2026, 12, 15))
    assert s.week_start == date(2026, 12, 9)
    assert s.week_issues == 2
    assert s.week_items == 3                       # a, b, c: повтор b не считается дважды
    assert s.week_vulns == 2 and s.week_exploited == 1
    assert dict(s.categories) == {"уязвимости": 2, "утечки": 1}
    assert s.top_cves[0].cve_id == "CVE-1" and s.top_cves[0].exploited


def test_empty_store():
    s = StatsCalculator(FakeStore([])).calculate(date(2026, 12, 15))
    assert s.tracking_days == 0 and s.first_day is None
    assert "Выпусков пока нет" in StatsMarkdownRenderer().render(s)


def test_plural_days():
    assert [plural_days(n) for n in (1, 2, 5, 11, 21, 22, 112)] == [
        "1 день", "2 дня", "5 дней", "11 дней", "21 день", "22 дня", "112 дней"]


def test_render_has_days_and_nvd_links():
    text = StatsMarkdownRenderer().render(StatsCalculator(store()).calculate(date(2026, 12, 15)))
    assert "**15 дней** (с 01.12.2026)" in text
    assert "https://nvd.nist.gov/vuln/detail/CVE-1" in text
    assert text.startswith(START_MARKER) and text.endswith(END_MARKER)


def test_updater_replaces_inserts_and_is_idempotent(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# T\n\nintro\n\n## Откуда берутся данные\n\nх\n", encoding="utf-8")
    up = ReadmeUpdater(readme)
    block = f"{START_MARKER}\nA\n{END_MARKER}"
    assert up.update(block) is True
    text = readme.read_text(encoding="utf-8")
    assert text.index(START_MARKER) < text.index("## Откуда берутся данные")
    assert up.update(block) is False                       # то же самое: файл не меняется
    assert up.update(f"{START_MARKER}\nB\n{END_MARKER}") is True
    text = readme.read_text(encoding="utf-8")
    assert "B" in text and "\nA\n" not in text and text.count(START_MARKER) == 1


def test_writer_end_to_end(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# T\n", encoding="utf-8")
    writer = ReadmeStatsWriter(StatsCalculator(store()), StatsMarkdownRenderer(), ReadmeUpdater(readme))
    assert writer.write(date(2026, 12, 15)) is True
    assert writer.write(date(2026, 12, 15)) is False
    assert "15 дней" in readme.read_text(encoding="utf-8")
