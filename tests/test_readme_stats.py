"""Счётчик дней в README: поиск дат, подсчёт, текст и подмена блока (без сети)."""
from datetime import date

from readme_stats import (END_MARKER, START_MARKER, DigestArchive, ReadmeStatsWriter, ReadmeUpdater,
                          TrackingCalculator, TrackingPeriod, TrackingRenderer, plural_days)


class FakeSource:
    def __init__(self, *days):
        self._days = list(days)

    def days(self):
        return self._days


def test_archive_reads_json_and_old_markdown_and_ignores_other_files(tmp_path):
    for name in ("2026-12-08.md", "2026-12-10.json", "2026-12-10.md", "seen.json",
                 "state.json", ".gitkeep", "2026-13-45.json"):
        (tmp_path / name).write_text("x", encoding="utf-8")
    assert DigestArchive(tmp_path).days() == [date(2026, 12, 8), date(2026, 12, 10)]


def test_archive_missing_folder(tmp_path):
    assert DigestArchive(tmp_path / "нет").days() == []


def test_days_count_includes_first_and_today():
    calc = TrackingCalculator(FakeSource(date(2026, 12, 8), date(2026, 12, 10)))
    assert calc.calculate(date(2026, 12, 15)) == TrackingPeriod(date(2026, 12, 8), 8)
    assert calc.calculate(date(2026, 12, 8)).days == 1


def test_future_issues_are_ignored_and_empty_archive():
    assert TrackingCalculator(FakeSource(date(2027, 1, 1))).calculate(date(2026, 12, 15)).days == 0
    assert TrackingCalculator(FakeSource()).calculate(date(2026, 12, 15)).first_day is None


def test_plural_days():
    assert [plural_days(n) for n in (1, 2, 5, 11, 21, 22, 25, 112)] == [
        "1 день", "2 дня", "5 дней", "11 дней", "21 день", "22 дня", "25 дней", "112 дней"]


def test_render_text():
    text = TrackingRenderer().render(TrackingPeriod(date(2026, 11, 20), 26))
    assert text == (f"{START_MARKER}\nЗдесь информация о дайджесте за **26 дней** "
                    f"(с 20.11.2026).\n{END_MARKER}")
    assert "пока нет" in TrackingRenderer().render(TrackingPeriod(None, 0))


def test_updater_replaces_appends_and_is_idempotent(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# T\n\nописание\n", encoding="utf-8")
    up = ReadmeUpdater(readme)
    assert up.update(f"{START_MARKER}\nA\n{END_MARKER}") is True      # маркеров не было: дописали
    assert up.update(f"{START_MARKER}\nA\n{END_MARKER}") is False     # то же самое: файл не меняется
    assert up.update(f"{START_MARKER}\nB\n{END_MARKER}") is True
    text = readme.read_text(encoding="utf-8")
    assert "B" in text and "\nA\n" not in text and text.count(START_MARKER) == 1
    assert text.startswith("# T\n\nописание")


def test_writer_end_to_end(tmp_path):
    readme = tmp_path / "README.md"
    readme.write_text("# T\n", encoding="utf-8")
    writer = ReadmeStatsWriter(TrackingCalculator(FakeSource(date(2026, 12, 8))),
                               TrackingRenderer(), ReadmeUpdater(readme))
    assert writer.write(date(2026, 12, 15)) is True
    assert writer.write(date(2026, 12, 15)) is False
    assert "за **8 дней**" in readme.read_text(encoding="utf-8")
    assert writer.write(date(2026, 12, 16)) is True                       # на следующий день счётчик растёт
    assert "за **9 дней**" in readme.read_text(encoding="utf-8")
