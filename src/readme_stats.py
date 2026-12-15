"""Счётчик дней в README.

Раз в день после сборки выпуска строка между маркерами в README пересчитывается:
«Здесь информация о дайджесте за N дней». Дни считаются от самого раннего
выпуска в папке digests (и JSON, и старые Markdown) до сегодняшнего дня включительно.

Каждый класс отвечает за одно дело:
  * DigestArchive         находит даты выпусков в папке (только читает);
  * TrackingCalculator    считает период (дат не ищет, текста не строит);
  * TrackingRenderer      превращает период в строку Markdown;
  * ReadmeUpdater         подменяет блок в README (ничего не считает).
ReadmeStatsWriter только связывает их в один шаг запуска.
"""
from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import date, datetime, timezone
from pathlib import Path
from typing import Protocol

START_MARKER = "<!-- stats:start -->"
END_MARKER = "<!-- stats:end -->"
_DAY_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})\.(?:json|md)$")


class DaySource(Protocol):
    def days(self) -> list[date]: ...


class DigestArchive:
    """Даты выпусков по именам файлов вида ГГГГ-ММ-ДД.json и ГГГГ-ММ-ДД.md."""

    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def days(self) -> list[date]:
        if not self._dir.exists():
            return []
        found: set[date] = set()
        for path in self._dir.iterdir():
            match = _DAY_RE.match(path.name)
            if match is None:
                continue
            try:
                found.add(date.fromisoformat(match.group(1)))
            except ValueError:               # например 2026-13-45: пропускаем
                continue
        return sorted(found)


@dataclass(frozen=True)
class TrackingPeriod:
    first_day: date | None
    days: int                                # дней с первого выпуска, включая сегодня


class TrackingCalculator:
    def __init__(self, source: DaySource) -> None:
        self._source = source

    def calculate(self, today: date) -> TrackingPeriod:
        days = [d for d in self._source.days() if d <= today]
        if not days:
            return TrackingPeriod(None, 0)
        first = min(days)
        return TrackingPeriod(first, (today - first).days + 1)


def plural_days(n: int) -> str:
    """«1 день», «2 дня», «5 дней», «11 дней», «21 день»."""
    if 11 <= n % 100 <= 14:
        word = "дней"
    elif n % 10 == 1:
        word = "день"
    elif 2 <= n % 10 <= 4:
        word = "дня"
    else:
        word = "дней"
    return f"{n} {word}"


class TrackingRenderer:
    def render(self, period: TrackingPeriod) -> str:
        if period.first_day is None:
            text = "Выпусков пока нет: счётчик начнётся с первого запуска."
        else:
            text = (f"Здесь информация о дайджесте за **{plural_days(period.days)}** "
                    f"(с {period.first_day.strftime('%d.%m.%Y')}).")
        return f"{START_MARKER}\n{text}\n{END_MARKER}"


class ReadmeUpdater:
    """Заменяет блок между маркерами; если маркеров нет, дописывает блок в конец файла."""

    def __init__(self, path: Path) -> None:
        self._path = path

    def update(self, block: str) -> bool:
        """Возвращает True, если файл изменился."""
        text = self._path.read_text(encoding="utf-8")
        start, end = text.find(START_MARKER), text.find(END_MARKER)
        if 0 <= start < end:
            new = text[:start] + block + text[end + len(END_MARKER):]
        else:
            new = text.rstrip("\n") + "\n\n" + block + "\n"
        if new == text:
            return False
        self._path.write_text(new, encoding="utf-8")
        return True


class ReadmeStatsWriter:
    def __init__(self, calculator: TrackingCalculator, renderer: TrackingRenderer,
                 updater: ReadmeUpdater) -> None:
        self._calculator = calculator
        self._renderer = renderer
        self._updater = updater

    def write(self, today: date) -> bool:
        return self._updater.update(self._renderer.render(self._calculator.calculate(today)))


def main() -> int:
    """Запуск из GitHub Actions: пересчитать счётчик и записать его в README."""
    root = Path(__file__).resolve().parent.parent
    writer = ReadmeStatsWriter(
        TrackingCalculator(DigestArchive(root / "digests")),
        TrackingRenderer(),
        ReadmeUpdater(root / "README.md"),
    )
    changed = writer.write(datetime.now(timezone.utc).date())
    print("README обновлён" if changed else "README без изменений")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
