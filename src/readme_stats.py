"""Сводка за неделю в README.

Раз в день после сборки выпуска блок между маркерами в README пересчитывается
из сохранённых выпусков digests/*.json: сколько дней ведётся отслеживание,
сколько материалов за неделю, главные темы, источники и самые опасные CVE.

Три класса, каждый отвечает за одно дело:
  * StatsCalculator       считает цифры (читает выпуски, текст не строит);
  * StatsMarkdownRenderer превращает цифры в Markdown (файлы не трогает);
  * ReadmeUpdater         подменяет блок в README (ничего не считает).
ReadmeStatsWriter только связывает их в один шаг запуска.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field
from datetime import date, datetime, timedelta, timezone
from pathlib import Path
from typing import Protocol

from models import Digest, Vulnerability

START_MARKER = "<!-- stats:start -->"
END_MARKER = "<!-- stats:end -->"
NVD_URL = "https://nvd.nist.gov/vuln/detail/"
_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class DigestStore(Protocol):
    """Что нужно от хранилища выпусков (его даёт DigestRepository)."""

    def list_days(self) -> list[str]: ...

    def load(self, day: str) -> Digest | None: ...


@dataclass(frozen=True)
class CveEntry:
    cve_id: str
    product: str
    severity: str
    cvss_score: float | None
    exploited: bool


@dataclass(frozen=True)
class WeeklyStats:
    today: date
    first_day: date | None
    tracking_days: int                       # дней с первого выпуска, включая сегодня
    issues_total: int                        # сколько выпусков сохранено за всё время
    week_start: date
    week_issues: int
    week_items: int
    week_vulns: int
    week_exploited: int
    categories: list[tuple[str, int]] = field(default_factory=list)
    sources: list[tuple[str, int]] = field(default_factory=list)
    top_cves: list[CveEntry] = field(default_factory=list)


class StatsCalculator:
    def __init__(self, store: DigestStore, week_days: int = 7, top_n: int = 5) -> None:
        self._store = store
        self._week_days = week_days
        self._top_n = top_n

    def calculate(self, today: date) -> WeeklyStats:
        days = sorted(date.fromisoformat(d) for d in self._store.list_days() if _DAY_RE.match(d))
        days = [d for d in days if d <= today]
        first = days[0] if days else None
        week_start = today - timedelta(days=self._week_days - 1)

        items: dict[str, tuple[str, str]] = {}   # ссылка -> (категория, источник): повтор считаем один раз
        vulns: dict[str, Vulnerability] = {}
        week_issues = 0
        for day in (d for d in days if d >= week_start):
            digest = self._store.load(day.isoformat())
            if digest is None:
                continue
            week_issues += 1
            for item in digest.items:
                items.setdefault(item.link, (item.category, item.source))
            for vuln in digest.vulnerabilities:
                old = vulns.get(vuln.cve_id)
                if old is None or vuln.sort_key() < old.sort_key():
                    vulns[vuln.cve_id] = vuln

        ranked = sorted(vulns.values(), key=Vulnerability.sort_key)
        return WeeklyStats(
            today=today, first_day=first,
            tracking_days=(today - first).days + 1 if first else 0,
            issues_total=len(days), week_start=week_start, week_issues=week_issues,
            week_items=len(items), week_vulns=len(vulns),
            week_exploited=sum(1 for v in vulns.values() if v.exploited),
            categories=Counter(c for c, _ in items.values()).most_common(5),
            sources=Counter(s for _, s in items.values()).most_common(5),
            top_cves=[
                CveEntry(v.cve_id, v.product_display, v.severity.label, v.cvss_score, v.exploited)
                for v in ranked[: self._top_n]
            ],
        )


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


def _fmt(d: date) -> str:
    return d.strftime("%d.%m.%Y")


class StatsMarkdownRenderer:
    def render(self, s: WeeklyStats) -> str:
        lines = [START_MARKER, "## Статистика", ""]
        if s.first_day is None:
            lines += ["Выпусков пока нет, отслеживание начнётся с первого запуска.", "", END_MARKER]
            return "\n".join(lines)

        lines += [
            f"Отслеживание ведётся **{plural_days(s.tracking_days)}** (с {_fmt(s.first_day)}), "
            f"выпусков сохранено: {s.issues_total}. Обновлено {_fmt(s.today)} (UTC).",
            "",
            f"### За неделю ({_fmt(s.week_start)} – {_fmt(s.today)})",
            "",
            "| Показатель | Значение |",
            "|---|---|",
            f"| Выпусков | {s.week_issues} |",
            f"| Новостей | {s.week_items} |",
            f"| Уязвимостей в таблице | {s.week_vulns} |",
            f"| Из них эксплуатируются | {s.week_exploited} |",
            "",
        ]
        if s.categories:
            lines += ["Главные темы: " + ", ".join(f"{name} ({n})" for name, n in s.categories) + ".", ""]
        if s.sources:
            lines += ["Источники: " + ", ".join(f"{name} ({n})" for name, n in s.sources) + ".", ""]
        if s.top_cves:
            lines += ["Самые опасные CVE недели (ссылки ведут в NVD):", "",
                      "| CVE | Продукт | Опасность | CVSS | Эксплуатируется |", "|---|---|---|---|---|"]
            for c in s.top_cves:
                score = f"{c.cvss_score:.1f}" if c.cvss_score is not None else "нет данных"
                lines.append(f"| [{c.cve_id}]({NVD_URL}{c.cve_id}) | {c.product} | {c.severity} | "
                             f"{score} | {'да' if c.exploited else 'нет'} |")
            lines.append("")
        lines.append(END_MARKER)
        return "\n".join(lines)


class ReadmeUpdater:
    """Заменяет блок между маркерами; если маркеров нет, вставляет блок перед нужным разделом."""

    def __init__(self, path: Path, insert_before: str = "## Откуда берутся данные") -> None:
        self._path = path
        self._insert_before = insert_before

    def update(self, block: str) -> bool:
        """Возвращает True, если файл изменился."""
        text = self._path.read_text(encoding="utf-8")
        start, end = text.find(START_MARKER), text.find(END_MARKER)
        if 0 <= start < end:
            new = text[:start] + block + text[end + len(END_MARKER):]
        elif self._insert_before in text:
            new = text.replace(self._insert_before, block + "\n\n" + self._insert_before, 1)
        else:
            new = text.rstrip("\n") + "\n\n" + block + "\n"
        if new == text:
            return False
        self._path.write_text(new, encoding="utf-8")
        return True


class ReadmeStatsWriter:
    def __init__(self, calculator: StatsCalculator, renderer: StatsMarkdownRenderer,
                 updater: ReadmeUpdater) -> None:
        self._calculator = calculator
        self._renderer = renderer
        self._updater = updater

    def write(self, today: date) -> bool:
        return self._updater.update(self._renderer.render(self._calculator.calculate(today)))


def main() -> int:
    """Запуск из GitHub Actions: пересчитать сводку и записать её в README."""
    from storage import DigestRepository

    root = Path(__file__).resolve().parent.parent
    writer = ReadmeStatsWriter(
        StatsCalculator(DigestRepository(root / "digests")),
        StatsMarkdownRenderer(),
        ReadmeUpdater(root / "README.md"),
    )
    changed = writer.write(datetime.now(timezone.utc).date())
    print("README обновлён" if changed else "README без изменений")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
