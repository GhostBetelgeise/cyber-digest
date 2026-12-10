"""Модели данных дайджеста.

Здесь нет ни сети, ни файлов, ни нейросети: только описание того, из чего
состоит выпуск. Остальные модули обмениваются именно этими объектами.
Любую модель можно превратить в словарь (to_dict) и обратно (from_dict), чтобы
хранить выпуск в JSON. Из этого JSON потом строятся и страница сайта, и
Markdown, и лента для бегущей строки (и позже английская версия).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Iterable

# Фиксированный порядок категорий: выпуск всегда выглядит одинаково.
CATEGORY_ORDER = ("уязвимости", "утечки", "вредоносное ПО", "APT", "регуляторика", "прочее")
DEFAULT_CATEGORY = "прочее"


class Severity(str, Enum):
    """Степень опасности уязвимости по шкале CVSS."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    NONE = "none"
    UNKNOWN = "unknown"

    @property
    def label(self) -> str:
        """Название по-русски для показа читателю."""
        return _SEVERITY_LABELS[self]

    @property
    def rank(self) -> int:
        """Число для сортировки: чем больше, тем опаснее."""
        return _SEVERITY_RANKS[self]

    @classmethod
    def from_cvss_score(cls, score: float | None) -> "Severity":
        """Переводит балл CVSS в уровень по стандартным порогам (9.0 / 7.0 / 4.0 / 0.1)."""
        if score is None:
            return cls.UNKNOWN
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score >= 0.1:
            return cls.LOW
        return cls.NONE

    @classmethod
    def parse(cls, value: str | None) -> "Severity":
        """Разбирает текстовый уровень вроде «CRITICAL»; незнакомое значение даёт UNKNOWN."""
        try:
            return cls((value or "").strip().lower())
        except ValueError:
            return cls.UNKNOWN


_SEVERITY_LABELS = {
    Severity.CRITICAL: "Критическая",
    Severity.HIGH: "Высокая",
    Severity.MEDIUM: "Средняя",
    Severity.LOW: "Низкая",
    Severity.NONE: "Нет риска",
    Severity.UNKNOWN: "Не оценена",
}
_SEVERITY_RANKS = {
    Severity.CRITICAL: 5, Severity.HIGH: 4, Severity.MEDIUM: 3,
    Severity.LOW: 2, Severity.NONE: 1, Severity.UNKNOWN: 0,
}


@dataclass(frozen=True)
class Article:
    """Статья, только что прочитанная из RSS (ещё без резюме)."""

    source: str
    title: str
    link: str
    text: str
    published: datetime | None = None


@dataclass
class DigestItem:
    """Новость в выпуске: статья плюс резюме от нейросети."""

    source: str
    title: str
    link: str
    summary: str
    category: str = DEFAULT_CATEGORY
    importance: int = 1                      # от 1 (мелочь) до 5 (критично)
    cves: list[str] = field(default_factory=list)
    published: str | None = None             # время публикации в формате ISO

    def to_dict(self) -> dict[str, Any]:
        return {
            "source": self.source, "title": self.title, "link": self.link,
            "summary": self.summary, "category": self.category,
            "importance": self.importance, "cves": list(self.cves),
            "published": self.published,
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "DigestItem":
        return cls(
            source=data.get("source", ""), title=data.get("title", ""),
            link=data.get("link", ""), summary=data.get("summary", ""),
            category=data.get("category", DEFAULT_CATEGORY),
            importance=int(data.get("importance", 1) or 1),
            cves=list(data.get("cves", [])), published=data.get("published"),
        )


@dataclass
class Vulnerability:
    """Строка таблицы уязвимостей: данные берутся из CISA KEV и NVD, а не придумываются."""

    cve_id: str
    vendor: str = ""
    product: str = ""
    description: str = ""                    # по-русски, если перевод удался
    severity: Severity = Severity.UNKNOWN
    cvss_score: float | None = None
    exploited: bool = False                  # есть в каталоге CISA KEV (эксплуатируется)
    ransomware: bool = False                 # используется в кампаниях вымогателей
    kev_date_added: str | None = None
    due_date: str | None = None              # срок устранения по требованию CISA
    remediation: str = ""                    # короткий текст «как исправить»
    advisory_urls: list[str] = field(default_factory=list)  # бюллетени вендора

    @property
    def product_display(self) -> str:
        """«Вендор Продукт» или прочерк, если продукт неизвестен."""
        text = " ".join(part for part in (self.vendor, self.product) if part)
        return text or "не указан"

    def to_dict(self) -> dict[str, Any]:
        return {
            "cve_id": self.cve_id, "vendor": self.vendor, "product": self.product,
            "description": self.description, "severity": self.severity.value,
            "cvss_score": self.cvss_score, "exploited": self.exploited,
            "ransomware": self.ransomware, "kev_date_added": self.kev_date_added,
            "due_date": self.due_date, "remediation": self.remediation,
            "advisory_urls": list(self.advisory_urls),
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Vulnerability":
        return cls(
            cve_id=data.get("cve_id", ""), vendor=data.get("vendor", ""),
            product=data.get("product", ""), description=data.get("description", ""),
            severity=Severity.parse(data.get("severity")),
            cvss_score=data.get("cvss_score"), exploited=bool(data.get("exploited", False)),
            ransomware=bool(data.get("ransomware", False)),
            kev_date_added=data.get("kev_date_added"), due_date=data.get("due_date"),
            remediation=data.get("remediation", ""),
            advisory_urls=list(data.get("advisory_urls", [])),
        )

    def sort_key(self) -> tuple:
        """Сначала эксплуатируемые, затем по опасности, затем по баллу CVSS."""
        return (not self.exploited, -self.severity.rank, -(self.cvss_score or 0.0), self.cve_id)


@dataclass
class Digest:
    """Один выпуск за день: новости, таблица уязвимостей и предупреждения о сбоях."""

    date: str                                # «ГГГГ-ММ-ДД» по UTC
    items: list[DigestItem] = field(default_factory=list)
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    generated_at: str = ""

    SCHEMA_VERSION = 1

    def items_by_category(self) -> list[tuple[str, list[DigestItem]]]:
        """Новости, сгруппированные в фиксированном порядке; внутри группы важные сверху."""
        groups: dict[str, list[DigestItem]] = {}
        for item in self.items:
            groups.setdefault(item.category, []).append(item)
        known = [c for c in CATEGORY_ORDER if c in groups]
        extra = sorted(c for c in groups if c not in CATEGORY_ORDER)
        return [(c, sorted(groups[c], key=lambda i: -i.importance)) for c in known + extra]

    def merge(self, newer: "Digest") -> "Digest":
        """Объединяет выпуск с более свежим за тот же день (повторный запуск не затирает старое)."""
        items = {i.link: i for i in self.items}
        items.update({i.link: i for i in newer.items})

        vulns = {v.cve_id: v for v in self.vulnerabilities}
        for fresh in newer.vulnerabilities:
            old = vulns.get(fresh.cve_id)
            if old is not None:                       # признаки эксплуатации не теряем
                fresh.exploited = fresh.exploited or old.exploited
                fresh.ransomware = fresh.ransomware or old.ransomware
            vulns[fresh.cve_id] = fresh

        warnings = list(dict.fromkeys(self.warnings + newer.warnings))
        return Digest(
            date=self.date, items=list(items.values()),
            vulnerabilities=sorted(vulns.values(), key=Vulnerability.sort_key),
            warnings=warnings, generated_at=newer.generated_at or self.generated_at,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema": self.SCHEMA_VERSION, "date": self.date,
            "generated_at": self.generated_at, "warnings": list(self.warnings),
            "items": [i.to_dict() for i in self.items],
            "vulnerabilities": [v.to_dict() for v in self.vulnerabilities],
        }

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "Digest":
        return cls(
            date=data.get("date", ""), generated_at=data.get("generated_at", ""),
            warnings=list(data.get("warnings", [])),
            items=[DigestItem.from_dict(i) for i in data.get("items", [])],
            vulnerabilities=[Vulnerability.from_dict(v) for v in data.get("vulnerabilities", [])],
        )


def unique_preserving_order(values: Iterable[str]) -> list[str]:
    """Убирает повторы, сохраняя порядок первого появления."""
    return list(dict.fromkeys(values))
