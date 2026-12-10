"""Таблица уязвимостей.

Главный принцип: факты о CVE берём из официальных баз, а не из ответа
нейросети.
  * CISA KEV   - каталог уязвимостей, которые эксплуатируются в реальных атаках
                 (вендор, продукт, описание, срок устранения, бюллетень вендора);
  * NVD (NIST) - официальный балл CVSS и ссылки на исправления.
Нейросеть используется только для перевода готового описания на русский.
Если одна из баз недоступна, выпуск всё равно выходит, а в предупреждения
записывается, чего не хватало.
"""
from __future__ import annotations

import html
import logging
import re
import time
from dataclasses import dataclass, field
from datetime import date
from typing import Callable, Mapping

from http_client import HttpClient, HttpError
from llm import ChatClient
from models import Severity, Vulnerability, unique_preserving_order

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)
_URL_RE = re.compile(r"https?://[^\s;,]+")
# Эти адреса есть почти в каждой записи KEV и не являются бюллетенем вендора.
_GENERIC_HOSTS = ("cisa.gov", "nvd.nist.gov")
_PATCH_TAGS = {"Patch", "Vendor Advisory", "Mitigation"}
_SENTENCE_END_RE = re.compile(r"(?<=[.!?])\s+")
_CYRILLIC_RE = re.compile(r"[а-яё]", re.IGNORECASE)
# Некоторые вендоры (например, Cisco) пишут в описании свой уровень опасности, отличный от оценки CVSS.
_VENDOR_RATING_RE = re.compile(r"Security Impact Rating \(SIR\) of (Critical|High|Medium|Low)", re.IGNORECASE)


def extract_cve_ids(*texts: str) -> list[str]:
    """Находит все номера CVE в текстах; повторы убираются, регистр приводится к верхнему."""
    found: list[str] = []
    for text in texts:
        found += [m.upper() for m in CVE_RE.findall(text or "")]
    return unique_preserving_order(found)


def clean_description(text: str) -> str:
    """Убирает HTML-сущности (например, &nbsp;), переводы строк и лишние пробелы."""
    return " ".join(html.unescape(text or "").replace("\xa0", " ").split())


def shorten_description(text: str, max_chars: int = 600) -> str:
    """Оставляет первые предложения описания, пока они помещаются в лимит.

    Длинные описания (у Cisco до двух тысяч символов) нейросеть переводила плохо,
    а для таблицы хватает сути в нескольких предложениях.
    """
    text = clean_description(text)
    if len(text) <= max_chars:
        return text
    result = ""
    for sentence in _SENTENCE_END_RE.split(text):
        if result and len(result) + len(sentence) + 1 > max_chars:
            break
        result = f"{result} {sentence}".strip()
    return result[:max_chars] if len(result) > max_chars else result


# ---------------------------------------------------------------- CISA KEV

@dataclass(frozen=True)
class KevEntry:
    """Одна запись каталога CISA KEV."""

    cve_id: str
    vendor: str
    product: str
    description: str
    date_added: str
    due_date: str
    notes: str
    ransomware: bool

    @property
    def advisory_urls(self) -> list[str]:
        """Ссылки на бюллетени вендора из поля notes (без общих ссылок CISA и NVD)."""
        urls = [u.rstrip(").") for u in _URL_RE.findall(self.notes or "")]
        return [u for u in urls if not any(h in u for h in _GENERIC_HOSTS)]


class KevClient:
    def __init__(self, http: HttpClient, url: str) -> None:
        self._http = http
        self._url = url

    def fetch(self) -> dict[str, KevEntry]:
        """Скачивает весь каталог и возвращает словарь «номер CVE -> запись»."""
        data = self._http.get_json(self._url)
        entries: dict[str, KevEntry] = {}
        for raw in data.get("vulnerabilities", []):
            cve = str(raw.get("cveID", "")).upper()
            if not cve:
                continue
            entries[cve] = KevEntry(
                cve_id=cve, vendor=raw.get("vendorProject", ""), product=raw.get("product", ""),
                description=raw.get("shortDescription", ""), date_added=raw.get("dateAdded", ""),
                due_date=raw.get("dueDate", ""), notes=raw.get("notes", ""),
                ransomware=str(raw.get("knownRansomwareCampaignUse", "")).lower() == "known",
            )
        return entries


# --------------------------------------------------------------------- NVD

@dataclass(frozen=True)
class NvdRecord:
    """Нужное нам из записи NVD."""

    cve_id: str
    description: str
    cvss_score: float | None
    severity: Severity
    patch_urls: list[str] = field(default_factory=list)


class NvdClient:
    # Лимиты публичного API: 5 запросов за 30 с без ключа и 50 с ключом.
    DELAY_NO_KEY = 6.5
    DELAY_WITH_KEY = 0.7
    # Версии CVSS по убыванию предпочтения.
    _METRIC_KEYS = ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2")

    def __init__(self, http: HttpClient, url: str, api_key: str | None = None,
                 sleep: Callable[[float], None] = time.sleep) -> None:
        self._http = http
        self._url = url
        self._api_key = api_key
        self._delay = self.DELAY_WITH_KEY if api_key else self.DELAY_NO_KEY
        self._sleep = sleep
        self._requests = 0

    def get(self, cve_id: str) -> NvdRecord | None:
        """Возвращает запись NVD или None, если такой CVE там ещё нет."""
        if self._requests:                       # пауза между запросами, чтобы не упереться в лимит
            self._sleep(self._delay)
        self._requests += 1
        headers = {"apiKey": self._api_key} if self._api_key else None
        data = self._http.get_json(self._url, params={"cveId": cve_id}, headers=headers)
        items = data.get("vulnerabilities") or []
        if not items:
            return None
        return self._parse(items[0].get("cve", {}))

    def _parse(self, cve: dict) -> NvdRecord:
        description = next((d.get("value", "") for d in cve.get("descriptions", [])
                            if d.get("lang") == "en"), "")
        score, severity = self._best_cvss(cve.get("metrics", {}))
        patches = [r["url"] for r in cve.get("references", [])
                   if r.get("url") and _PATCH_TAGS.intersection(r.get("tags", []))]
        return NvdRecord(cve_id=str(cve.get("id", "")).upper(), description=description.strip(),
                         cvss_score=score, severity=severity,
                         patch_urls=unique_preserving_order(patches)[:3])

    def _best_cvss(self, metrics: dict) -> tuple[float | None, Severity]:
        for key in self._METRIC_KEYS:
            entries = metrics.get(key) or []
            if not entries:
                continue
            entry = next((e for e in entries if e.get("type") == "Primary"), entries[0])
            data = entry.get("cvssData", {})
            score = data.get("baseScore")
            if score is None:
                continue
            label = data.get("baseSeverity") or entry.get("baseSeverity")
            severity = Severity.parse(label)
            if severity is Severity.UNKNOWN:
                severity = Severity.from_cvss_score(score)
            return float(score), severity
        return None, Severity.UNKNOWN


# --------------------------------------------------------------- Перевод

class DescriptionTranslator:
    """Переводит английское описание уязвимости на русский. Не смог - возвращает оригинал."""

    SYSTEM = (
        "Переведи описание уязвимости на русский язык в 1-2 предложения. "
        "Не добавляй ничего, чего нет в исходном тексте. Названия продуктов, версии, "
        "номера CVE и технические термины оставляй как есть. Верни только текст перевода."
    )
    MAX_TOKENS = 600   # с запасом: некоторые модели тратят часть лимита на «размышления»

    def __init__(self, chat: ChatClient | None) -> None:
        self._chat = chat

    def translate(self, text: str) -> str:
        """Переводит начало описания. Если ответ пуст или не по-русски, возвращает очищенный оригинал."""
        short = shorten_description(text)
        if not self._chat or not short:
            return short
        try:
            result = self._chat.complete(self.SYSTEM, short, self.MAX_TOKENS).strip()
        except Exception as exc:  # noqa: BLE001
            log.warning("Перевод не удался: %s", exc)
            return short
        if not result or not _CYRILLIC_RE.search(result):
            log.warning("Перевод пустой или не на русском, показываю оригинал")
            return short
        return result


# ---------------------------------------------------------------- Сборщик

@dataclass
class CollectResult:
    vulnerabilities: list[Vulnerability] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)


class VulnerabilityCollector:
    """Собирает строки таблицы: CVE из новостей плюс новые записи каталога KEV."""

    def __init__(self, kev: KevClient, nvd: NvdClient, translator: DescriptionTranslator,
                 max_items: int = 30) -> None:
        self._kev = kev
        self._nvd = nvd
        self._translator = translator
        self._max_items = max_items

    def collect(self, mentioned: Mapping[str, str], new_since: date,
                already_listed: frozenset[str] = frozenset()) -> CollectResult:
        """`mentioned`: CVE из новостей -> резюме новости (запасное описание).
        `new_since`: записи KEV, добавленные с этой даты, считаются новыми.
        `already_listed`: CVE из вчерашних выпусков; их не повторяем как «новые»,
        потому что KEV хранит только дату добавления, без времени."""
        result = CollectResult()
        catalog = self._load_catalog(result)

        # Кандидаты: сперва CVE из каталога KEV (они важнее), потом остальные из новостей.
        new_in_kev = [c for c, e in catalog.items()
                      if e.date_added >= new_since.isoformat() and c not in already_listed]
        candidates = unique_preserving_order(
            [c for c in mentioned if c in catalog] + new_in_kev + list(mentioned))
        candidates = candidates[: self._max_items]

        nvd_failures = 0
        for cve_id in candidates:
            kev = catalog.get(cve_id)
            try:
                nvd = self._nvd.get(cve_id)
            except HttpError as exc:
                log.warning("NVD: %s: %s", cve_id, exc)
                nvd, nvd_failures = None, nvd_failures + 1
            result.vulnerabilities.append(self._build(cve_id, kev, nvd, mentioned.get(cve_id, "")))

        if nvd_failures:
            result.warnings.append(f"NVD недоступен для {nvd_failures} CVE: оценка опасности может отсутствовать.")
        result.vulnerabilities.sort(key=Vulnerability.sort_key)
        return result

    def _load_catalog(self, result: CollectResult) -> dict[str, KevEntry]:
        try:
            return self._kev.fetch()
        except (HttpError, ValueError, AttributeError) as exc:
            log.error("CISA KEV недоступен: %s", exc)
            result.warnings.append("Каталог CISA KEV недоступен: отметки об эксплуатации могут быть неполными.")
            return {}

    def _build(self, cve_id: str, kev: KevEntry | None, nvd: NvdRecord | None,
               news_summary: str) -> Vulnerability:
        english = (nvd.description if nvd else "") or (kev.description if kev else "")
        description = self._translator.translate(english) if english else news_summary
        if nvd is not None and nvd.cvss_score is not None:
            note = self._vendor_severity_note(english, nvd.severity)
            if note:
                description = f"{description} {note}".strip()
        urls = unique_preserving_order(
            (kev.advisory_urls if kev else []) + (nvd.patch_urls if nvd else []))[:3]
        return Vulnerability(
            cve_id=cve_id,
            vendor=kev.vendor if kev else "", product=kev.product if kev else "",
            description=description or "Описание пока недоступно.",
            severity=nvd.severity if nvd else Severity.UNKNOWN,
            cvss_score=nvd.cvss_score if nvd else None,
            exploited=kev is not None, ransomware=bool(kev and kev.ransomware),
            kev_date_added=kev.date_added if kev else None,
            due_date=(kev.due_date or None) if kev else None,
            remediation=self._remediation(kev, urls), advisory_urls=urls,
        )

    @staticmethod
    def _vendor_severity_note(english: str, nvd_severity: Severity) -> str:
        """Пометка, если вендор оценивает опасность выше, чем балл CVSS в NVD (как у Cisco)."""
        match = _VENDOR_RATING_RE.search(clean_description(english))
        if not match:
            return ""
        vendor_level = Severity.parse(match.group(1))
        if vendor_level.rank <= nvd_severity.rank:
            return ""
        return (f"Примечание: производитель оценивает опасность как «{vendor_level.label.lower()}» "
                "(оценка CVSS в NVD ниже).")

    @staticmethod
    def _remediation(kev: KevEntry | None, urls: list[str]) -> str:
        """Короткий и честный текст «как исправить»: без общих фраз и выдуманных версий."""
        if kev and urls:
            text = "Установить обновление или применить меры из бюллетеня вендора."
        elif urls:
            text = "Исправление описано в бюллетене вендора."
        elif kev:
            text = "Применить меры вендора; бюллетень указан в записи CISA KEV."
        else:
            return "Сведения об исправлении пока не опубликованы."
        if kev and kev.due_date:
            text += f" Срок устранения по требованию CISA: {kev.due_date}."
        return text
