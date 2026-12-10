"""Краткие резюме новостей.

ArticleSummarizer просит нейросеть пересказать статью и строго проверяет
ответ: категория должна быть из разрешённого списка, важность от 1 до 5, а
CVE-номера принимаются только если они действительно есть в тексте статьи.
"""
from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass

from llm import ChatClient
from models import CATEGORY_ORDER, DEFAULT_CATEGORY, Article, DigestItem

log = logging.getLogger(__name__)

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


@dataclass
class SummaryStats:
    ok: int = 0
    failed: int = 0


class ArticleSummarizer:
    SYSTEM = (
        "Ты аналитик SOC и готовишь ежедневную сводку новостей по кибербезопасности. "
        "Тебе дают заголовок и текст одной статьи.\n"
        "Правила:\n"
        "1. Используй только факты из текста. Не добавляй цифры, названия, CVE, IP-адреса и хэши, которых в тексте нет.\n"
        "2. Пиши только то, что известно. Не перечисляй отсутствующие детали и не пиши «в тексте не указано».\n"
        "3. Ответ верни строго в JSON без пояснений.\n"
        "Формат: {\"summary\": \"2-3 предложения по-русски\", "
        "\"category\": \"" + " | ".join(CATEGORY_ORDER) + "\", "
        "\"cves\": [\"CVE-...\"], \"importance\": 3}\n"
        "importance: целое число от 1 до 5. 5 значит критично и уже эксплуатируется, "
        "3 значит заметное событие, 1 значит мелочь."
    )

    def __init__(self, chat: ChatClient, max_tokens: int = 1000) -> None:
        self._chat = chat
        self._max_tokens = max_tokens
        self.stats = SummaryStats()

    def summarize(self, article: Article) -> DigestItem | None:
        """Возвращает новость с резюме или None, если нейросеть не справилась (статью повторим завтра)."""
        user = (f"Заголовок: {article.title}\nИсточник: {article.source}\n"
                f"Ссылка: {article.link}\n\nТекст:\n{article.text}")
        try:
            raw = self._chat.complete(self.SYSTEM, user, self._max_tokens)
        except Exception as exc:  # noqa: BLE001 - любая ошибка API = статья не обработана
            log.error("Ошибка нейросети для «%s»: %s", article.title, exc)
            self.stats.failed += 1
            return None

        data = self.parse_json(raw)
        summary = str(data.get("summary", "")).strip() if data else ""
        if not summary:
            self.stats.failed += 1
            return None

        self.stats.ok += 1
        return DigestItem(
            source=article.source, title=article.title, link=article.link,
            summary=summary, category=self.normalize_category(data.get("category")),
            importance=self.normalize_importance(data.get("importance")),
            cves=self.validated_cves(data.get("cves"), article),
            published=article.published.isoformat() if article.published else None,
        )

    @staticmethod
    def parse_json(raw: str) -> dict | None:
        """Достаёт JSON-объект из ответа, даже если вокруг него есть лишний текст."""
        if "{" not in raw or "}" not in raw:
            return None
        try:
            data = json.loads(raw[raw.index("{"): raw.rindex("}") + 1])
        except ValueError:
            return None
        return data if isinstance(data, dict) else None

    @staticmethod
    def normalize_category(value) -> str:
        text = str(value or "").strip().lower()
        for category in CATEGORY_ORDER:
            if text == category.lower():
                return category
        return DEFAULT_CATEGORY

    @staticmethod
    def normalize_importance(value) -> int:
        try:
            return max(1, min(5, int(value)))
        except (TypeError, ValueError):
            return 1

    @staticmethod
    def validated_cves(value, article: Article) -> list[str]:
        """Оставляет только те CVE, которые реально встречаются в заголовке или тексте статьи."""
        haystack = f"{article.title} {article.text}".upper()
        found = []
        for raw in value if isinstance(value, list) else []:
            match = CVE_RE.fullmatch(str(raw).strip())
            cve = match.group(0).upper() if match else None
            if cve and cve in haystack and cve not in found:
                found.append(cve)
        return found
