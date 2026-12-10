"""Чтение новостных лент (RSS/Atom).

Класс FeedFetcher отвечает только за одно: достать из лент свежие статьи,
которых ещё не было. Нейросеть, файлы и сайт его не касаются.
"""
from __future__ import annotations

import calendar
import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, Callable, Mapping

from http_client import HttpClient, HttpError
from models import Article

log = logging.getLogger(__name__)

_EPOCH = datetime.min.replace(tzinfo=timezone.utc)


@dataclass
class FetchResult:
    """Итог чтения лент: найденные статьи и источники, которые не удалось прочитать."""

    articles: list[Article] = field(default_factory=list)
    failed_sources: list[str] = field(default_factory=list)


class FeedFetcher:
    def __init__(
        self,
        feeds: Mapping[str, str],
        http: HttpClient,
        max_chars: int,
        max_articles: int,
        parser: Callable[[Any], Any] | None = None,
        user_agent: str | None = None,
    ) -> None:
        self._feeds = feeds
        self._http = http
        self._max_chars = max_chars
        self._max_articles = max_articles
        if parser is None:
            import feedparser  # импорт здесь, чтобы тесты не требовали библиотеку
            parser = feedparser.parse
            user_agent = user_agent or feedparser.USER_AGENT
        self._parser = parser
        # Тот же User-Agent, что у feedparser: с ним ленты уже отдавались без блокировок.
        self._headers = {"User-Agent": user_agent} if user_agent else {}

    def fetch(self, since: datetime, is_seen: Callable[[str], bool]) -> FetchResult:
        """Возвращает новые статьи, опубликованные не раньше `since`."""
        result = FetchResult()
        for name, url in self._feeds.items():
            feed = self._read_feed(name, url)
            if feed is None:
                result.failed_sources.append(name)
                continue
            for entry in feed.entries:
                article = self._to_article(name, entry, since, is_seen)
                if article is not None:
                    result.articles.append(article)
        # Самые свежие первыми; лишнее отрезаем только после сортировки.
        result.articles.sort(key=lambda a: a.published or _EPOCH, reverse=True)
        result.articles = result.articles[: self._max_articles]
        return result

    def _read_feed(self, name: str, url: str) -> Any | None:
        """Скачивает ленту с таймаутом; при неудаче пробует старый способ (прямой разбор адреса)."""
        try:
            feed = self._parser(self._http.get_text(url, headers=self._headers))
        except HttpError as exc:
            log.warning("%s: прямое скачивание не удалось (%s), пробую напрямую", name, exc)
            try:
                feed = self._parser(url)
            except Exception as exc2:  # noqa: BLE001 - любая ошибка парсера = источник недоступен
                log.error("%s: источник недоступен: %s", name, exc2)
                return None
        if not feed.entries and getattr(feed, "bozo", False):
            log.error("%s: лента не разобрана", name)
            return None
        return feed

    def _to_article(self, source: str, entry: Any, since: datetime,
                    is_seen: Callable[[str], bool]) -> Article | None:
        link = entry.get("link")
        if not link or is_seen(link):
            return None
        published = self._published(entry)
        if published is not None and published < since:
            return None
        body = (entry.get("content") or [{}])[0].get("value") or entry.get("summary", "")
        return Article(source=source, title=entry.get("title", ""), link=link,
                       text=self.clean(body)[: self._max_chars], published=published)

    @staticmethod
    def clean(html: str | None) -> str:
        """Убирает HTML-теги и лишние пробелы."""
        text = re.sub(r"<[^>]+>", " ", html or "")
        return re.sub(r"\s+", " ", text).strip()

    @staticmethod
    def _published(entry: Any) -> datetime | None:
        """Время публикации в UTC. calendar.timegm, а не mktime: лента отдаёт именно UTC."""
        parsed = entry.get("published_parsed") or entry.get("updated_parsed")
        if not parsed:
            return None
        return datetime.fromtimestamp(calendar.timegm(parsed), timezone.utc)
