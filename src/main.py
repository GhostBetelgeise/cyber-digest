"""Точка входа: ежедневная сборка дайджеста.

DigestApplication только координирует работу, а сами операции выполняют
отдельные классы (чтение лент, резюме, таблица уязвимостей, хранение, сайт,
публикация в Telegram). Все зависимости передаются через конструктор: поэтому
приложение легко проверить в тестах, подставив заглушки вместо сети и нейросети.

Принципы надёжности:
  * окно новостей считается от последнего успешного запуска, а не «последние
    24 часа»: пропущенный или задержанный запуск ничего не теряет;
  * статья считается прочитанной только после успешного резюме, иначе завтра
    попробуем снова;
  * сбой одного источника (лента, KEV, NVD) не отменяет выпуск, а попадает в
    предупреждения;
  * если нейросеть не сработала ни разу, запуск завершается с ошибкой, чтобы
    GitHub показал красный значок вместо тихого пустого выпуска;
  * публикация в Telegram идёт самой последней и не может сломать выпуск.
"""
from __future__ import annotations

import logging
import os
import sys
from datetime import datetime, timedelta, timezone
from typing import Callable

from config import Settings
from fetch import FeedFetcher
from http_client import HttpClient
from llm import OpenAiChatClient
from markdown_export import MarkdownExporter
from models import Digest, DigestItem, Vulnerability
from render_site import SiteBuilder
from state import StateStore
from storage import DigestRepository
from summarize import ArticleSummarizer
from telegram_publisher import TelegramPublisher
from vulns import DescriptionTranslator, KevClient, NvdClient, VulnerabilityCollector

log = logging.getLogger("cyber-digest")


class DigestApplication:
    def __init__(
        self,
        settings: Settings,
        state: StateStore,
        fetcher: FeedFetcher,
        summarizer: ArticleSummarizer,
        collector: VulnerabilityCollector,
        repository: DigestRepository,
        markdown: MarkdownExporter,
        site: SiteBuilder,
        publisher: TelegramPublisher | None = None,
        post_full_day: bool = False,
        clock: Callable[[], datetime] = lambda: datetime.now(timezone.utc),
    ) -> None:
        self._s = settings
        self._state = state
        self._fetcher = fetcher
        self._summarizer = summarizer
        self._collector = collector
        self._repo = repository
        self._markdown = markdown
        self._site = site
        self._publisher = publisher          # None: публикация в Telegram выключена
        self._post_full_day = post_full_day  # True: отправить весь сегодняшний выпуск (для проверки)
        self._clock = clock

    def run(self) -> int:
        """Выполняет один запуск. Возвращает код завершения: 0 - успех, 1 - сбой."""
        started = self._clock()
        day = started.strftime("%Y-%m-%d")
        self._state.load(day)
        since = self._window_start(started)
        log.info("Окно новостей: с %s", since.isoformat(timespec="minutes"))

        # 1. Читаем ленты.
        fetched = self._fetcher.fetch(since, self._state.is_seen)
        warnings = [f"Источник недоступен: {name}." for name in fetched.failed_sources]

        # 2. Делаем резюме. Статьи без резюме не считаем прочитанными.
        items: list[DigestItem] = []
        failed = 0
        for article in fetched.articles:
            item = self._summarizer.summarize(article)
            if item is None:
                failed += 1
                continue
            items.append(item)
            self._state.mark_seen(article.link, day)
        if fetched.articles and not items:
            log.error("Нейросеть не обработала ни одной статьи из %d", len(fetched.articles))
            return 1
        if failed:
            warnings.append(f"Не удалось обработать статей: {failed}. Они будут взяты при следующем запуске.")

        # 3. Таблица уязвимостей: CVE из новостей плюс новые записи CISA KEV.
        mentioned: dict[str, str] = {}
        for item in items:
            for cve in item.cves:
                mentioned.setdefault(cve, item.summary)
        collected = self._collector.collect(mentioned, since.date(), self._recently_listed(day))
        warnings += collected.warnings

        # 4. Сохраняем выпуск (если за день уже был выпуск, объединяем).
        existing = self._repo.load(day)
        known_cves = {v.cve_id for v in existing.vulnerabilities} if existing is not None else set()
        new_vulns = [v for v in collected.vulnerabilities if v.cve_id not in known_cves]  # для поста в Telegram
        if items or collected.vulnerabilities:
            digest = Digest(date=day, items=items, vulnerabilities=collected.vulnerabilities,
                            warnings=warnings, generated_at=started.isoformat(timespec="seconds"))
            if existing is not None:
                digest = existing.merge(digest)
            self._repo.save(digest)
            self._markdown.write(digest, self._s.digests_dir)
            log.info("Выпуск %s: новостей %d, уязвимостей %d", day, len(digest.items),
                     len(digest.vulnerabilities))
        else:
            log.info("Новых материалов нет")

        # 5. Обновляем состояние. Время успеха двигаем только если ничего не потеряно.
        if not failed:
            self._state.mark_success(started)
        self._state.prune(started.date(), self._s.seen_retention_days, self._s.seen_max_entries)
        self._state.save()

        # 6. Пересобираем сайт и ленту для бегущей строки.
        self._site.build()

        # 7. Публикуем в Telegram. Последним шагом: что бы ни случилось, выпуск уже сохранён.
        self._publish(day, items, new_vulns)
        return 0

    def _publish(self, day: str, new_items: list[DigestItem], new_vulns: list[Vulnerability]) -> None:
        """Отправляет в канал новое за этот запуск (или весь сегодняшний выпуск в режиме проверки)."""
        if self._publisher is None:
            return
        if self._post_full_day:
            digest = self._repo.load(day)
            if digest is None:
                log.info("Telegram: за %s выпуска ещё нет", day)
                return
            new_items, new_vulns = digest.items, digest.vulnerabilities
        self._publisher.publish(day, new_items, new_vulns)

    def _recently_listed(self, today: str) -> frozenset[str]:
        """CVE из выпусков за последние дни (кроме сегодняшнего), чтобы не повторять их как новые."""
        listed: set[str] = set()
        for day in [d for d in self._repo.list_days() if d != today][:3]:
            previous = self._repo.load(day)
            if previous is not None:
                listed.update(v.cve_id for v in previous.vulnerabilities)
        return frozenset(listed)

    def _window_start(self, now: datetime) -> datetime:
        """Начало окна: последний успешный запуск (с небольшим нахлёстом), но не глубже трёх суток."""
        floor = now - timedelta(hours=self._s.max_lookback_hours)
        last = self._state.last_success
        if last is None:
            return now - timedelta(hours=self._s.default_window_hours)
        return max(last - timedelta(minutes=self._s.overlap_minutes), floor)


def build_default() -> DigestApplication:
    """Собирает приложение из настоящих компонентов (сеть, нейросеть, файлы)."""
    settings = Settings()
    http = HttpClient(settings.http_timeout, settings.http_retries)
    chat = OpenAiChatClient.from_env()
    repository = DigestRepository(settings.digests_dir)
    collector = VulnerabilityCollector(
        KevClient(http, settings.kev_url),
        NvdClient(http, settings.nvd_url, settings.nvd_api_key),
        DescriptionTranslator(chat),
        settings.max_vulnerabilities,
    )
    # Сайт выпусков лежит в подпапке сайта-портфолио: https://ghostbetelgeise.github.io/cyber-digest/
    site_url = settings.portfolio_url.rstrip("/") + "/cyber-digest/"
    return DigestApplication(
        settings=settings,
        state=StateStore(settings.state_file, settings.legacy_seen_file),
        fetcher=FeedFetcher(settings.feeds, http, settings.max_chars, settings.max_articles),
        summarizer=ArticleSummarizer(chat),
        collector=collector,
        repository=repository,
        markdown=MarkdownExporter(),
        site=SiteBuilder(settings, repository),
        publisher=TelegramPublisher.from_env(site_url),
        post_full_day=os.environ.get("TELEGRAM_POST_FULL_DAY", "").lower() == "true",
    )


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")
    try:
        return build_default().run()
    except Exception:  # noqa: BLE001 - последний рубеж: пишем причину и сообщаем GitHub об ошибке
        log.exception("Запуск завершился ошибкой")
        return 1


if __name__ == "__main__":
    sys.exit(main())
