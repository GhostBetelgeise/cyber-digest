"""Публикация выпуска в Telegram-канал.

Класс TelegramPublisher берёт готовые новости и уязвимости, собирает из них
короткий пост и отправляет его через Bot API (метод sendMessage).

Принципы:
  * в канал уходит краткая сводка (главные новости и самые опасные уязвимости)
    со ссылкой на полный выпуск на сайте: таблица уязвимостей в мессенджере
    читается плохо;
  * ссылки на оригиналы сохраняются: заголовок новости ведёт на статью, а номер
    CVE на бюллетень вендора (если его нет, то на страницу NVD);
  * публикуется только то, что добавил текущий запуск, поэтому повторный запуск
    в тот же день не дублирует старые новости;
  * сбой Telegram никогда не ломает выпуск: к этому моменту сайт и файлы уже
    сохранены, причина попадает только в лог;
  * токен бота не должен попасть в лог, поэтому он вырезается из текстов ошибок.
"""
from __future__ import annotations

import html
import logging
import os
import time
from typing import TYPE_CHECKING, Callable, Sequence
from urllib.parse import urlparse

import requests

from textutils import clean_summary, split_first_sentence

if TYPE_CHECKING:  # нужно только для подсказок типов
    from models import DigestItem, Vulnerability

log = logging.getLogger(__name__)

NVD_URL = "https://nvd.nist.gov/vuln/detail/{cve}"

# Функция отправки: (адрес, тело запроса) -> ответ Telegram в виде словаря.
# В тестах вместо неё подставляется заглушка, поэтому сеть не нужна.
PostFunction = Callable[[str, dict], dict]


class TelegramError(RuntimeError):
    """Telegram не принял сообщение или недоступен."""


def _requests_post(url: str, payload: dict) -> dict:
    """Настоящая отправка: POST с JSON и таймаутом."""
    response = requests.post(url, json=payload, timeout=20)
    try:
        return response.json()
    except ValueError:
        return {"ok": False, "error_code": response.status_code,
                "description": f"HTTP {response.status_code}"}


def _vuln_url(vuln: "Vulnerability") -> str:
    """Ссылка для CVE: бюллетень вендора, а если его нет, страница NVD. Только http(s)."""
    for url in vuln.advisory_urls:
        if urlparse(url).scheme in ("http", "https"):
            return url
    return NVD_URL.format(cve=vuln.cve_id)


class TelegramPublisher:
    API_URL = "https://api.telegram.org/bot{token}/sendMessage"
    MESSAGE_LIMIT = 4000     # у Telegram предел 4096 символов; берём с запасом
    SUMMARY_LIMIT = 220      # длина краткого описания новости в посте
    MAX_RETRY_WAIT = 30      # дольше этого на ответ «слишком часто» не ждём (секунды)

    def __init__(self, token: str, chat_id: str, site_url: str,
                 post: PostFunction = _requests_post,
                 sleep: Callable[[float], None] = time.sleep,
                 top_news: int = 5, top_vulns: int = 5) -> None:
        self._token = token
        self._chat_id = chat_id
        self._site_url = site_url if site_url.endswith("/") else site_url + "/"
        self._post = post
        self._sleep = sleep
        self._top_news = top_news
        self._top_vulns = top_vulns
        self._url = self.API_URL.format(token=token)

    @classmethod
    def from_env(cls, site_url: str) -> "TelegramPublisher | None":
        """Создаёт публикатор из переменных окружения; без них возвращает None (публикация выключена)."""
        token = os.environ.get("TELEGRAM_BOT_TOKEN", "").strip()
        chat_id = os.environ.get("TELEGRAM_CHAT_ID", "").strip()
        if not token or not chat_id:
            log.info("Telegram не настроен (нет TELEGRAM_BOT_TOKEN или TELEGRAM_CHAT_ID): публикация пропущена")
            return None
        return cls(token, chat_id, site_url)

    # ------------------------------------------------------------ публикация

    def publish(self, day: str, items: Sequence["DigestItem"],
                vulnerabilities: Sequence["Vulnerability"]) -> bool:
        """Отправляет пост. Возвращает True, если всё ушло; ошибки не пробрасывает."""
        messages = self.build_messages(day, items, vulnerabilities)
        if not messages:
            log.info("Telegram: нового для публикации нет")
            return False
        try:
            for text in messages:
                self._send(text)
        except TelegramError as exc:
            log.warning("Telegram: публикация не удалась: %s", exc)
            return False
        log.info("Telegram: отправлено сообщений: %d", len(messages))
        return True

    def build_messages(self, day: str, items: Sequence["DigestItem"],
                       vulnerabilities: Sequence["Vulnerability"]) -> list[str]:
        """Собирает текст поста; если он длиннее лимита, делит его на несколько сообщений по границам блоков."""
        if not items and not vulnerabilities:
            return []
        top_items = sorted(items, key=lambda i: -i.importance)[: self._top_news]
        top_vulns = sorted(vulnerabilities, key=lambda v: v.sort_key())[: self._top_vulns]

        blocks = [self._header(day, len(items), len(vulnerabilities))]
        blocks += self._section("Главное", [self._news_line(i) for i in top_items])
        blocks += self._section("Опасные уязвимости", [self._vuln_line(v) for v in top_vulns])
        blocks.append(self._footer(day, len(items) - len(top_items), len(vulnerabilities) - len(top_vulns)))
        return self._pack(blocks)

    # --------------------------------------------------------- части поста

    @staticmethod
    def _header(day: str, news: int, vulns: int) -> str:
        year, month, number = day.split("-")
        return f"<b>Cyber Digest · {number}.{month}.{year}</b>\nНовостей: {news} · уязвимостей: {vulns}"

    @staticmethod
    def _section(title: str, lines: list[str]) -> list[str]:
        """Заголовок раздела приклеивается к первой строке, чтобы при делении поста не остаться «сиротой»."""
        if not lines:
            return []
        return [f"<b>{title}</b>\n{lines[0]}"] + lines[1:]

    def _news_line(self, item: "DigestItem") -> str:
        title = html.escape(item.title, quote=False)
        link = html.escape(item.link, quote=True)
        text = f'• <a href="{link}">{title}</a>'
        summary = split_first_sentence(clean_summary(item.summary), self.SUMMARY_LIMIT)[0]
        return f"{text}\n{html.escape(summary, quote=False)}" if summary else text

    @staticmethod
    def _vuln_line(vuln: "Vulnerability") -> str:
        level = vuln.severity.label
        if vuln.cvss_score is not None:
            level += f" ({vuln.cvss_score:.1f})"
        parts = [level, vuln.product_display]
        if vuln.exploited:
            parts.append("эксплуатируется")
        url = html.escape(_vuln_url(vuln), quote=True)
        return (f'• <a href="{url}"><b>{html.escape(vuln.cve_id, quote=False)}</b></a> — '
                + html.escape(", ".join(parts), quote=False))

    def _footer(self, day: str, extra_news: int, extra_vulns: int) -> str:
        """Ссылка на полный выпуск; если часть материалов не поместилась в пост, говорит, сколько их осталось."""
        text = f'Полный выпуск с таблицей уязвимостей: <a href="{self._site_url}{day}.html">на сайте</a>'
        more = []
        if extra_news > 0:
            more.append(f"новостей: {extra_news}")
        if extra_vulns > 0:
            more.append(f"уязвимостей: {extra_vulns}")
        return f"Ещё на сайте: {', '.join(more)}.\n{text}" if more else text

    # --------------------------------------------------------------- вспомогательное

    def _pack(self, blocks: list[str]) -> list[str]:
        """Складывает блоки в сообщения не длиннее лимита."""
        messages: list[str] = []
        current = ""
        for block in blocks:
            candidate = f"{current}\n\n{block}" if current else block
            if len(candidate) <= self.MESSAGE_LIMIT:
                current = candidate
                continue
            if current:
                messages.append(current)
            current = block[: self.MESSAGE_LIMIT]
        if current:
            messages.append(current)
        return messages

    def _send(self, text: str) -> None:
        payload = {
            "chat_id": self._chat_id, "text": text, "parse_mode": "HTML",
            "link_preview_options": {"is_disabled": True},   # без больших карточек под каждой ссылкой
        }
        for attempt in (1, 2):
            data = self._call(payload)
            if data.get("ok"):
                return
            wait = (data.get("parameters") or {}).get("retry_after")
            if attempt == 1 and data.get("error_code") == 429 and wait:
                self._sleep(min(int(wait), self.MAX_RETRY_WAIT))   # Telegram просит подождать: ждём и пробуем один раз ещё
                continue
            raise TelegramError(self._redact(f"{data.get('error_code', '?')}: {data.get('description', 'неизвестная ошибка')}"))

    def _call(self, payload: dict) -> dict:
        try:
            return self._post(self._url, payload)
        except requests.RequestException as exc:
            raise TelegramError(self._redact(str(exc))) from None

    def _redact(self, text: str) -> str:
        """Вырезает токен из текста ошибки: в адресе запроса он присутствует."""
        return text.replace(self._token, "***")
