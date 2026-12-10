"""Настройки проекта в одном месте.

Все «магические числа» и адреса источников собраны здесь, чтобы их можно было
поменять, не трогая логику. Класс неизменяемый (frozen): после создания
настройки нельзя случайно изменить из другого модуля.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping


@dataclass(frozen=True)
class Settings:
    # --- Источники новостей (название -> адрес RSS/Atom) ---
    feeds: Mapping[str, str] = field(default_factory=lambda: {
        "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
        "The Hacker News": "https://thehackernews.com/feeds/posts/default?alt=rss",
    })

    # --- Ограничения на объём ---
    max_chars: int = 6000          # сколько символов статьи отдаём нейросети
    max_articles: int = 40         # максимум статей за один запуск
    max_vulnerabilities: int = 30  # максимум строк в таблице уязвимостей
    latest_feed_size: int = 12     # сколько новостей отдаём бегущей строке портфолио

    # --- Окно выборки новостей ---
    default_window_hours: int = 24   # если запусков ещё не было
    max_lookback_hours: int = 72     # дальше трёх суток назад не смотрим никогда
    overlap_minutes: int = 60        # небольшой «нахлёст» окна на случай задержки ленты

    # --- Память о прочитанных ссылках ---
    seen_retention_days: int = 60
    seen_max_entries: int = 5000

    # --- Сеть ---
    http_timeout: int = 20
    http_retries: int = 3

    # --- Базы уязвимостей ---
    kev_url: str = (
        "https://www.cisa.gov/sites/default/files/feeds/"
        "known_exploited_vulnerabilities.json"
    )
    nvd_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    # Ключ NVD необязателен: без него API медленнее (лимит 5 запросов за 30 секунд).
    nvd_api_key: str | None = field(default_factory=lambda: os.environ.get("NVD_API_KEY") or None)

    # --- Папки и ссылки ---
    digests_dir: Path = Path("digests")
    docs_dir: Path = Path("docs")
    portfolio_url: str = "https://ghostbetelgeise.github.io/"
    repo_url: str = "https://github.com/GhostBetelgeise/cyber-digest"

    @property
    def state_file(self) -> Path:
        """Файл состояния: прочитанные ссылки и время последнего успешного запуска."""
        return self.digests_dir / "state.json"

    @property
    def legacy_seen_file(self) -> Path:
        """Старый файл со списком ссылок; читается один раз при переходе на новый формат."""
        return self.digests_dir / "seen.json"
