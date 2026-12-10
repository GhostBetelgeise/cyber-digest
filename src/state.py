"""Память между запусками.

Хранит два факта:
  1. какие ссылки уже вошли в выпуски (чтобы не повторять новости);
  2. когда последний раз всё прошло успешно (от этого момента берём новости).

Раньше список ссылок обрезался по алфавиту, и вместо самых старых терялись
ссылки целого сайта. Теперь у каждой ссылки есть дата, и удаляются именно
самые старые.
"""
from __future__ import annotations

import json
import os
from datetime import date, datetime, timedelta
from pathlib import Path


class StateStore:
    VERSION = 2

    def __init__(self, path: Path, legacy_seen_path: Path | None = None) -> None:
        self._path = path
        self._legacy_path = legacy_seen_path
        self._seen: dict[str, str] = {}          # ссылка -> дата, когда увидели
        self._last_success: datetime | None = None

    # ---------- загрузка и сохранение ----------

    def load(self, today: str) -> None:
        """Читает состояние. Если файла нет, пробует перенести данные из старого seen.json."""
        if self._path.exists():
            try:
                data = json.loads(self._path.read_text(encoding="utf-8"))
                self._seen = dict(data.get("seen", {}))
                raw = data.get("last_success")
                self._last_success = datetime.fromisoformat(raw) if raw else None
                return
            except (ValueError, OSError, AttributeError):
                # Повреждённый файл не должен ронять ночной запуск: начинаем с чистого листа.
                self._seen, self._last_success = {}, None
        if self._legacy_path and self._legacy_path.exists():
            try:
                links = json.loads(self._legacy_path.read_text(encoding="utf-8"))
                self._seen = {link: today for link in links}
            except (ValueError, OSError):
                self._seen = {}

    def save(self) -> None:
        """Записывает состояние атомарно: сначала во временный файл, затем подмена."""
        payload = {
            "version": self.VERSION,
            "last_success": self._last_success.isoformat() if self._last_success else None,
            "seen": dict(sorted(self._seen.items(), key=lambda kv: kv[1])),
        }
        self._path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self._path.with_suffix(".tmp")
        tmp.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")
        os.replace(tmp, self._path)

    # ---------- ссылки ----------

    def is_seen(self, link: str) -> bool:
        return link in self._seen

    def mark_seen(self, link: str, day: str) -> None:
        self._seen[link] = day

    def prune(self, today: date, retention_days: int, max_entries: int) -> None:
        """Удаляет ссылки старше срока хранения, затем самые старые сверх лимита."""
        cutoff = (today - timedelta(days=retention_days)).isoformat()
        self._seen = {k: v for k, v in self._seen.items() if v >= cutoff}
        if len(self._seen) > max_entries:
            newest = sorted(self._seen.items(), key=lambda kv: kv[1])[-max_entries:]
            self._seen = dict(newest)

    def __len__(self) -> int:
        return len(self._seen)

    # ---------- время последнего успеха ----------

    @property
    def last_success(self) -> datetime | None:
        return self._last_success

    def mark_success(self, moment: datetime) -> None:
        self._last_success = moment
