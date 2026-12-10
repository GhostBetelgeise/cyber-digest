"""Хранение выпусков в JSON.

Один день = один файл digests/ГГГГ-ММ-ДД.json. Это «источник правды»: из него
строятся страница сайта, Markdown и лента для бегущей строки.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path

from models import Digest

_DAY_RE = re.compile(r"^\d{4}-\d{2}-\d{2}$")


class DigestRepository:
    def __init__(self, directory: Path) -> None:
        self._dir = directory

    def path_for(self, day: str) -> Path:
        return self._dir / f"{day}.json"

    def load(self, day: str) -> Digest | None:
        """Читает выпуск за день; если файла нет или он повреждён, возвращает None."""
        path = self.path_for(day)
        if not path.exists():
            return None
        try:
            return Digest.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (ValueError, OSError):
            return None

    def save(self, digest: Digest) -> Path:
        """Записывает выпуск атомарно (временный файл, затем подмена)."""
        self._dir.mkdir(parents=True, exist_ok=True)
        path = self.path_for(digest.date)
        tmp = path.with_suffix(".tmp")
        tmp.write_text(json.dumps(digest.to_dict(), ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, path)
        return path

    def list_days(self) -> list[str]:
        """Даты всех сохранённых выпусков, самые свежие первыми."""
        if not self._dir.exists():
            return []
        days = [p.stem for p in self._dir.glob("*.json") if _DAY_RE.match(p.stem)]
        return sorted(days, reverse=True)
