"""Блок «Главное за день».

Считается по готовым данным обычным кодом, без нейросети: так он всегда
совпадает с тем, что лежит в выпуске, и не может ничего «додумать».
"""
from __future__ import annotations

from models import Digest, DigestItem, Vulnerability


class DaySummary:
    def __init__(self, digest: Digest, top_n: int = 3) -> None:
        self._digest = digest
        self._top_n = top_n

    @property
    def exploited(self) -> list[Vulnerability]:
        """Уязвимости из каталога CISA KEV, то есть эксплуатируемые в реальных атаках."""
        return [v for v in self._digest.vulnerabilities if v.exploited]

    @property
    def top_items(self) -> list[DigestItem]:
        """Самые важные новости дня (при равной важности сохраняется порядок выпуска)."""
        ranked = sorted(self._digest.items, key=lambda i: -i.importance)
        return [i for i in ranked if i.importance >= 3][: self._top_n] or ranked[: self._top_n]

    def stats_text(self) -> str:
        sources = len({i.source for i in self._digest.items})
        return f"Новостей в выпуске: {len(self._digest.items)} (источников: {sources})."

    def exploited_text(self) -> str:
        found = self.exploited
        if not found:
            return "Эксплуатируемых уязвимостей из каталога CISA KEV в этом выпуске нет."
        names = ", ".join(v.cve_id for v in found[:5])
        more = f" и ещё {len(found) - 5}" if len(found) > 5 else ""
        return f"Эксплуатируемых уязвимостей (CISA KEV): {len(found)}. Среди них: {names}{more}."
