"""Выпуск в виде Markdown-файла (удобно читать прямо на GitHub)."""
from __future__ import annotations

from pathlib import Path

from models import Digest, Vulnerability
from summary import DaySummary

TABLE_HEADER = ("| CVE и опасность | Уязвимый продукт | Описание уязвимости | Как исправить |\n"
                "|---|---|---|---|")


class MarkdownExporter:
    def write(self, digest: Digest, directory: Path) -> Path:
        directory.mkdir(parents=True, exist_ok=True)
        path = directory / f"{digest.date}.md"
        path.write_text(self.render(digest), encoding="utf-8")
        return path

    def render(self, digest: Digest) -> str:
        summary = DaySummary(digest)
        lines = [f"# Киберновости за {digest.date}", "", "## Главное за день", "",
                 f"- {summary.stats_text()}", f"- {summary.exploited_text()}"]
        for item in summary.top_items:
            lines.append(f"- Важное: [{item.title}]({item.link})")
        lines += ["", "## Новости", ""]
        if not digest.items:
            lines += ["Новых статей за этот период нет.", ""]
        for category, items in digest.items_by_category():
            lines += [f"### {category}", ""]
            for i in items:
                cve = f" ({', '.join(i.cves)})" if i.cves else ""
                lines.append(f"- **{i.title}**{cve}: {i.summary} [{i.source}]({i.link})")
            lines.append("")
        lines += ["## Уязвимости", ""]
        if digest.vulnerabilities:
            lines += [TABLE_HEADER] + [self._row(v) for v in digest.vulnerabilities]
        else:
            lines.append("Новых уязвимостей в этом выпуске нет.")
        lines.append("")
        for warning in digest.warnings:
            lines.append(f"> Внимание: {warning}")
        lines += ["", f"_Сформировано {digest.generated_at} (UTC). Источники: CISA KEV, NVD, новостные ленты. "
                      "Резюме и переводы выполнены нейросетью и могут содержать неточности._", ""]
        return "\n".join(lines)

    @staticmethod
    def _cell(text: str) -> str:
        """Экранирует символы, ломающие таблицу Markdown."""
        return " ".join(text.split()).replace("|", "\\|")

    def _row(self, v: Vulnerability) -> str:
        score = f" ({v.cvss_score})" if v.cvss_score is not None else ""
        flags = ["эксплуатируется"] if v.exploited else []
        if v.ransomware:
            flags.append("используется вымогателями")
        first = f"**{v.cve_id}**<br>{v.severity.label}{score}"
        if flags:
            first += "<br>" + ", ".join(flags)
        safe = [u for u in v.advisory_urls if u.startswith(("http://", "https://"))]
        links = " ".join(f"[бюллетень {n}]({u})" for n, u in enumerate(safe, 1))
        fix = self._cell(v.remediation) + (f" {links}" if links else "")
        return (f"| {first} | {self._cell(v.product_display)} | "
                f"{self._cell(v.description)} | {fix} |")
