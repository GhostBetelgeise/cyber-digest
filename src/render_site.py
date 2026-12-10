"""Сборка сайта для GitHub Pages (папка docs/).

SiteBuilder превращает сохранённые выпуски в HTML-страницы, а LatestFeedWriter
пишет docs/data/latest.json, который читает бегущая строка на портфолио.
Старые выпуски, у которых есть только Markdown (до перехода на JSON),
по-прежнему показываются через библиотеку markdown.
"""
from __future__ import annotations

import html
import json
import re
from pathlib import Path
from urllib.parse import urlparse

from config import Settings
from models import Digest, DigestItem, Vulnerability
from storage import DigestRepository
from summary import DaySummary

CSS = """
:root{color-scheme:dark}
body{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.6 system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 80px}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:24px}
h1{margin:0;font-size:28px}
h2{margin-top:36px;padding-bottom:6px;border-bottom:1px solid #30363d;color:#58a6ff}
h3{margin-top:24px;text-transform:capitalize;color:#c9d1d9}
ul{padding-left:20px}li{margin:14px 0}
ul.lead li{margin:6px 0}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
nav a{margin-right:16px}
.archive{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 28px}
.archive a{padding:4px 10px;border:1px solid #30363d;border-radius:6px;font-size:14px}
.table-wrap{overflow-x:auto;border:1px solid #30363d;border-radius:8px}
table{border-collapse:collapse;width:100%;min-width:760px;font-size:14px}
th,td{padding:10px 12px;text-align:left;vertical-align:top;border-bottom:1px solid #21262d}
th{background:#161b22;color:#8b949e;font-weight:600}
tr:last-child td{border-bottom:0}
.sev{font-weight:600}
.sev-critical{color:#ff7b72}.sev-high{color:#ffa657}.sev-medium{color:#e3b341}
.sev-low{color:#56d364}.sev-none,.sev-unknown{color:#8b949e}
.tag{display:inline-block;margin-top:4px;padding:1px 8px;border:1px solid #f8514966;border-radius:999px;color:#ff7b72;font-size:12px}
.warn{margin:16px 0;padding:10px 14px;border-left:3px solid #d29922;background:#d2992214;color:#e3b341;font-size:14px}
footer{margin-top:48px;color:#8b949e;font-size:14px}
"""

PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{css}</style></head>
<body><main>
<header><h1>Cyber Digest</h1>
<nav><a href="{home}">Портфолио</a><a href="{repo}">GitHub</a></nav></header>
<div class="archive">{archive}</div>
{body}
<footer>Ежедневная сводка новостей ИБ. Данные об уязвимостях: CISA KEV и NVD. Резюме и переводы сделаны нейросетью и могут содержать неточности.</footer>
</main></body></html>"""

_LEGACY_ITEM_RE = re.compile(r"^- \*\*(?P<title>.+?)\*\*.*\[(?P<source>[^\]]+)\]\((?P<link>[^)]+)\)\s*$")


def _esc(text: str) -> str:
    return html.escape(text or "", quote=True)


def _safe_url(url: str) -> str | None:
    """Пропускает только http(s)-ссылки: страница не должна получить javascript: и подобное."""
    return url if urlparse(url).scheme in ("http", "https") else None


def _link(url: str, label: str) -> str:
    safe = _safe_url(url)
    if not safe:
        return _esc(label)
    return f'<a href="{_esc(safe)}" target="_blank" rel="noopener noreferrer">{_esc(label)}</a>'


class DigestHtmlRenderer:
    """Превращает один выпуск в HTML: сначала общая картина, потом новости, затем таблица."""

    def render(self, digest: Digest) -> str:
        summary = DaySummary(digest)
        parts = ["<h2>Главное за день</h2>", '<ul class="lead">',
                 f"<li>{_esc(summary.stats_text())}</li>",
                 f"<li>{_esc(summary.exploited_text())}</li>"]
        parts += [f"<li>Важное: {_link(i.link, i.title)}</li>" for i in summary.top_items]
        parts += ["</ul>", "<h2>Новости</h2>"]
        if not digest.items:
            parts.append("<p>Новых статей за этот период нет.</p>")
        for category, items in digest.items_by_category():
            parts.append(f"<h3>{_esc(category)}</h3><ul>")
            parts += [self._news_item(i) for i in items]
            parts.append("</ul>")
        parts.append("<h2>Уязвимости</h2>")
        parts.append(self._table(digest.vulnerabilities))
        parts += [f'<p class="warn">Внимание: {_esc(w)}</p>' for w in digest.warnings]
        return "\n".join(parts)

    @staticmethod
    def _news_item(item: DigestItem) -> str:
        cve = f" ({_esc(', '.join(item.cves))})" if item.cves else ""
        return (f"<li><strong>{_esc(item.title)}</strong>{cve}: {_esc(item.summary)} "
                f"{_link(item.link, item.source)}</li>")

    def _table(self, vulns: list[Vulnerability]) -> str:
        if not vulns:
            return "<p>Новых уязвимостей в этом выпуске нет.</p>"
        head = ("<tr><th>CVE и опасность</th><th>Уязвимый продукт</th>"
                "<th>Описание уязвимости</th><th>Как исправить</th></tr>")
        rows = "\n".join(self._row(v) for v in vulns)
        return f'<div class="table-wrap"><table>{head}\n{rows}</table></div>'

    @staticmethod
    def _row(v: Vulnerability) -> str:
        score = f" ({v.cvss_score})" if v.cvss_score is not None else ""
        tags = ""
        if v.exploited:
            tags += '<br><span class="tag">эксплуатируется</span>'
        if v.ransomware:
            tags += ' <span class="tag">вымогатели</span>'
        cve = _link(f"https://nvd.nist.gov/vuln/detail/{v.cve_id}", v.cve_id)
        links = " ".join(_link(u, f"бюллетень {n}") for n, u in enumerate(v.advisory_urls, 1))
        return (f"<tr><td><strong>{cve}</strong><br>"
                f'<span class="sev sev-{v.severity.value}">{_esc(v.severity.label)}{score}</span>{tags}</td>'
                f"<td>{_esc(v.product_display)}</td><td>{_esc(v.description)}</td>"
                f"<td>{_esc(v.remediation)} {links}</td></tr>")


class LatestFeedWriter:
    """Пишет docs/data/latest.json: короткий список новостей для бегущей строки на портфолио."""

    def __init__(self, docs_dir: Path, size: int) -> None:
        self._path = docs_dir / "data" / "latest.json"
        self._size = size

    def write(self, day: str, items: list[dict], generated_at: str = "") -> None:
        ranked = sorted(items, key=lambda i: -int(i.get("importance", 1)))[: self._size]
        payload = {"date": day, "generated_at": generated_at, "items": ranked}
        self._path.parent.mkdir(parents=True, exist_ok=True)
        self._path.write_text(json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    @staticmethod
    def items_from_digest(digest: Digest) -> list[dict]:
        # Поле tags читает бегущая строка, чтобы красить маркер: красный для атак, синий для защиты.
        return [{"title": i.title, "link": i.link, "source": i.source, "category": i.category,
                 "importance": i.importance, "tags": [i.category]} for i in digest.items]

    @staticmethod
    def items_from_markdown(text: str) -> list[dict]:
        """Запасной путь для старых выпусков, где есть только Markdown."""
        items, category = [], "прочее"
        for line in text.splitlines():
            if line.startswith("## "):
                category = line[3:].strip()
                continue
            m = _LEGACY_ITEM_RE.match(line)
            if m:
                items.append({"title": m["title"], "link": m["link"], "source": m["source"],
                              "category": category, "importance": 1, "tags": [category]})
        return items


class SiteBuilder:
    def __init__(self, settings: Settings, repository: DigestRepository) -> None:
        self._s = settings
        self._repo = repository
        self._renderer = DigestHtmlRenderer()
        self._feed = LatestFeedWriter(settings.docs_dir, settings.latest_feed_size)

    def build(self) -> None:
        json_days = set(self._repo.list_days())
        md_days = {p.stem for p in self._s.digests_dir.glob("????-??-??.md")}
        days = sorted(json_days | md_days, reverse=True)
        if not days:
            return
        out = self._s.docs_dir
        out.mkdir(parents=True, exist_ok=True)
        (out / ".nojekyll").write_text("")
        archive = "".join(f'<a href="{d}.html">{d}</a>' for d in days)
        for day in days:
            page = PAGE.format(title=f"Cyber Digest {day}", css=CSS, home=self._s.portfolio_url,
                               repo=self._s.repo_url, archive=archive, body=self._body(day))
            (out / f"{day}.html").write_text(page, encoding="utf-8")
        (out / "index.html").write_text((out / f"{days[0]}.html").read_text(encoding="utf-8"),
                                        encoding="utf-8")
        self._write_latest(days[0])

    def _body(self, day: str) -> str:
        digest = self._repo.load(day)
        if digest is not None:
            return self._renderer.render(digest)
        import markdown  # нужен только для старых выпусков без JSON
        text = (self._s.digests_dir / f"{day}.md").read_text(encoding="utf-8")
        return markdown.markdown(text)

    def _write_latest(self, day: str) -> None:
        digest = self._repo.load(day)
        if digest is not None:
            self._feed.write(day, LatestFeedWriter.items_from_digest(digest), digest.generated_at)
            return
        text = (self._s.digests_dir / f"{day}.md").read_text(encoding="utf-8")
        self._feed.write(day, LatestFeedWriter.items_from_markdown(text))
