"""Сборка сайта для GitHub Pages (папка docs/).

SiteBuilder превращает сохранённые выпуски в HTML-страницы, а LatestFeedWriter
пишет docs/data/latest.json, который читает бегущая строка на портфолио.
Старые выпуски, у которых есть только Markdown (до перехода на JSON),
по-прежнему показываются через библиотеку markdown.

Страница выпуска устроена так, чтобы основное читалось примерно за две минуты:
сверху общая картина, затем пять главных новостей (по одному предложению),
таблица уязвимостей с короткими описаниями. Всё остальное свёрнуто в
<details>, но не удалено: подробности и ссылки на оригиналы остаются на странице.
"""
from __future__ import annotations

import html
import json
import re
from datetime import date
from pathlib import Path
from urllib.parse import urlparse

from config import Settings
from models import Digest, DigestItem, Vulnerability
from storage import DigestRepository
from summary import DaySummary
from textutils import clean_summary, count_words, reading_minutes, split_first_sentence

CSS = """
:root{color-scheme:dark}
body{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.6 system-ui,sans-serif}
main{max-width:980px;margin:0 auto;padding:32px 20px 80px}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:24px}
h1{margin:0;font-size:28px}
h2{margin-top:36px;padding-bottom:6px;border-bottom:1px solid #30363d;color:#58a6ff}
h3{margin-top:24px;text-transform:capitalize;color:#c9d1d9}
ul{padding-left:20px}li{margin:14px 0}
ul.lead{max-width:75ch}ul.lead li{margin:6px 0}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
nav a{margin-right:16px}
.archive{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 28px}
.archive a{padding:4px 10px;border:1px solid #30363d;border-radius:6px;font-size:14px}
.readtime{margin:0 0 4px;color:#8b949e;font-size:14px}
ul.news{list-style:none;padding:0;max-width:75ch}
ul.news li{margin:12px 0;padding:4px 0 4px 14px;border-left:3px solid #30363d}
li.imp-5{border-left-color:#ff7b72aa}li.imp-4{border-left-color:#ffa657aa}li.imp-3{border-left-color:#58a6ffaa}
.cat{margin-left:8px;padding:0 8px;border:1px solid #30363d;border-radius:999px;color:#8b949e;font-size:12px}
.src{display:block;margin-top:2px;color:#8b949e;font-size:13px}
details.more,details.fold{margin-top:4px}
details.more>summary,details.fold>summary{cursor:pointer;color:#58a6ff;font-size:14px}
details.fold{margin:16px 0}
.table-wrap{overflow-x:auto;border:1px solid #30363d;border-radius:8px}
table{border-collapse:collapse;width:100%;min-width:760px;font-size:14px}
th,td{padding:10px 12px;text-align:left;vertical-align:top;border-bottom:1px solid #21262d}
th{background:#161b22;color:#8b949e;font-weight:600}
tr:last-child td{border-bottom:0}
.sev{font-weight:600}
.sev-critical{color:#ff7b72}.sev-high{color:#ffa657}.sev-medium{color:#e3b341}
.sev-low{color:#56d364}.sev-none,.sev-unknown{color:#8b949e}
.tag{display:inline-block;margin-top:4px;padding:1px 8px;border:1px solid #f8514966;border-radius:999px;color:#ff7b72;font-size:12px}
.due{display:inline-block;margin:0 6px 4px 0;padding:1px 8px;border:1px solid #30363d;border-radius:999px;color:#8b949e;font-size:12px}
.due-urgent{border-color:#f8514966;color:#ff7b72}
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
NVD_URL = "https://nvd.nist.gov/vuln/detail/{cve}"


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
    """Превращает один выпуск в HTML: общая картина, главные новости, таблица. Остальное свёрнуто."""

    VISIBLE_NEWS = 5      # сколько новостей показано сразу, остальные в свёртке
    URGENT_DAYS = 3       # срок исправления CISA через столько дней или раньше считается срочным
    DESCRIPTION_LIMIT = 200

    def render(self, digest: Digest) -> str:
        summary = DaySummary(digest)
        ranked = sorted(digest.items, key=lambda i: -i.importance)   # при равной важности порядок выпуска
        shown, hidden = ranked[: self.VISIBLE_NEWS], ranked[self.VISIBLE_NEWS:]
        urgent = self._urgent(digest)

        lead = [summary.stats_text(), summary.exploited_text()]
        if urgent:
            lead.append("Срок исправления по требованию CISA наступает в ближайшие дни: " + ", ".join(urgent) + ".")
        lead_html = "".join(f"<li>{_esc(text)}</li>" for text in lead)
        lead_html += "".join(f"<li>Важное: {_link(i.link, i.title)}</li>" for i in summary.top_items)

        parts = ["<h2>Главное за день</h2>", f'<ul class="lead">{lead_html}</ul>', "<h2>Новости</h2>"]
        if not digest.items:
            parts.append("<p>Новых статей за этот период нет.</p>")
        else:
            parts.append('<ul class="news">' + "".join(self._news_item(i) for i in shown) + "</ul>")
            if hidden:
                parts.append(f'<details class="fold"><summary>Ещё новостей: {len(hidden)}</summary>'
                             '<ul class="news">' + "".join(self._news_item(i) for i in hidden) + "</ul></details>")
        parts += ["<h2>Уязвимости</h2>", self._table(digest.vulnerabilities, digest.date)]
        parts += [f'<p class="warn">Внимание: {_esc(w)}</p>' for w in digest.warnings]

        minutes = reading_minutes(self._visible_words(lead, summary, shown, digest.vulnerabilities))
        parts.insert(0, f'<p class="readtime">Главное читается за ~{minutes} мин, подробности свёрнуты.</p>')
        return "\n".join(parts)

    # ------------------------------------------------------------- новости

    @staticmethod
    def _news_item(item: DigestItem) -> str:
        first, rest = split_first_sentence(clean_summary(item.summary))
        cves = ""
        if item.cves:
            cves = " (" + ", ".join(_link(NVD_URL.format(cve=c), c) for c in item.cves) + ")"
        more = f'<details class="more"><summary>подробнее</summary>{_esc(rest)}</details>' if rest else ""
        level = min(max(item.importance, 1), 5)
        return (f'<li class="imp imp-{level}"><strong>{_esc(item.title)}</strong>{cves}'
                f'<span class="cat">{_esc(item.category)}</span><br>{_esc(first)}{more}'
                f'<span class="src">Источник: {_link(item.link, item.source)}</span></li>')

    # --------------------------------------------------------- уязвимости

    def _table(self, vulns: list[Vulnerability], day: str) -> str:
        if not vulns:
            return "<p>Новых уязвимостей в этом выпуске нет.</p>"
        head = ("<tr><th>CVE и опасность</th><th>Уязвимый продукт</th>"
                "<th>Описание уязвимости</th><th>Как исправить</th></tr>")
        rows = "\n".join(self._row(v, day) for v in vulns)
        return f'<div class="table-wrap"><table>{head}\n{rows}</table></div>'

    def _row(self, v: Vulnerability, day: str) -> str:
        score = f" ({v.cvss_score})" if v.cvss_score is not None else ""
        tags = ""
        if v.exploited:
            tags += '<br><span class="tag">эксплуатируется</span>'
        if v.ransomware:
            tags += ' <span class="tag">вымогатели</span>'
        cve = _link(NVD_URL.format(cve=v.cve_id), v.cve_id)
        first, rest = split_first_sentence(v.description, self.DESCRIPTION_LIMIT)
        more = f'<details class="more"><summary>подробнее</summary>{_esc(rest)}</details>' if rest else ""
        links = " ".join(_link(u, f"бюллетень {n}") for n, u in enumerate(v.advisory_urls, 1))
        return (f"<tr><td><strong>{cve}</strong><br>"
                f'<span class="sev sev-{v.severity.value}">{_esc(v.severity.label)}{score}</span>{tags}</td>'
                f"<td>{_esc(v.product_display)}</td><td>{_esc(first)}{more}</td>"
                f"<td>{self._remediation_cell(v, day)} {links}</td></tr>")

    def _remediation_cell(self, v: Vulnerability, day: str) -> str:
        """Текст «как исправить»; срок CISA вынесен в отдельную метку, срочный подсвечен."""
        left = self._days_left(v.due_date, day)
        if left is None:
            return _esc(v.remediation)
        text = re.sub(r"\s*Срок устранения по требованию CISA:.*$", "", v.remediation or "")
        css = "due due-urgent" if left <= self.URGENT_DAYS else "due"
        return f'<span class="{css}">срок CISA: {_esc(v.due_date)}</span>{_esc(text)}'

    # ------------------------------------------------------------ вспомогательное

    @staticmethod
    def _days_left(due: str | None, day: str) -> int | None:
        """Сколько дней от даты выпуска до срока исправления; None, если срока нет или дата не разобралась."""
        try:
            return (date.fromisoformat(due) - date.fromisoformat(day)).days
        except (TypeError, ValueError):
            return None

    def _urgent(self, digest: Digest) -> list[str]:
        """CVE, у которых срок исправления по требованию CISA наступает в ближайшие дни (или уже наступил)."""
        found = []
        for v in digest.vulnerabilities:
            left = self._days_left(v.due_date, digest.date)
            if v.exploited and left is not None and left <= self.URGENT_DAYS:
                found.append(v.cve_id)
        return found

    def _visible_words(self, lead: list[str], summary: DaySummary, shown: list[DigestItem],
                       vulns: list[Vulnerability]) -> int:
        """Сколько слов видно без раскрытия свёрнутых блоков: по ним считается время чтения."""
        words = sum(count_words(t) for t in lead) + sum(count_words(i.title) for i in summary.top_items)
        for item in shown:
            words += count_words(item.title) + count_words(split_first_sentence(clean_summary(item.summary))[0])
        for v in vulns:
            words += count_words(v.product_display) + count_words(split_first_sentence(v.description, self.DESCRIPTION_LIMIT)[0])
        return words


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
