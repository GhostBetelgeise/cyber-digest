import pytest

from config import Settings
from markdown_export import MarkdownExporter
from models import Digest, DigestItem, Severity, Vulnerability
from render_site import DigestHtmlRenderer, SiteBuilder
from storage import DigestRepository


def sample():
    return Digest(
        "2026-12-10", generated_at="2026-12-10T05:17:00+00:00", warnings=["NVD недоступен"],
        items=[DigestItem("BC", "Взлом <script>alert(1)</script>", "http://a", "Кратко", "утечки", 4)],
        vulnerabilities=[Vulnerability(
            "CVE-2026-1", "Cisco", "ESA", "Описание | с чертой", Severity.CRITICAL, 9.8, True,
            remediation="Обновить.", advisory_urls=["http://fix", "javascript:alert(1)"])])


def test_html_escapes_content_and_blocks_unsafe_links():
    html = DigestHtmlRenderer().render(sample())
    assert "<script>" not in html and "&lt;script&gt;" in html
    assert 'href="javascript:' not in html
    assert "Главное за день" in html and "Критическая (9.8)" in html and "эксплуатируется" in html
    assert html.index("Главное за день") < html.index("Новости") < html.index("Уязвимости")


def test_markdown_table_has_requested_columns_and_escapes_pipes():
    md = MarkdownExporter().render(sample())
    assert "| CVE и опасность | Уязвимый продукт | Описание уязвимости | Как исправить |" in md
    assert "Описание \\| с чертой" in md
    assert md.index("## Главное за день") < md.index("## Новости") < md.index("## Уязвимости")


def test_site_build_writes_pages_and_latest_feed(tmp_path):
    settings = Settings(digests_dir=tmp_path / "digests", docs_dir=tmp_path / "docs")
    repo = DigestRepository(settings.digests_dir)
    repo.save(sample())
    SiteBuilder(settings, repo).build()
    assert (tmp_path / "docs/2026-12-10.html").exists() and (tmp_path / "docs/index.html").exists()
    import json
    latest = json.loads((tmp_path / "docs/data/latest.json").read_text(encoding="utf-8"))
    assert latest["items"][0]["tags"] == ["утечки"] and latest["date"] == "2026-12-10"


def test_legacy_markdown_day_still_shown_and_feeds_ticker(tmp_path):
    pytest.importorskip("markdown")
    settings = Settings(digests_dir=tmp_path / "digests", docs_dir=tmp_path / "docs")
    settings.digests_dir.mkdir()
    (settings.digests_dir / "2026-12-08.md").write_text(
        "# Киберновости\n\n## утечки\n\n- **Взлом X**: кратко. [BC](https://bc/x)\n", encoding="utf-8")
    SiteBuilder(settings, DigestRepository(settings.digests_dir)).build()
    assert "Взлом X" in (tmp_path / "docs/index.html").read_text(encoding="utf-8")
    import json
    latest = json.loads((tmp_path / "docs/data/latest.json").read_text(encoding="utf-8"))
    assert latest["items"][0]["link"] == "https://bc/x"
