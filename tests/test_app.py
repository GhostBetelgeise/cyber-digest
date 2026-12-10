import json
from datetime import datetime, timezone

from config import Settings
from fakes import KEV_DATA, KEV_URL, NVD_DATA, NVD_URL, FakeHttp
from fetch import FetchResult
from main import DigestApplication
from markdown_export import MarkdownExporter
from models import Article, DigestItem
from render_site import SiteBuilder
from state import StateStore
from storage import DigestRepository
from vulns import DescriptionTranslator, KevClient, NvdClient, VulnerabilityCollector

NOW = datetime(2026, 12, 10, 5, 17, tzinfo=timezone.utc)


class FakeFetcher:
    def __init__(self, articles, failed=()):
        self.articles, self.failed, self.since = articles, list(failed), None

    def fetch(self, since, is_seen):
        self.since = since
        return FetchResult([a for a in self.articles if not is_seen(a.link)], self.failed)


class FakeSummarizer:
    """Обрабатывает все статьи, кроме тех, чьи ссылки перечислены в `bad`."""

    def __init__(self, bad=()):
        self.bad = set(bad)

    def summarize(self, article):
        if article.link in self.bad:
            return None
        return DigestItem(article.source, article.title, article.link, "Резюме", "уязвимости", 5,
                          ["CVE-2026-131530"])


def build_app(tmp_path, articles, bad=(), failed=()):
    settings = Settings(digests_dir=tmp_path / "digests", docs_dir=tmp_path / "docs")
    http = FakeHttp({KEV_URL: KEV_DATA, (NVD_URL, "CVE-2026-131530"): NVD_DATA["CVE-2026-131530"],
                     (NVD_URL, "CVE-2026-61500"): {"vulnerabilities": []}})
    repo = DigestRepository(settings.digests_dir)
    state = StateStore(settings.state_file, settings.legacy_seen_file)
    collector = VulnerabilityCollector(KevClient(http, KEV_URL),
                                       NvdClient(http, NVD_URL, sleep=lambda s: None),
                                       DescriptionTranslator(None))
    fetcher = FakeFetcher(articles, failed)
    app = DigestApplication(settings, state, fetcher, FakeSummarizer(bad), collector, repo,
                            MarkdownExporter(), SiteBuilder(settings, repo), clock=lambda: NOW)
    return app, state, repo, fetcher, settings


ART = Article("BC", "Cisco flaw", "http://a", "text")


def test_happy_path_creates_digest_site_state(tmp_path):
    app, state, repo, _, settings = build_app(tmp_path, [ART])
    assert app.run() == 0
    digest = repo.load("2026-12-10")
    assert [i.link for i in digest.items] == ["http://a"]
    assert digest.vulnerabilities[0].cve_id == "CVE-2026-131530"
    assert (tmp_path / "digests/2026-12-10.md").exists() and (tmp_path / "docs/index.html").exists()
    assert json.loads(settings.state_file.read_text())["last_success"].startswith("2026-12-10T05:17")
    again = StateStore(settings.state_file)
    again.load("2026-12-10")
    assert again.is_seen("http://a")


def test_second_run_same_day_merges_instead_of_overwriting(tmp_path):
    app, *_ = build_app(tmp_path, [ART])
    app.run()
    app2, _, repo, *_ = build_app(tmp_path, [Article("BC", "Другая", "http://b", "t")])
    app2.run()
    assert {i.link for i in repo.load("2026-12-10").items} == {"http://a", "http://b"}


def test_llm_failure_everywhere_returns_error_and_keeps_articles_for_retry(tmp_path):
    app, state, repo, _, settings = build_app(tmp_path, [ART], bad={"http://a"})
    assert app.run() == 1
    assert repo.load("2026-12-10") is None and not settings.state_file.exists()


def test_partial_failure_does_not_advance_last_success(tmp_path):
    two = [ART, Article("BC", "Вторая", "http://b", "t")]
    app, state, repo, _, settings = build_app(tmp_path, two, bad={"http://b"})
    assert app.run() == 0
    data = json.loads(settings.state_file.read_text())
    assert data["last_success"] is None and "http://b" not in data["seen"] and "http://a" in data["seen"]
    assert any("Не удалось обработать" in w for w in repo.load("2026-12-10").warnings)


def test_window_starts_from_last_success_but_not_deeper_than_three_days(tmp_path):
    app, state, _, fetcher, _ = build_app(tmp_path, [])
    state.load("2026-12-10")
    state.mark_success(datetime(2026, 12, 9, 5, 17, tzinfo=timezone.utc))
    app.run()
    assert fetcher.since == datetime(2026, 12, 9, 4, 17, tzinfo=timezone.utc)
    app2, state2, _, fetcher2, _ = build_app(tmp_path / "x", [])
    state2.load("2026-12-10")
    state2.mark_success(datetime(2026, 11, 1, tzinfo=timezone.utc))
    app2.run()
    assert fetcher2.since == datetime(2026, 12, 7, 5, 17, tzinfo=timezone.utc)
