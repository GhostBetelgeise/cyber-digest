import time
from datetime import datetime, timezone
from types import SimpleNamespace

from fakes import FakeHttp
from fetch import FeedFetcher
from http_client import HttpError

SINCE = datetime(2026, 12, 9, 12, 0, tzinfo=timezone.utc)


def entry(link, hour, title="T", summary="<p>Hello   <b>world</b></p>", day=9):
    stamp = time.struct_time((2026, 12, day, hour, 0, 0, 0, 0, 0))
    return {"link": link, "title": title, "summary": summary, "published_parsed": stamp}


def fake_parser(entries):
    return lambda _: SimpleNamespace(entries=entries, bozo=False)


def make(entries, http=None, feeds=None, max_articles=40):
    return FeedFetcher(feeds or {"S": "http://feed"}, http or FakeHttp({"http://feed": "<rss/>"}),
                       max_chars=100, max_articles=max_articles, parser=fake_parser(entries),
                       user_agent="test")


def test_filters_old_seen_and_cleans_html():
    entries = [entry("http://new", 15), entry("http://old", 3), entry("http://seen", 16)]
    result = make(entries).fetch(SINCE, lambda link: link == "http://seen")
    assert [a.link for a in result.articles] == ["http://new"]
    assert result.articles[0].text == "Hello world"


def test_sorted_newest_first_and_capped():
    entries = [entry("http://1", 13), entry("http://2", 20), entry("http://3", 16)]
    result = make(entries, max_articles=2).fetch(SINCE, lambda _: False)
    assert [a.link for a in result.articles] == ["http://2", "http://3"]


def test_timestamps_treated_as_utc():
    result = make([entry("http://1", 15)]).fetch(SINCE, lambda _: False)
    assert result.articles[0].published == datetime(2026, 12, 9, 15, 0, tzinfo=timezone.utc)


def test_failed_source_is_reported_not_fatal():
    def parser(arg):
        if arg == "http://feed":                      # прямая попытка тоже падает
            raise OSError("down")
        return SimpleNamespace(entries=[], bozo=False)
    http = FakeHttp({}, fail_urls={"http://feed"})
    fetcher = FeedFetcher({"S": "http://feed"}, http, 100, 10, parser=parser, user_agent="t")
    result = fetcher.fetch(SINCE, lambda _: False)
    assert result.failed_sources == ["S"] and result.articles == []
