import json, re, time
from datetime import datetime, timedelta, timezone
from pathlib import Path
import feedparser

SOURCES = {
    "BleepingComputer": "https://www.bleepingcomputer.com/feed/",
    "The Hacker News": "https://thehackernews.com/feeds/posts/default?alt=rss",
}
MAX_CHARS = 6000
MAX_ARTICLES = 40
SEEN_FILE = Path("digests/seen.json")


def clean(html):
    text = re.sub(r"<[^>]+>", " ", html or "")
    return re.sub(r"\s+", " ", text).strip()


def load_seen():
    return set(json.loads(SEEN_FILE.read_text())) if SEEN_FILE.exists() else set()


def save_seen(seen):
    SEEN_FILE.write_text(json.dumps(sorted(seen)[-2000:]))


def fetch_articles():
    since = datetime.now(timezone.utc) - timedelta(hours=24)
    seen = load_seen()
    items = []
    for name, url in SOURCES.items():
        feed = feedparser.parse(url)
        for e in feed.entries:
            link = e.get("link")
            if not link or link in seen:
                continue
            ts = e.get("published_parsed") or e.get("updated_parsed")
            if ts and datetime.fromtimestamp(time.mktime(ts), timezone.utc) < since:
                continue
            body = e.get("content", [{}])[0].get("value") or e.get("summary", "")
            items.append({"source": name, "title": e.get("title", ""),
                          "link": link, "text": clean(body)[:MAX_CHARS]})
    return items[:MAX_ARTICLES], seen


if __name__ == "__main__":
    arts, _ = fetch_articles()
    for a in arts:
        print(a["source"], "|", a["title"], "|", len(a["text"]))
    print("Total:", len(arts))
