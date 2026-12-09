from datetime import datetime, timezone
from pathlib import Path
from fetch import fetch_articles, save_seen
from summarize import summarize_article, build_digest, USAGE, STATS
from render_site import build_site


def main():
    articles, seen = fetch_articles()
    if not articles:
        print("Новых статей нет")
        build_site()
        return
    rows = []
    for a in articles:
        rows.append(summarize_article(a))
        seen.add(a["link"])
    date = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    Path(f"digests/{date}.md").write_text(build_digest(rows, date), encoding="utf-8")
    save_seen(seen)
    build_site()
    print(f"Статей: {len(rows)}, токены вход/выход: {USAGE['in']}/{USAGE['out']}, статистика: {STATS}")


if __name__ == "__main__":
    main()