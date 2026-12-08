import json, os
from openai import OpenAI

client = OpenAI(api_key=os.environ["LLM_API_KEY"], base_url=os.environ["LLM_BASE_URL"])
MODEL = os.environ["LLM_MODEL"]
USAGE = {"in": 0, "out": 0}

SYSTEM = (
    "Ты аналитик SOC и готовишь ежедневную сводку новостей по кибербезопасности. "
    "Тебе дают заголовок и текст одной статьи.\n"
    "Правила:\n"
    "1. Используй только факты из текста. Не добавляй цифры, названия, CVE, IP-адреса и хэши, которых в тексте нет.\n"
    "2. Если данных не хватает, напиши \"в тексте не указано\".\n"
    "3. Ответ верни строго в JSON без пояснений.\n"
    "Формат: {\"summary\": \"2-3 предложения по-русски\", "
    "\"category\": \"уязвимости | утечки | вредоносное ПО | APT | регуляторика | прочее\", "
    "\"cves\": [\"CVE-...\"], \"importance\": 1}"
)


def ask(system, user, max_tokens):
    r = client.chat.completions.create(
        model=MODEL, max_tokens=max_tokens,
        messages=[{"role": "system", "content": system}, {"role": "user", "content": user}],
    )
    USAGE["in"] += r.usage.prompt_tokens
    USAGE["out"] += r.usage.completion_tokens
    return r.choices[0].message.content


def summarize_article(a):
    user = f"Заголовок: {a['title']}\nИсточник: {a['source']}\nСсылка: {a['link']}\n\nТекст:\n{a['text']}"
    raw = ask(SYSTEM, user, 300)
    try:
        data = json.loads(raw[raw.index("{"): raw.rindex("}") + 1])
    except ValueError:
        data = {"summary": "не удалось разобрать ответ", "category": "прочее", "cves": [], "importance": 1}
    cves = [c for c in data.get("cves", []) if c in a["text"]]
    return {**a, "summary": data.get("summary", ""), "category": data.get("category", "прочее"),
            "cves": cves, "importance": data.get("importance", 1)}


def build_digest(rows, date):
    by_cat = {}
    for r in rows:
        by_cat.setdefault(r["category"], []).append(r)
    lines = [f"# Киберновости за {date}", ""]
    for cat, items in by_cat.items():
        lines += [f"## {cat}", ""]
        for r in sorted(items, key=lambda x: -int(x["importance"] or 1)):
            cve = f" ({', '.join(r['cves'])})" if r["cves"] else ""
            lines.append(f"- **{r['title']}**{cve}: {r['summary']} [{r['source']}]({r['link']})")
        lines.append("")
    return "\n".join(lines)
