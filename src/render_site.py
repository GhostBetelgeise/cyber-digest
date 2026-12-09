from pathlib import Path
import markdown

CSS = """
:root{color-scheme:dark}
body{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.6 system-ui,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 20px 80px}
header{display:flex;justify-content:space-between;align-items:center;flex-wrap:wrap;gap:12px;margin-bottom:24px}
h1{margin:0;font-size:28px}
h2{margin-top:36px;padding-bottom:6px;border-bottom:1px solid #30363d;text-transform:capitalize;color:#58a6ff}
ul{padding-left:20px}li{margin:14px 0}
a{color:#58a6ff;text-decoration:none}a:hover{text-decoration:underline}
nav a{margin-right:16px}
.archive{display:flex;flex-wrap:wrap;gap:8px;margin:12px 0 28px}
.archive a{padding:4px 10px;border:1px solid #30363d;border-radius:6px;font-size:14px}
footer{margin-top:48px;color:#8b949e;font-size:14px}
"""

PAGE = """<!doctype html>
<html lang="ru"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{title}</title><style>{css}</style></head>
<body><main>
<header><h1>Cyber Digest</h1>
<nav><a href="{home}">Портфолио</a><a href="https://github.com/GhostBetelgeise/cyber-digest">GitHub</a></nav></header>
<div class="archive">{archive}</div>
{body}
<footer>Ежедневная сводка новостей ИБ. Резюме сделаны LLM по тексту статей и могут содержать неточности.</footer>
</main></body></html>"""

PORTFOLIO_URL = "https://ghostbetelgeise.github.io/"


def build_site():
    files = sorted(Path("digests").glob("????-??-??.md"), reverse=True)
    if not files:
        return
    out = Path("docs")
    out.mkdir(exist_ok=True)
    (out / ".nojekyll").write_text("")
    archive = "".join(f'<a href="{f.stem}.html">{f.stem}</a>' for f in files)
    for f in files:
        body = markdown.markdown(f.read_text(encoding="utf-8"))
        html = PAGE.format(title=f"Cyber Digest {f.stem}", css=CSS, home=PORTFOLIO_URL,
                           archive=archive, body=body)
        (out / f"{f.stem}.html").write_text(html, encoding="utf-8")
    latest = (out / f"{files[0].stem}.html").read_text(encoding="utf-8")
    (out / "index.html").write_text(latest, encoding="utf-8")