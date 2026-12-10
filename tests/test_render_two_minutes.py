from models import Digest, DigestItem, Severity, Vulnerability
from render_site import DigestHtmlRenderer


def item(n, importance, summary="Первое предложение. Второе предложение.", cves=()):
    return DigestItem(f"Src{n}", f"Заголовок {n}", f"https://orig.test/{n}", summary, "уязвимости", importance, list(cves))


def vuln(cve="CVE-2026-1", due="2026-12-12", description="Первое. Подробности второго предложения.", urls=("https://fix.test/a",)):
    return Vulnerability(cve, "Cisco", "ESA", description, Severity.CRITICAL, 9.8, True,
                         due_date=due, remediation="Обновить. Срок устранения по требованию CISA: " + str(due) + ".",
                         advisory_urls=list(urls))


def render(items=(), vulns=(), day="2026-12-10"):
    return DigestHtmlRenderer().render(Digest(day, list(items), list(vulns), []))


def test_five_most_important_news_are_shown_and_the_rest_folded():
    items = [item(i, imp) for i, imp in enumerate([1, 5, 2, 4, 3, 5, 1], 1)]
    html = render(items)
    visible, folded = html.split('<details class="fold">')
    assert "Ещё новостей: 2" in folded and "Заголовок 1<" in folded and "Заголовок 7<" in folded
    assert all(f"Заголовок {n}<" in visible for n in (2, 6, 4, 5, 3))
    assert visible.index("Заголовок 2<") < visible.index("Заголовок 4<") < visible.index("Заголовок 3<")


def test_only_first_sentence_is_visible_and_the_rest_is_under_details():
    html = render([item(1, 3)])
    assert "Первое предложение." in html
    assert '<details class="more"><summary>подробнее</summary>Второе предложение.</details>' in html


def test_remarks_about_the_article_are_not_shown_and_originals_stay_linked():
    html = render([item(1, 3, "Случилось важное. В тексте не указаны детали. Текст обрывается.", cves=["CVE-2026-9"])])
    assert "В тексте не указаны" not in html and "обрывается" not in html
    assert 'href="https://orig.test/1"' in html and "Источник:" in html
    assert 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-9"' in html


def test_urgent_deadline_is_marked_and_listed_in_the_lead():
    html = render([], [vuln("CVE-2026-1", "2026-12-12"), vuln("CVE-2026-2", "2026-12-30")])
    assert "наступает в ближайшие дни: CVE-2026-1." in html
    assert 'class="due due-urgent">срок CISA: 2026-12-12' in html
    assert 'class="due">срок CISA: 2026-12-30' in html
    assert "Срок устранения по требованию CISA" not in html


def test_vulnerability_description_is_short_and_original_links_remain():
    html = render([], [vuln()])
    assert "Критическая (9.8)" in html and "эксплуатируется" in html
    assert "<td>Cisco ESA</td><td>Первое.<details" in html
    assert 'href="https://fix.test/a"' in html and 'href="https://nvd.nist.gov/vuln/detail/CVE-2026-1"' in html


def test_reading_time_label_is_first_and_headings_keep_their_order():
    html = render([item(1, 5)], [vuln()])
    assert html.startswith('<p class="readtime">Главное читается за ~1 мин')
    assert html.index("Главное за день") < html.index("Новости") < html.index("Уязвимости")


def test_missing_or_broken_deadline_is_handled():
    html = render([], [vuln("CVE-2026-3", None), vuln("CVE-2026-4", "не дата")])
    assert "срок CISA" not in html
