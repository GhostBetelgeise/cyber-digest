from datetime import date

from fakes import KEV_DATA, KEV_URL, NVD_DATA, NVD_URL, FakeChat, FakeHttp
from models import Severity
from vulns import (DescriptionTranslator, KevClient, NvdClient, VulnerabilityCollector,
                   extract_cve_ids)


def make_collector(http, chat=None):
    return VulnerabilityCollector(
        KevClient(http, KEV_URL),
        NvdClient(http, NVD_URL, sleep=lambda s: None),
        DescriptionTranslator(chat), max_items=10)


def full_http():
    responses = {KEV_URL: KEV_DATA}
    for cve, data in NVD_DATA.items():
        responses[(NVD_URL, cve)] = data
    responses[(NVD_URL, "CVE-2026-61500")] = {"vulnerabilities": []}
    responses[(NVD_URL, "CVE-2026-999999")] = {"vulnerabilities": []}
    return FakeHttp(responses)


def test_extract_cve_ids_dedup_and_case():
    assert extract_cve_ids("cve-2026-1234 и CVE-2026-1234, CVE-2025-99999") == ["CVE-2026-1234", "CVE-2025-99999"]


def test_kev_advisory_urls_skip_generic_links():
    entry = KevClient(full_http(), KEV_URL).fetch()["CVE-2026-131530"]
    assert entry.advisory_urls == ["https://sec.cloudapps.cisco.com/advisory/cisco-sa-esa"]


def test_collect_builds_row_from_official_data_and_translates():
    result = make_collector(full_http(), FakeChat("Внедрение кода в AsyncOS.")).collect(
        {"CVE-2026-131530": "резюме новости"}, date(2026, 12, 9))
    row = next(v for v in result.vulnerabilities if v.cve_id == "CVE-2026-131530")
    assert row.severity is Severity.CRITICAL and row.cvss_score == 9.8   # берётся Primary-оценка
    assert row.exploited and row.product_display == "Cisco Secure Email Gateway"
    assert row.description == "Внедрение кода в AsyncOS."
    assert "https://cisco.test/fix" in row.advisory_urls
    assert "2026-12-12" in row.remediation
    assert result.warnings == []


def test_new_kev_entries_included_and_already_listed_skipped():
    collector = make_collector(full_http())
    ids = {v.cve_id for v in collector.collect({}, date(2026, 12, 9)).vulnerabilities}
    assert ids == {"CVE-2026-131530"}                       # 61500 добавлен раньше окна
    skipped = collector.collect({}, date(2026, 12, 9), frozenset({"CVE-2026-131530"}))
    assert skipped.vulnerabilities == []


def test_cve_only_in_news_uses_news_summary_and_is_sorted_after_exploited():
    result = make_collector(full_http()).collect(
        {"CVE-2026-999999": "Описание из новости"}, date(2026, 12, 9))
    assert [v.cve_id for v in result.vulnerabilities] == ["CVE-2026-131530", "CVE-2026-999999"]
    fresh = result.vulnerabilities[1]
    assert fresh.description == "Описание из новости" and not fresh.exploited
    assert fresh.remediation.startswith("Сведения об исправлении")


def test_kev_down_gives_warning_but_still_works():
    http = full_http()
    http.fail_urls.add(KEV_URL)
    result = make_collector(http).collect({"CVE-2026-131530": "новость"}, date(2026, 12, 9))
    assert any("KEV" in w for w in result.warnings)
    assert result.vulnerabilities[0].severity is Severity.CRITICAL and not result.vulnerabilities[0].exploited


def test_nvd_down_gives_warning_and_keeps_kev_data():
    http = full_http()
    http.fail_urls.add(NVD_URL)
    result = make_collector(http).collect({}, date(2026, 12, 9))
    assert any("NVD" in w for w in result.warnings)
    assert result.vulnerabilities[0].exploited and result.vulnerabilities[0].severity is Severity.UNKNOWN


def test_translation_failure_falls_back_to_original():
    result = make_collector(full_http(), FakeChat(error=RuntimeError("x"))).collect({}, date(2026, 12, 9))
    assert result.vulnerabilities[0].description == "Code injection in AsyncOS."
