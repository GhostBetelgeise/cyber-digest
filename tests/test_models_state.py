from datetime import date, datetime, timezone

from models import Digest, DigestItem, Severity, Vulnerability
from state import StateStore


def test_severity_thresholds():
    assert Severity.from_cvss_score(9.8) is Severity.CRITICAL
    assert Severity.from_cvss_score(9.0) is Severity.CRITICAL
    assert Severity.from_cvss_score(7.5) is Severity.HIGH
    assert Severity.from_cvss_score(6.5) is Severity.MEDIUM
    assert Severity.from_cvss_score(2.0) is Severity.LOW
    assert Severity.from_cvss_score(None) is Severity.UNKNOWN
    assert Severity.parse("CRITICAL") is Severity.CRITICAL
    assert Severity.parse("странное") is Severity.UNKNOWN


def test_vulnerability_sorting_exploited_first():
    a = Vulnerability("CVE-1", severity=Severity.CRITICAL, cvss_score=9.9)
    b = Vulnerability("CVE-2", severity=Severity.MEDIUM, cvss_score=5.0, exploited=True)
    c = Vulnerability("CVE-3", severity=Severity.HIGH, cvss_score=8.0)
    assert [v.cve_id for v in sorted([a, b, c], key=Vulnerability.sort_key)] == ["CVE-2", "CVE-1", "CVE-3"]


def test_digest_roundtrip_and_merge_keeps_old_items_and_exploited_flag():
    old = Digest("2026-12-10", items=[DigestItem("S", "A", "l1", "x")],
                 vulnerabilities=[Vulnerability("CVE-1", exploited=True)], warnings=["w1"])
    new = Digest("2026-12-10", items=[DigestItem("S", "B", "l2", "y")],
                 vulnerabilities=[Vulnerability("CVE-1", exploited=False)], warnings=["w1", "w2"])
    merged = old.merge(new)
    assert {i.link for i in merged.items} == {"l1", "l2"}
    assert merged.vulnerabilities[0].exploited is True
    assert merged.warnings == ["w1", "w2"]
    assert Digest.from_dict(merged.to_dict()).to_dict() == merged.to_dict()


def test_categories_have_fixed_order_and_importance_inside():
    d = Digest("2026-12-10", items=[
        DigestItem("S", "t1", "1", "s", category="прочее", importance=1),
        DigestItem("S", "t2", "2", "s", category="уязвимости", importance=2),
        DigestItem("S", "t3", "3", "s", category="уязвимости", importance=5)])
    groups = d.items_by_category()
    assert [g[0] for g in groups] == ["уязвимости", "прочее"]
    assert [i.title for i in groups[0][1]] == ["t3", "t2"]


def test_state_roundtrip_and_legacy_migration(tmp_path):
    legacy = tmp_path / "seen.json"
    legacy.write_text('["http://a", "http://b"]')
    store = StateStore(tmp_path / "state.json", legacy)
    store.load("2026-12-10")
    assert store.is_seen("http://a")
    store.mark_success(datetime(2026, 12, 10, 5, 0, tzinfo=timezone.utc))
    store.save()
    again = StateStore(tmp_path / "state.json", legacy)
    again.load("2026-12-11")
    assert again.is_seen("http://b") and again.last_success.hour == 5


def test_state_prune_removes_oldest_by_date_not_alphabet(tmp_path):
    store = StateStore(tmp_path / "s.json")
    store.mark_seen("http://a-old", "2026-01-01")
    store.mark_seen("http://z-new", "2026-12-09")
    store.mark_seen("http://b-newer", "2026-12-10")
    store.prune(date(2026, 12, 10), retention_days=60, max_entries=10)
    assert not store.is_seen("http://a-old") and len(store) == 2
    store.prune(date(2026, 12, 10), retention_days=60, max_entries=1)
    assert store.is_seen("http://b-newer") and not store.is_seen("http://z-new")


def test_corrupt_state_does_not_crash(tmp_path):
    path = tmp_path / "state.json"
    path.write_text("{ not json")
    store = StateStore(path)
    store.load("2026-12-10")
    assert len(store) == 0 and store.last_success is None
