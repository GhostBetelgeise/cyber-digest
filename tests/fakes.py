"""Заглушки вместо сети и нейросети: тесты быстрые и не тратят токены."""
from __future__ import annotations

from http_client import HttpError


class FakeHttp:
    """Отдаёт заранее заданные ответы. Ключ: адрес или (адрес, номер CVE)."""

    def __init__(self, responses=None, fail_urls=()):
        self.responses = responses or {}
        self.fail_urls = set(fail_urls)
        self.calls = []

    def get_json(self, url, params=None, headers=None):
        self.calls.append((url, params))
        if url in self.fail_urls:
            raise HttpError(f"{url}: сбой")
        key = (url, params["cveId"]) if params else url
        return self.responses[key]

    def get_text(self, url, headers=None):
        if url in self.fail_urls:
            raise HttpError(f"{url}: сбой")
        return self.responses[url]


class FakeChat:
    """Возвращает заданный ответ или поднимает ошибку."""

    def __init__(self, answer="", error=None):
        self.answer, self.error, self.calls = answer, error, 0

    def complete(self, system, user, max_tokens):
        self.calls += 1
        if self.error:
            raise self.error
        return self.answer


KEV_URL = "https://kev.test/kev.json"
NVD_URL = "https://nvd.test/cve"

KEV_DATA = {"vulnerabilities": [
    {"cveID": "CVE-2026-131530", "vendorProject": "Cisco", "product": "Secure Email Gateway",
     "shortDescription": "Cisco AsyncOS contains a code injection vulnerability.",
     "dateAdded": "2026-12-09", "dueDate": "2026-12-12", "knownRansomwareCampaignUse": "Unknown",
     "notes": "https://sec.cloudapps.cisco.com/advisory/cisco-sa-esa ; BOD 26-04: "
              "https://www.cisa.gov/news-events/directives/bod-26-04 ; https://nvd.nist.gov/vuln/detail/CVE-2026-131530"},
    {"cveID": "CVE-2026-61500", "vendorProject": "Rejetto", "product": "HFS",
     "shortDescription": "Weak PRNG | pipe in text.", "dateAdded": "2026-11-30",
     "dueDate": "2026-12-03", "knownRansomwareCampaignUse": "Known", "notes": ""},
]}

NVD_DATA = {
    "CVE-2026-131530": {"vulnerabilities": [{"cve": {
        "id": "CVE-2026-131530",
        "descriptions": [{"lang": "es", "value": "hola"}, {"lang": "en", "value": "Code injection in AsyncOS."}],
        "metrics": {"cvssMetricV31": [
            {"type": "Secondary", "cvssData": {"baseScore": 5.0, "baseSeverity": "MEDIUM"}},
            {"type": "Primary", "cvssData": {"baseScore": 9.8, "baseSeverity": "CRITICAL"}}]},
        "references": [{"url": "https://cisco.test/fix", "tags": ["Vendor Advisory"]},
                       {"url": "https://blog.test/post", "tags": ["Third Party Advisory"]}],
    }}]},
}
