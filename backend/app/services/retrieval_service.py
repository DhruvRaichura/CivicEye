from urllib.parse import urlsplit
from app.services.nvd_service import NvdEnrichment

TRUSTED_REFERENCE_HOSTS = {
    "nvd.nist.gov",
    "cwe.mitre.org",
    "owasp.org",
}


def is_allowed_reference_url(
    url: str, allowed_nvd_urls: set[str] | None = None
) -> bool:
    """Guardrail: reject invented or non-allowlisted URLs."""
    parsed = urlsplit(url.strip())
    if parsed.scheme not in ("https", "http") or not parsed.hostname:
        return False
    host = parsed.hostname.lower()
    if host in TRUSTED_REFERENCE_HOSTS:
        return True
    if allowed_nvd_urls and url in allowed_nvd_urls:
        return True
    return False


def retrieve_references(
    enrichment: NvdEnrichment | None, cwe_ids: list[str]
) -> list[dict]:
    """Deterministically retrieve NVD, MITRE CWE, and OWASP WSTG references."""
    refs: list[dict] = []
    allowed_nvd_urls: set[str] = set()

    if enrichment:
        refs.append(
            {
                "source": "NIST NVD",
                "title": f"CVE record {enrichment.cve_id}",
                "url": f"https://nvd.nist.gov/vuln/detail/{enrichment.cve_id}",
                "excerpt": enrichment.description[:900],
            }
        )
        for u in enrichment.references[:20]:
            allowed_nvd_urls.add(u)
            refs.append(
                {
                    "source": "NVD reference",
                    "title": "Vendor or advisory reference",
                    "url": u,
                    "excerpt": "",
                }
            )

    for raw_cwe in sorted(set(cwe_ids or [])):
        cwe = raw_cwe.strip().upper()
        if cwe.startswith("CWE-") and cwe[4:].isdigit():
            cwe_num = int(cwe[4:])
            refs.append(
                {
                    "source": "MITRE CWE",
                    "title": f"Weakness {cwe}",
                    "url": f"https://cwe.mitre.org/data/definitions/{cwe_num}.html",
                    "excerpt": "Official weakness definition and mitigation guidance.",
                }
            )

    refs.append(
        {
            "source": "OWASP",
            "title": "Web Security Testing Guide",
            "url": "https://owasp.org/www-project-web-security-testing-guide/",
            "excerpt": "General testing guidance; not proof that this alert is valid.",
        }
    )

    return [r for r in refs if is_allowed_reference_url(r["url"], allowed_nvd_urls)]
