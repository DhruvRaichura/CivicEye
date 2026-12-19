import asyncio
from datetime import datetime, timedelta, timezone
import re
import httpx
from pydantic import BaseModel

from app.core.config import settings

CVE_REGEX = re.compile(r"^CVE-\d{4}-\d{4,}$")


class NvdEnrichment(BaseModel):
    """Normalized NVD CVE 2.0 response."""

    cve_id: str
    description: str
    cvss_score: float | None = None
    cvss_severity: str = "unknown"
    published: str | None = None
    last_modified: str | None = None
    references: list[str] = []
    weaknesses: list[str] = []


class NvdError(RuntimeError):
    """Raised when NIST NVD API lookup fails."""


class NvdClient:
    """Read-only NIST NVD CVE 2.0 API client with retry/backoff on 429 and transient errors."""

    base_url = "https://services.nvd.nist.gov/rest/json/cves/2.0"

    def __init__(self, max_retries: int = 2, backoff_seconds: float = 0.5):
        self.max_retries = max_retries
        self.backoff_seconds = backoff_seconds

    async def lookup(self, cve_id: str) -> NvdEnrichment | None:
        normalized = cve_id.strip().upper()
        if not CVE_REGEX.fullmatch(normalized):
            raise ValueError(f"Invalid CVE identifier: {cve_id}")

        headers = {"User-Agent": "CyberSentinel-Phase4/1.0"}
        if settings.NVD_API_KEY:
            headers["apiKey"] = settings.NVD_API_KEY

        last_exc: Exception | None = None
        for attempt in range(self.max_retries + 1):
            try:
                async with httpx.AsyncClient(
                    timeout=settings.NVD_TIMEOUT_SECONDS
                ) as client:
                    response = await client.get(
                        self.base_url,
                        params={"cveId": normalized},
                        headers=headers,
                    )
                    if response.status_code == 429 or response.status_code >= 500:
                        raise httpx.HTTPStatusError(
                            f"NVD HTTP {response.status_code}",
                            request=response.request,
                            response=response,
                        )
                    response.raise_for_status()
                    body = response.json()
                    break
            except (httpx.HTTPError, ValueError) as exc:
                last_exc = exc
                if attempt < self.max_retries:
                    await asyncio.sleep(self.backoff_seconds * (2**attempt))
                else:
                    raise NvdError(
                        f"NVD request failed: {type(exc).__name__}"
                    ) from last_exc

        items = body.get("vulnerabilities", [])
        if not items:
            return None

        cve = items[0].get("cve", {})
        desc = next(
            (
                d.get("value", "")
                for d in cve.get("descriptions", [])
                if d.get("lang") == "en"
            ),
            "",
        )
        metrics = cve.get("metrics", {})
        metric = None
        for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if metrics.get(key):
                metric = metrics[key][0].get("cvssData", {})
                break

        cwes = sorted(
            {
                d.get("value")
                for w in cve.get("weaknesses", [])
                for d in w.get("description", [])
                if (d.get("value") or "").startswith("CWE-")
            }
        )
        refs = [r.get("url") for r in cve.get("references", []) if r.get("url")]

        return NvdEnrichment(
            cve_id=normalized,
            description=desc,
            cvss_score=metric.get("baseScore") if metric else None,
            cvss_severity=(
                (metric.get("baseSeverity") or "unknown").lower()
                if metric
                else "unknown"
            ),
            published=cve.get("published"),
            last_modified=cve.get("lastModified"),
            references=refs[:30],
            weaknesses=cwes,
        )


def is_cache_fresh(
    fetched_at: datetime,
    *,
    ttl_hours: int | None = None,
    now: datetime | None = None,
) -> bool:
    """Return True if a cached NVD record is within its TTL."""
    ttl = ttl_hours if ttl_hours is not None else settings.NVD_CACHE_TTL_HOURS
    now_utc = now or datetime.now(timezone.utc)
    fetched_utc = (
        fetched_at.replace(tzinfo=timezone.utc)
        if fetched_at.tzinfo is None
        else fetched_at.astimezone(timezone.utc)
    )
    return (now_utc - fetched_utc) < timedelta(hours=ttl)
