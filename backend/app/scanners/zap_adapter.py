import asyncio
import json
from typing import Callable
import httpx

from app.core.config import settings
from app.models.enums import ScanProfile
from app.scanners.base import ScanCancelledError


class ZapAdapter:
    """Bounded OWASP ZAP scanner adapter using allowlisted profiles only."""

    def __init__(
        self,
        base_url: str | None = None,
        api_key: str | None = None,
        poll_interval_seconds: float = 2.0,
    ):
        self.base_url = (base_url or settings.ZAP_API_URL).rstrip("/")
        self.api_key = api_key or settings.ZAP_API_KEY
        self.poll_interval_seconds = poll_interval_seconds

    async def _poll_until_complete(
        self,
        client: httpx.AsyncClient,
        status_path: str,
        scan_id: str,
        deadline: float,
        cancellation_check: Callable[[], bool] | None,
    ) -> None:
        loop = asyncio.get_running_loop()
        while True:
            if cancellation_check and cancellation_check():
                raise ScanCancelledError("Scan cancelled during execution.")
            if loop.time() >= deadline:
                raise TimeoutError("ZAP scan exceeded execution timeout.")

            resp = await client.get(
                f"{self.base_url}{status_path}",
                params={"apikey": self.api_key, "scanId": scan_id},
            )
            resp.raise_for_status()
            progress = int(resp.json().get("status", "0"))
            if progress >= 100:
                return
            await asyncio.sleep(self.poll_interval_seconds)

    async def run_scan(
        self,
        target_url: str,
        profile: ScanProfile,
        timeout_seconds: int,
        *,
        cancellation_check: Callable[[], bool] | None = None,
    ) -> dict:
        """Run a bounded ZAP spider/passive or active lab scan and export JSON alerts."""
        if profile not in (
            ScanProfile.zap_baseline_passive,
            ScanProfile.zap_safe_http,
            ScanProfile.zap_active_lab,
        ):
            raise ValueError(f"Unsupported scan profile: {profile}")

        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout_seconds

        async with httpx.AsyncClient(timeout=30.0) as client:
            if cancellation_check and cancellation_check():
                raise ScanCancelledError("Scan cancelled before starting ZAP spider.")

            spider_resp = await client.get(
                f"{self.base_url}/JSON/spider/action/scan/",
                params={
                    "apikey": self.api_key,
                    "url": target_url,
                    "maxChildren": "50",
                    "recurse": "true",
                },
            )
            spider_resp.raise_for_status()
            spider_id = str(spider_resp.json()["scan"])
            await self._poll_until_complete(
                client,
                "/JSON/spider/view/status/",
                spider_id,
                deadline,
                cancellation_check,
            )

            if profile == ScanProfile.zap_active_lab:
                ascan_resp = await client.get(
                    f"{self.base_url}/JSON/ascan/action/scan/",
                    params={
                        "apikey": self.api_key,
                        "url": target_url,
                        "recurse": "true",
                        "inScopeOnly": "false",
                    },
                )
                ascan_resp.raise_for_status()
                ascan_id = str(ascan_resp.json()["scan"])
                await self._poll_until_complete(
                    client,
                    "/JSON/ascan/view/status/",
                    ascan_id,
                    deadline,
                    cancellation_check,
                )

            alerts_resp = await client.get(
                f"{self.base_url}/JSON/core/view/alerts/",
                params={"apikey": self.api_key, "baseurl": target_url},
            )
            alerts_resp.raise_for_status()
            alerts = alerts_resp.json().get("alerts", [])

            report_resp = await client.get(
                f"{self.base_url}/OTHER/core/other/jsonreport/",
                params={"apikey": self.api_key},
            )
            report_bytes = (
                report_resp.content
                if report_resp.status_code == 200
                else json.dumps({"alerts": alerts}).encode("utf-8")
            )
            return {"report_bytes": report_bytes, "alerts": alerts}
