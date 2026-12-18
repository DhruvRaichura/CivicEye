from typing import Callable, Protocol
from app.models.enums import ScanProfile


class ScanCancelledError(Exception):
    """Raised when a running scan job is cancelled by the user or system."""


class ScannerAdapter(Protocol):
    """Abstract scanner adapter interface so the job service stays tool-agnostic."""

    async def run_scan(
        self,
        target_url: str,
        profile: ScanProfile,
        timeout_seconds: int,
        *,
        cancellation_check: Callable[[], bool] | None = None,
    ) -> dict:
        """Execute a bounded scan and return {"report_bytes": bytes, "alerts": list[dict]}."""
        ...
