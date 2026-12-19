from app.models.finding import Finding

SEVERITY_BASE = {
    "critical": 40,
    "high": 30,
    "medium": 20,
    "low": 10,
    "info": 2,
    "unknown": 8,
}

ASSET_WEIGHT = {
    "critical": 20,
    "high": 14,
    "normal": 6,
    "low": 2,
}


def _enum_str(value) -> str:
    return (value.value if hasattr(value, "value") else str(value or "unknown")).lower()


def calculate_risk(
    finding: Finding,
    *,
    cvss_score: float | None = None,
    known_exploited: bool = False,
) -> tuple[int, str, list[str]]:
    """
    Transparent, explainable 0-100 risk prioritization heuristic.

    Returns (score, priority, reasons). The known_exploited flag must come only
    from a trusted KEV feed or reviewed analyst data, never untrusted client input.
    """
    sev_str = _enum_str(finding.severity)
    score = SEVERITY_BASE.get(sev_str, 8)
    reasons = [f"Scanner severity: {sev_str}"]

    if cvss_score is not None:
        score = max(score, round(float(cvss_score) * 4))
        reasons.append(f"CVSS base score: {float(cvss_score):.1f}")

    crit_str = (finding.asset_criticality or "normal").lower()
    score += ASSET_WEIGHT.get(crit_str, 6)
    reasons.append(f"Asset criticality: {crit_str}")

    if finding.internet_exposed:
        score += 10
        reasons.append("Asset is internet exposed")

    if known_exploited:
        score += 20
        reasons.append("Present in trusted known-exploited intelligence (CISA KEV)")

    conf_str = _enum_str(finding.confidence)
    if conf_str == "low":
        score -= 8
        reasons.append("Reduced due to low scanner confidence")

    score = max(0, min(100, score))
    if score >= 85:
        priority = "critical"
    elif score >= 65:
        priority = "high"
    elif score >= 40:
        priority = "medium"
    else:
        priority = "low"

    return score, priority, reasons
