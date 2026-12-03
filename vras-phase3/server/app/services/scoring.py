"""Risk score: how dangerous is this CVE on this machine?

    final = cvss * W_CVSS + epss * W_EPSS + (W_EXPLOIT if a public exploit exists)
    capped to 0..100

With the default weights (7, 200, 10):
  * CVSS 0-10 contributes 0-70 points   (how bad is it if exploited)
  * EPSS 0-1  contributes 0-200 points  (how likely is exploitation soon)
  * a public exploit adds 10 points

EPSS is deliberately heavy: most CVEs have EPSS below 0.01, so it adds almost
nothing for them, but a CVE with EPSS above ~0.3 jumps straight to the top.
The weights and the severity cut-offs live in settings so you can tune them
without touching code.
"""

from app.config import Settings, get_settings

SEVERITY_ORDER = {"LOW": 1, "MEDIUM": 2, "HIGH": 3, "CRITICAL": 4}


def compute_score(
    cvss: float | None,
    epss: float | None,
    has_exploit: bool,
    settings: Settings | None = None,
) -> float:
    s = settings or get_settings()
    raw = (cvss or 0.0) * s.w_cvss + (epss or 0.0) * s.w_epss
    if has_exploit:
        raw += s.w_exploit
    return round(min(100.0, max(0.0, raw)), 2)


def severity_for(score: float, settings: Settings | None = None) -> str:
    s = settings or get_settings()
    if score >= s.sev_critical:
        return "CRITICAL"
    if score >= s.sev_high:
        return "HIGH"
    if score >= s.sev_medium:
        return "MEDIUM"
    return "LOW"


def meets_threshold(severity: str, threshold: str) -> bool:
    """Does `severity` reach an alert rule's `threshold` (e.g. HIGH rule fires on CRITICAL)?"""
    return SEVERITY_ORDER[severity] >= SEVERITY_ORDER[threshold]
