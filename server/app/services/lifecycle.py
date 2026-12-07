"""Is the operating system still supported by its maker?

A bundled table, checked against https://endoflife.date on 2026-12-06 (and, for older releases, the
vendors' published dates). "Ends on" is the end of security updates from the normal channel:
Ubuntu's standard support (not paid ESM), Debian LTS, Red Hat's maintenance phase (not paid ELS),
Microsoft's end of servicing (not paid ESU). Apple publishes no dates: for macOS the table uses Apple's
long-standing habit of patching the latest three releases, so a release is counted as ended when the release
three newer than it ships (mid-September each year); those dates are estimates and the dashboard says so.
Update the table when a new release appears or a date moves.

Unknown systems (rolling distributions, Windows long-term-servicing editions, releases newer than this
table) return None: we say nothing rather than guess.
"""

import re
from datetime import date

CHECKED_ON = date(2026, 12, 6)
ENDING_SOON_DAYS = 180

D = date.fromisoformat
UBUNTU = {"18.04": D("2023-05-31"), "20.04": D("2025-05-31"), "22.04": D("2027-06-01"), "24.04": D("2029-05-31")}
DEBIAN = {9: D("2022-06-30"), 10: D("2024-06-30"), 11: D("2026-08-31"), 12: D("2028-06-30"), 13: D("2030-06-30")}
RHEL = {6: D("2020-11-30"), 7: D("2024-06-30"), 8: D("2029-05-31"), 9: D("2032-05-31"), 10: D("2035-05-31")}
RHEL_CLONE = {8: D("2029-05-31"), 9: D("2032-05-31")}  # AlmaLinux and Rocky Linux follow RHEL
CENTOS_LINUX = {6: D("2020-11-30"), 7: D("2024-06-30"), 8: D("2021-12-31")}
CENTOS_STREAM = {8: D("2024-05-31"), 9: D("2027-05-31")}
WINDOWS_SERVER = {
    "2008 R2": D("2020-01-14"), "2012": D("2023-10-10"), "2012 R2": D("2023-10-10"),
    "2016": D("2027-01-12"), "2019": D("2029-01-09"), "2022": D("2031-10-14"), "2025": D("2034-11-14"),
}  # fmt: skip
SERVER_BUILDS = {7601: "2008 R2", 9200: "2012", 9600: "2012 R2", 14393: "2016", 17763: "2019", 20348: "2022", 26100: "2025"}
# macOS: security updates stop when the release three newer ships (estimates, except where it has already happened)
MACOS = {12: D("2024-09-16"), 13: D("2025-09-15"), 14: D("2026-09-14"), 15: D("2027-09-15"), 26: D("2028-09-15"), 27: D("2029-09-15")}
WINDOWS_10_END = D("2025-10-14")  # every Windows 10 release except the long-term-servicing editions
# Windows 11 by build: (name, Home/Pro end, Enterprise/Education end)
WINDOWS_11 = {
    22000: ("21H2", D("2023-10-10"), D("2024-10-08")),
    22621: ("22H2", D("2024-10-08"), D("2025-10-14")),
    22631: ("23H2", D("2025-11-11"), D("2026-11-10")),
    26100: ("24H2", D("2026-10-13"), D("2027-10-12")),
    26200: ("25H2", D("2027-10-12"), D("2028-10-10")),
}  # fmt: skip


def _result(name: str, ends: date | None, today: date) -> dict:
    if ends is None:
        status = "ended"
    elif ends < today:
        status = "ended"
    elif (ends - today).days <= ENDING_SOON_DAYS:
        status = "ending_soon"
    else:
        status = "supported"
    return {"name": name, "ends_on": ends, "status": status}


def _versioned(table: dict, major: int, label, today: date) -> dict | None:
    """Look up a release by number; a release older than anything in the table is simply 'ended'."""
    if major in table:
        return _result(label(major), table[major], today)
    if major < min(table):
        return _result(label(major), None, today)
    return None  # newer than our table


def _linux(text: str, today: date) -> dict | None:
    t = text.strip()
    if m := re.match(r"Ubuntu (\d{2})\.(\d{2})", t):
        cycle = f"{m[1]}.{m[2]}"
        if cycle in UBUNTU:
            return _result(f"Ubuntu {cycle} LTS", UBUNTU[cycle], today)
        if (int(m[1]), int(m[2])) < (18, 4):
            return _result(f"Ubuntu {cycle}", None, today)
        return None  # interim or newer release: not in the table
    if m := re.match(r"Debian GNU/Linux (\d+)", t):
        return _versioned(DEBIAN, int(m[1]), lambda v: f"Debian {v}", today)
    if m := re.match(r"Red Hat Enterprise Linux\D*(\d+)", t):
        return _versioned(RHEL, int(m[1]), lambda v: f"Red Hat Enterprise Linux {v}", today)
    if m := re.match(r"(AlmaLinux|Rocky Linux)\D*(\d+)", t):
        return _versioned(RHEL_CLONE, int(m[2]), lambda v: f"{m[1]} {v}", today)
    if m := re.match(r"CentOS Stream\D*(\d+)", t):
        return _versioned(CENTOS_STREAM, int(m[1]), lambda v: f"CentOS Stream {v}", today)
    if m := re.match(r"CentOS(?: Linux)?\D*(\d+)", t):
        return _versioned(CENTOS_LINUX, int(m[1]), lambda v: f"CentOS Linux {v}", today)
    return None


def _macos(os_version: str, today: date) -> dict | None:
    m = re.search(r"(\d+)(?:\.\d+)*", os_version)
    if not m:
        return None
    major = int(m[1])
    return _versioned(MACOS, major, lambda v: f"macOS {v}", today)


def _windows(os_version: str, os_name: str | None, os_build: str | None, edition: str | None, today: date) -> dict | None:
    blob = " ".join(x for x in (os_name, os_version) if x)
    m = re.search(r"\b10\.0\.(\d{4,5})\b", f"{os_build or ''} {os_version}")
    build = int(m[1]) if m else None
    is_server = "server" in blob.lower()
    if is_server:
        year = re.search(r"\b(2008 R2|2012 R2|2012|2016|2019|2022|2025)\b", blob)
        key = year[1] if year else SERVER_BUILDS.get(build)
        if key in WINDOWS_SERVER:
            return _result(f"Windows Server {key}", WINDOWS_SERVER[key], today)
        return None
    if build is None:
        return None
    ed = (edition or "").lower()
    if ed.endswith("s") and ("enterprise" in ed or "iot" in ed):
        return None  # long-term servicing: a different, much longer calendar
    if build >= 22000:
        if build not in WINDOWS_11:
            return None
        name, home_pro, enterprise = WINDOWS_11[build]
        is_enterprise = ed.startswith(("enterprise", "education"))
        return _result(f"Windows 11 {name}", enterprise if is_enterprise else home_pro, today)
    if build >= 10240:
        return _result("Windows 10", WINDOWS_10_END, today)
    return _result("Windows (before 10)", None, today)


def check(
    os_type: str,
    os_version: str | None,
    *,
    os_name: str | None = None,
    os_build: str | None = None,
    os_edition: str | None = None,
    today: date | None = None,
) -> dict | None:
    """{"name", "ends_on", "status": supported | ending_soon | ended} or None when we cannot tell."""
    today = today or date.today()
    if os_type == "windows":
        return _windows(os_version or "", os_name, os_build, os_edition, today)
    if os_type == "linux":
        return _linux(os_name or os_version or "", today) or (_linux(os_version, today) if os_version else None)
    if os_type == "macos":
        # the system details (os_name) are refreshed every report; os_version is only what the machine said at sign-up
        return _macos(os_name or os_version or "", today)
    return None
