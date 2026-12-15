"""Remediation hints for a finding: the command that updates the package, and a safe advisory link.

Package names come from the agent and CVE links from NVD, and the dashboard shows the command
for people to copy into a root shell. So nothing is ever pasted into a command unless it matches
a strict allow-list pattern; anything unusual gets no command at all (the finding still shows the
fixed version). A command is a hint, not an instruction: it is built when a finding is read and never stored.
"""

import re
from urllib.parse import urlsplit

# deb / rpm / pip names: letters, digits and + . _ : - only. No spaces, quotes, ; & | $ ` or newlines.
_SAFE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._:-]{0,99}$")
# Homebrew names: lower-case letters, digits and + . _ - @ (openssl@3, python@3.12, gcc@13)
_SAFE_BREW = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._@-]{0,99}$")
# npm allows a scope: @scope/name
_SAFE_NPM = re.compile(r"^(?:@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$")
# Windows display names have spaces and brackets ("Mozilla Firefox (x64 en-US)"); they go inside double quotes.
_SAFE_WIN_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 +._()#,-]{0,99}$")
# Windows drivers and firmware: winget's catalog has none of them ("No available upgrade found"), so no command is given
DRIVER_PATTERN = (
    r"(\bdrivers?\b|\bfirmware\b|\bchipset\b|\bbios\b|^realtek\b|^nvidia (graphics|geforce|physx|hd audio)"
    r"|^intel\(r\) (management engine|rapid storage|wireless|graphics|ethernet|chipset)|^amd (software|chipset|radeon))"
)
_DRIVER = re.compile(DRIVER_PATTERN, re.I)


def is_windows_driver(name: str) -> bool:
    return bool(_DRIVER.search(name))
_SAFE_VERSION = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+._~-]{0,59}$")  # for "name>=version"


def fix_command(
    install_source: str, name: str, fixed_version: str | None, os_type: str | None
) -> str | None:
    """The command that upgrades this package, or None when there is no safe, sensible one."""
    if install_source == "dpkg":
        if _SAFE_NAME.fullmatch(name):
            return f"sudo apt-get update && sudo apt-get install --only-upgrade {name}"
    elif install_source == "rpm":
        if _SAFE_NAME.fullmatch(name):
            return f"sudo dnf upgrade {name}"
    elif install_source == "pip":
        if _SAFE_NAME.fullmatch(name):
            py = "py -m pip" if (os_type or "").lower() == "windows" else "python3 -m pip"
            if fixed_version and _SAFE_VERSION.fullmatch(fixed_version):
                return f'{py} install --upgrade "{name}>={fixed_version}"'
            return f"{py} install --upgrade {name}"
    elif install_source == "npm":
        if _SAFE_NPM.fullmatch(name):
            return f"npm install {name}@latest"
    elif install_source == "brew":
        if _SAFE_BREW.fullmatch(name):
            return f"brew upgrade {name}"
    elif install_source in ("registry", "wmi"):
        if _SAFE_WIN_NAME.fullmatch(name) and not is_windows_driver(name):
            return f'winget upgrade --name "{name}"'
    return None  # 'manual' (kernel, OS) and anything unusual: no command


def safe_url(url: str | None) -> str | None:
    """Only plain http(s) links are passed to the dashboard (never javascript: or data: URLs)."""
    if not url or len(url) > 500 or re.search(r"[\s\x00-\x1f\x7f<>\"']", url):
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    return url if parts.scheme in ("http", "https") and parts.netloc else None
