"""Write the Windows "Details" tab (file version, product name, publisher) for PyInstaller.

    python agent/windows/make_version_file.py version_info.txt
    pyinstaller --onefile --name vras-agent --version-file version_info.txt ...

An executable with no version resource shows blank details in Explorer and is treated with more suspicion by
antivirus products, so every release carries one. The numbers come from agent/shared/version.py, the single
place the version lives.
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from agent.shared.version import __version__  # noqa: E402

COMPANY = "VRAS"
PRODUCT = "VRAS Agent"
DESCRIPTION = "VRAS vulnerability inventory agent"
COPYRIGHT = "Copyright (c) VRAS"


def numeric_version(version: str) -> tuple[int, int, int, int]:
    """'0.2.0' -> (0, 2, 0, 0). Windows wants exactly four integers."""
    nums = [int(p) for p in version.split(".")[:4]]
    return tuple(nums + [0] * (4 - len(nums)))  # type: ignore[return-value]


def render(version: str = __version__) -> str:
    v = numeric_version(version)
    return f"""# UTF-8
VSVersionInfo(
  ffi=FixedFileInfo(
    filevers={v},
    prodvers={v},
    mask=0x3f,
    flags=0x0,
    OS=0x40004,
    fileType=0x1,
    subtype=0x0,
    date=(0, 0)
  ),
  kids=[
    StringFileInfo([
      StringTable('040904B0', [
        StringStruct('CompanyName', '{COMPANY}'),
        StringStruct('FileDescription', '{DESCRIPTION}'),
        StringStruct('FileVersion', '{version}'),
        StringStruct('InternalName', 'vras-agent'),
        StringStruct('LegalCopyright', '{COPYRIGHT}'),
        StringStruct('OriginalFilename', 'vras-agent.exe'),
        StringStruct('ProductName', '{PRODUCT}'),
        StringStruct('ProductVersion', '{version}')
      ])
    ]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit("usage: make_version_file.py OUTPUT_FILE")
    Path(sys.argv[1]).write_text(render(), encoding="utf-8")
