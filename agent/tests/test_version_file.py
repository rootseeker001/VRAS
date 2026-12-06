"""The Windows version resource that makes the .exe show proper details in Explorer."""

import pytest

from agent.shared.version import __version__
from agent.windows import make_version_file as mvf


def test_numeric_version_is_always_four_integers():
    assert mvf.numeric_version("0.3.0") == (0, 3, 0, 0)
    assert mvf.numeric_version("1.10") == (1, 10, 0, 0)
    assert mvf.numeric_version("1.2.3.4") == (1, 2, 3, 4)


def test_rendered_file_is_valid_and_carries_the_version():
    text = mvf.render()
    assert f"StringStruct('FileVersion', '{__version__}')" in text
    assert "OriginalFilename', 'vras-agent.exe'" in text

    # Same constructors PyInstaller offers; recording them proves the file is well-formed Python on every OS.
    class Rec:
        def __init__(self, *args, **kwargs):
            self.args, self.kwargs = args, kwargs

    names = "VSVersionInfo FixedFileInfo StringFileInfo StringTable StringStruct VarFileInfo VarStruct".split()
    info = eval(text, {n: type(n, (Rec,), {}) for n in names})  # noqa: S307 (our own generated text)
    assert info.kwargs["ffi"].kwargs["filevers"] == mvf.numeric_version(__version__)


def test_pyinstaller_accepts_the_file():
    """Runs where PyInstaller's Windows helpers exist (the Windows CI job); skipped elsewhere."""
    try:
        from PyInstaller.utils.win32 import versioninfo
    except ImportError:
        pytest.skip("PyInstaller's Windows version helpers are only importable on Windows")
    info = eval(mvf.render(), vars(versioninfo))  # noqa: S307
    assert __version__ in str(info)
