"""Hide things that look like secrets in text before it leaves the machine (script output).

This is a safety net, not a guarantee: a script that prints a secret in a form we do not recognise will still show it.
The agent masks before it sends and the server masks again before it stores. Keep this file and
server/app/services/masking.py identical (a test compares them).
"""

import re

MASK = "[hidden]"
_KEYWORDS = r"(?:pass(?:word|wd|phrase)?|secret|token|api[_-]?key|access[_-]?key|private[_-]?key|authorization|bearer|credential|client[_-]?secret)"
# name = value, name: value, "name": "value", --name value, and headers such as "Authorization: Bearer abc"
_ASSIGN = re.compile(
    rf"(?P<k>(?:\b|[_-])[\w.-]*{_KEYWORDS}[\w.-]*[\"']?\s*[:=]\s*)(?P<v>\"[^\"\n]*\"|'[^'\n]*'|[^\s,;]+(?:[ \t]+[^\s,;]+)?)",
    re.IGNORECASE,
)
_FLAG = re.compile(rf"(?P<k>--?[\w-]*{_KEYWORDS}[\w-]*\s+)(?P<v>\S+)", re.IGNORECASE)
_BEARER = re.compile(r"(?P<k>\bBearer\s+)(?P<v>[A-Za-z0-9._~+/=-]{8,})", re.IGNORECASE)
_PEM = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?(?:-----END [A-Z ]*PRIVATE KEY-----|\Z)", re.DOTALL)
_URL_PASSWORD = re.compile(r"(?P<k>\b[a-z][a-z0-9+.-]*://[^\s/:@]+:)(?P<v>[^\s/@]+)(?=@)", re.IGNORECASE)
_LONG_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9]{20,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,})")


def mask_secrets(text: str) -> str:
    text = _PEM.sub(f"[private key {MASK}]", text)
    text = _URL_PASSWORD.sub(lambda m: m["k"] + MASK, text)
    text = _BEARER.sub(lambda m: m["k"] + MASK, text)
    text = _ASSIGN.sub(lambda m: m["k"] + MASK, text)
    text = _FLAG.sub(lambda m: m["k"] + MASK, text)
    return _LONG_TOKEN.sub(MASK, text)
