"""The partner look on PDFs: a header with logo and name in the accent colour, and the footer line.

Only appearance changes. Findings, figures, wording about what VRAS can show, and the insurer pack's signature are untouched.
"""

import io
from xml.sax.saxutils import escape

from app.services.partners import Branding


def _latin(s: object) -> str:
    return str(s).encode("cp1252", "replace").decode("cp1252")


def header(b: Branding | None, width_mm: float = 174) -> list:
    """Flowables to put above the title: logo and brand name. Empty when there is nothing to show."""
    if b is None or not (b.logo or b.name):
        return []
    from reportlab.lib import colors
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Image, Paragraph, Spacer, Table, TableStyle

    cells: list = []
    if b.logo:
        from reportlab.lib.utils import ImageReader

        w, h = ImageReader(io.BytesIO(b.logo)).getSize()
        height = 12 * mm
        width = min(height * w / h, 45 * mm)
        cells.append(Image(io.BytesIO(b.logo), width=width, height=width * h / w, hAlign="LEFT"))
    if b.name:
        style = ParagraphStyle("brand", parent=getSampleStyleSheet()["BodyText"], fontName="Helvetica-Bold", fontSize=12, leading=14, textColor=colors.HexColor(b.accent))
        cells.append(Paragraph(escape(_latin(b.name)), style))
    t = Table([cells], colWidths=None, hAlign="LEFT")
    t.setStyle(TableStyle([("VALIGN", (0, 0), (-1, -1), "MIDDLE"), ("LEFTPADDING", (0, 0), (-1, -1), 0), ("RIGHTPADDING", (0, 0), (-1, -1), 10)]))
    return [t, Spacer(1, 3 * mm)]


def footer_prefix(b: Branding | None, plain: str) -> str:
    """The start of the footer: 'VRAS evidence pack' becomes '<brand> evidence pack' for a partner's client."""
    if b is None:
        return f"VRAS {plain}"
    return f"{b.display_name} {plain}"


def footer_credit(b: Branding | None) -> str:
    """' Powered by VRAS.' unless the partner chose to hide it. Unbranded documents already name VRAS in the prefix."""
    if b is None or b.hide_credit:
        return ""
    return " Powered by VRAS."


def author(b: Branding | None) -> str:
    return "VRAS" if b is None else _latin(b.display_name)


def accent_hex(b: Branding | None) -> str | None:
    return None if b is None else b.color
