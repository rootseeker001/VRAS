"""The signed JSON and the one-page PDF of an insurer evidence pack (see insurer.py). Made from the finished pack, never from the database."""

import json
from xml.sax.saxutils import escape

from app.config import get_settings
from app.services import branding_pdf
from app.services.partners import Branding

ANSWER = {"yes": "Yes", "partly": "Partly", "no": "No", "not_evidenced": "Not evidenced by VRAS"}
TONE = {"yes": "#15803d", "partly": "#b45309", "no": "#b91c1c", "not_evidenced": "#475569"}


def filename(pack: dict, ext: str) -> str:
    return f"vras-insurer-evidence-{pack['generated_at'][:10]}.{ext}"


def json_bytes(pack: dict, signature: dict) -> bytes:
    """The file an insurer checks: the pack and its signature side by side."""
    return json.dumps({"pack": pack, "signature": signature}, indent=2, ensure_ascii=False).encode("utf-8")


def _latin(s: object) -> str:
    return str(s).encode("cp1252", "replace").decode("cp1252")


def pdf_bytes(pack: dict, signature: dict, branding: Branding | None = None) -> bytes:
    import io

    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=7.5, leading=9)
    small = ParagraphStyle("small", parent=body, fontSize=6.8, leading=8.2, textColor=colors.HexColor("#475569"))
    mono = ParagraphStyle("mono", parent=small, fontName="Courier", fontSize=6.2, leading=7.4, wordWrap="CJK")
    h1 = ParagraphStyle("h1", parent=base["Title"], fontSize=15, leading=18, alignment=0, spaceAfter=0)
    if branding is not None and branding.color:
        h1.textColor = colors.HexColor(branding.color)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=9, leading=11, spaceBefore=5, spaceAfter=2)

    def p(text: object, style=body) -> Paragraph:
        return Paragraph(escape(_latin(text)), style)

    h = pack["headline"]
    story: list = [
        *branding_pdf.header(branding),
        p("Cyber insurance evidence summary", h1),
        p(f"{pack['organization']}  |  {pack['scope']['label']}  |  as of {pack['generated_at']}  |  valid until {pack['valid_until']}", small),
        Spacer(1, 2 * mm),
        p(pack["statement"], small),
        Spacer(1, 2 * mm),
    ]
    cells = [
        ("Machines enrolled", h["machines"]),
        ("Reported in 48 h", h["reporting"]),
        ("Unsupported systems", h["unsupported_systems"]),
        ("Critical/high overdue", h["critical_high_past_deadline"]),
        ("Known-exploited open", h["open_known_exploited"]),
        ("Median days to fix", "n/a" if h["median_days_to_fix"] is None else h["median_days_to_fix"]),
    ]
    head = Table([[c[0] for c in cells], [c[1] for c in cells]], colWidths=[29 * mm] * 6)
    head.setStyle(
        TableStyle(
            [
                ("FONTSIZE", (0, 0), (-1, 0), 6.5), ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"), ("FONTSIZE", (0, 1), (-1, 1), 12),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"), ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")), ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
            ]
        )
    )
    story += [head, p("What VRAS can show", h2)]

    def table(rows: list[dict], widths) -> Table:
        data = [
            [
                p(r["question"]),
                Paragraph(f'<font color="{TONE[r["answer"]]}"><b>{ANSWER[r["answer"]]}</b></font>', body),
                p(r["detail"], small),
            ]
            for r in rows
        ]
        t = Table(data, colWidths=widths)
        t.setStyle(
            TableStyle(
                [
                    ("VALIGN", (0, 0), (-1, -1), "TOP"), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                    ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
                    ("TOPPADDING", (0, 0), (-1, -1), 2), ("BOTTOMPADDING", (0, 0), (-1, -1), 2),
                ]
            )
        )
        return t

    story.append(table(pack["answers"], [54 * mm, 28 * mm, 92 * mm]))
    story.append(p("Not visible to VRAS: answer these from other sources", h2))
    story.append(table(pack["not_evidenced"], [54 * mm, 28 * mm, 92 * mm]))

    verify_url = get_settings().dashboard_url.rstrip("/") + "/verify-evidence"
    story += [
        p("Signature", h2),
        p(
            f"Signed by VRAS ({signature['algorithm']}, key {signature['key_id']}). To check that this pack is genuine and unchanged, "
            f"open {verify_url} and upload the .json file that came with this PDF. The same check works offline with the public key below.",
            small,
        ),
        p(f"Fingerprint (SHA-256): {pack['fingerprint']}", mono),
        p(f"Public key: {signature['public_key']}", mono),
        p(f"Signature: {signature['value']}", mono),
    ]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 6.5)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(14 * mm, 8 * mm, _latin(f"{branding_pdf.footer_prefix(branding, 'insurer evidence summary')}, as of {pack['generated_at']}. Not an audit or a certification.{branding_pdf.footer_credit(branding)}"))
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=14 * mm, rightMargin=14 * mm, topMargin=11 * mm, bottomMargin=13 * mm,
        title=_latin(f"Insurer evidence summary, {pack['organization']}"), author=branding_pdf.author(branding), creator="VRAS",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
