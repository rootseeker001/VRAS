"""The CSV and PDF forms of a compliance pack (see compliance.py). Both are made from the finished pack, never from the database."""

import csv
import io
from xml.sax.saxutils import escape

from app.services import branding_pdf
from app.services.partners import Branding
from app.services.reports import _cell

COVERAGE = {"evidenced": "Evidenced by VRAS", "partly": "Partly evidenced", "not_covered": "Not evidenced by VRAS"}
RESULT = {"ok": "Nothing to flag", "attention": "Needs attention", "no_data": "No data yet", "not_assessed": "Not assessed"}
CHECK = {"ok": "OK", "attention": "Attention", "info": "Note"}


def filename(pack: dict, ext: str) -> str:
    key = pack["framework"]["key"].replace("_", "-")
    return f"vras-{key}-pack-{pack['generated_at'][:10]}.{ext}"


def csv_bytes(pack: dict) -> bytes:
    out = io.StringIO(newline="")
    w = csv.writer(out)
    w.writerow(["framework", "control", "title", "vras_coverage", "current_result", "item", "status", "detail"])
    fw = pack["framework"]["name"]
    for c in pack["controls"]:
        base = [fw, c["id"], c["title"], COVERAGE[c["coverage"]], RESULT[c["result"]]]
        w.writerow([_cell(v) for v in base + ["What VRAS can show", "", c["note"]]])
        for ch in c["checks"]:
            w.writerow([_cell(v) for v in base + ["Check", CHECK[ch["status"]], ch["text"]]])
    w.writerow([])
    w.writerow(["organization", pack["organization"]])
    w.writerow(["scope", pack["scope"]["label"]])
    w.writerow(["period_days", pack["period_days"]])
    w.writerow(["generated_at", pack["generated_at"]])
    w.writerow(["fingerprint_sha256", pack["fingerprint"]])
    w.writerow(["note", pack["disclaimer"]])
    return ("﻿" + out.getvalue()).encode("utf-8")


# ------------------------------------------------------------------ PDF


def _latin(s: object) -> str:
    """The built-in PDF fonts only draw Latin-1: anything else becomes '?' instead of an empty box."""
    return str(s).encode("cp1252", "replace").decode("cp1252")


def pdf_bytes(pack: dict, branding: Branding | None = None) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
    from reportlab.lib.units import mm
    from reportlab.platypus import KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    base = getSampleStyleSheet()
    body = ParagraphStyle("body", parent=base["BodyText"], fontSize=9, leading=12)
    small = ParagraphStyle("small", parent=body, fontSize=8, leading=10, textColor=colors.HexColor("#475569"))
    h1 = ParagraphStyle("h1", parent=base["Title"], fontSize=18, leading=22, alignment=0)
    if branding is not None and branding.color:
        h1.textColor = colors.HexColor(branding.color)
    h2 = ParagraphStyle("h2", parent=base["Heading2"], fontSize=11, leading=14, spaceBefore=8, spaceAfter=2)

    def p(text: object, style=body) -> Paragraph:
        return Paragraph(escape(_latin(text)), style)

    tone = {"ok": "#15803d", "attention": "#b91c1c", "info": "#475569"}
    fw, s = pack["framework"], pack["summary"]
    story: list = [
        *branding_pdf.header(branding),
        p(f"{fw['name']}: evidence pack", h1),
        p(f"{pack['organization']}  |  {pack['scope']['label']}  |  last {pack['period_days']} days  |  generated {pack['generated_at']}", small),
        Spacer(1, 4 * mm),
        p(pack["disclaimer"], small),
        Spacer(1, 3 * mm),
    ]
    summary = Table(
        [
            ["Controls listed", "Evidenced", "Partly evidenced", "Not evidenced by VRAS", "Need attention now"],
            [s["controls"], s["evidenced"], s["partly"], s["not_covered"], s["attention"]],
        ],
        colWidths=[34 * mm] * 5,
    )
    summary.setStyle(
        TableStyle(
            [
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("FONTNAME", (0, 0), (-1, 0), "Helvetica-Bold"),
                ("FONTSIZE", (0, 1), (-1, 1), 14),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#f1f5f9")),
                ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1")),
                ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")),
            ]
        )
    )
    story += [summary, Spacer(1, 2 * mm)]

    for c in pack["controls"]:
        rows: list = [
            p(f"{c['id']}  {c['title']}", h2),
            p(f"{COVERAGE[c['coverage']]}  |  Current result: {RESULT[c['result']]}", small),
            p(c["asks"], body),
            p("What VRAS can show: " + c["note"], body),
        ]
        for ch in c["checks"]:
            rows.append(
                Paragraph(
                    f'<font color="{tone[ch["status"]]}"><b>{CHECK[ch["status"]]}:</b></font> {escape(_latin(ch["text"]))}',
                    body,
                )
            )
        story.append(KeepTogether(rows))

    f = pack["facts"]
    fi, m = f["findings"], f["machines"]
    story += [p("Key figures behind this pack", h2)]
    fact_rows = [
            ["Machines enrolled / reporting / silent", f"{m['total']} / {m['reporting']} / {m['silent']}"],
            ["Operating systems past end of support", m["os_support_ended"]],
            ["Open findings (past deadline)", f"{fi['open']} ({fi['past_deadline']})"],
            ["Open findings on CISA's exploited list", fi["open_known_exploited"]],
            ["Fixed in period (within deadline)", f"{fi['fixed_in_period']} ({fi['fixed_within_deadline']} of {fi['measured_fixes']} measured)"],
            ["Median / 90th percentile days to fix", f"{fi['median_days_to_fix']} / {fi['p90_days_to_fix']}"],
            ["Installed packages / library versions listed", f"{f['software']['packages']} / {f['software']['library_versions']}"],
            ["People (admin / analyst / read-only)", f"{f['people']['admins']} / {f['people']['analysts']} / {f['people']['viewers']}"],
            ["Audit log entries in period", f["audit"]["entries_in_period"]],
    ]
    facts = Table([[_latin(v) for v in row] for row in fact_rows], colWidths=[90 * mm, 80 * mm])
    facts.setStyle(TableStyle([("FONTSIZE", (0, 0), (-1, -1), 8), ("INNERGRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#e2e8f0")), ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#cbd5e1"))]))
    story += [facts, Spacer(1, 3 * mm), p(f"Fingerprint (SHA-256 of the pack data): {pack['fingerprint']}", small)]

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setFont("Helvetica", 7)
        canvas.setFillColor(colors.HexColor("#64748b"))
        canvas.drawString(
            18 * mm,
            10 * mm,
            _latin(f"{branding_pdf.footer_prefix(branding, 'evidence pack')}, {fw['name']}, generated {pack['generated_at']}. Not a certification.{branding_pdf.footer_credit(branding)}"),
        )
        canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, f"Page {doc.page}")
        canvas.restoreState()

    buf = io.BytesIO()
    doc = SimpleDocTemplate(
        buf, pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm, topMargin=16 * mm, bottomMargin=18 * mm,
        title=_latin(f"{fw['name']} evidence pack"), author=branding_pdf.author(branding), creator="VRAS",
    )
    doc.build(story, onFirstPage=footer, onLaterPages=footer)
    return buf.getvalue()
