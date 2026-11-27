import os
import datetime
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle, HRFlowable, Image
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle


def _esc(value) -> str:
    """Escape text for safe rendering inside ReportLab XML Paragraphs."""
    if value is None:
        return ""
    return escape(str(value))

def generate_pdf_report(scan_data: dict, output_path: str) -> str:
    doc = SimpleDocTemplate(
        output_path,
        pagesize=letter,
        rightMargin=40, leftMargin=40,
        topMargin=40, bottomMargin=40
    )

    styles = getSampleStyleSheet()

    # Custom styles
    title_style = ParagraphStyle(
        'DocTitle',
        parent=styles['Heading1'],
        fontSize=22,
        textColor=colors.HexColor('#1e293b'),
        spaceAfter=6
    )

    subtitle_style = ParagraphStyle(
        'DocSubTitle',
        parent=styles['Normal'],
        fontSize=11,
        textColor=colors.HexColor('#64748b'),
        spaceAfter=15
    )

    heading_style = ParagraphStyle(
        'SectionHeading',
        parent=styles['Heading2'],
        fontSize=14,
        textColor=colors.HexColor('#0f172a'),
        spaceBefore=12,
        spaceAfter=6
    )

    body_style = ParagraphStyle(
        'BodyDark',
        parent=styles['Normal'],
        fontSize=9.5,
        textColor=colors.HexColor('#334155'),
        spaceAfter=4
    )

    badge_style = ParagraphStyle(
        'Badge',
        parent=styles['Normal'],
        fontSize=10,
        textColor=colors.white,
        alignment=1
    )

    story = []

    # Title Banner with Logo
    logo_path = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'static', 'img', 'logo.png')
    title_para = Paragraph("Weavers Web Security Tester — Assessment Report", title_style)
    if os.path.exists(logo_path):
        logo_img = Image(logo_path, width=36, height=36)
        banner_table = Table([[logo_img, title_para]], colWidths=[46, 494])
        banner_table.setStyle(TableStyle([
            ('VALIGN', (0, 0), (-1, -1), 'MIDDLE'),
            ('LEFTPADDING', (0, 0), (-1, -1), 0),
            ('RIGHTPADDING', (0, 0), (-1, -1), 0),
            ('TOPPADDING', (0, 0), (-1, -1), 0),
            ('BOTTOMPADDING', (0, 0), (-1, -1), 4),
        ]))
        story.append(banner_table)
    else:
        story.append(title_para)
    story.append(Paragraph(f"Target URL: <b>{_esc(scan_data.get('target_url'))}</b> | Scan Date: {_esc(scan_data.get('scan_date'))}", subtitle_style))
    story.append(HRFlowable(width="100%", thickness=1.5, color=colors.HexColor('#cbd5e1'), spaceAfter=15))

    # Executive Summary / Score Box
    summary = scan_data.get('summary', {})
    findings = scan_data.get('findings', [])
    score = scan_data.get('security_score', 0)
    counts = summary.get('counts', {})

    total_findings = summary.get('total_findings', len(findings))

    secret_summary = scan_data.get('secret', {})
    unique_secrets = secret_summary.get('total_unique_findings')
    if not isinstance(unique_secrets, int):
        unique_secrets = secret_summary.get('total_secrets_found', 0)

    # Review status counts (for secret findings)
    review_counts = secret_summary.get('by_review_status', {})
    pending_count = review_counts.get('pending', 0)
    fp_count = review_counts.get('false_positive', 0)

    summary_data = [
        [Paragraph(f"<b>Overall Security Score:</b> {_esc(score)}/100 (Grade: {_esc(summary.get('grade', 'N/A'))})", body_style),
         Paragraph(f"<b>Total Findings:</b> {_esc(total_findings)} (Secrets: {_esc(unique_secrets)} unique)", body_style)],
        [Paragraph(f"<b>Secrets Pending Review:</b> {_esc(pending_count)}", body_style),
         Paragraph(f"<b>Secrets False Positives:</b> {_esc(fp_count)}", body_style)],
    ]
    summary_table = Table(summary_data, colWidths=[300, 240])
    summary_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,-1), colors.HexColor('#f8fafc')),
        ('BOX', (0,0), (-1,-1), 1, colors.HexColor('#e2e8f0')),
        ('PADDING', (0,0), (-1,-1), 10),
        ('VALIGN', (0,0), (-1,-1), 'MIDDLE'),
    ]))
    story.append(summary_table)
    story.append(Spacer(1, 15))

    # Severity Breakdown
    story.append(Paragraph("Severity Breakdown", heading_style))
    sev_data = [[
        Paragraph("<b>Critical</b>", body_style),
        Paragraph("<b>High</b>", body_style),
        Paragraph("<b>Medium</b>", body_style),
        Paragraph("<b>Low</b>", body_style),
        Paragraph("<b>Info</b>", body_style)
    ], [
        str(counts.get('Critical', 0)),
        str(counts.get('High', 0)),
        str(counts.get('Medium', 0)),
        str(counts.get('Low', 0)),
        str(counts.get('Informational', 0))
    ]]
    sev_table = Table(sev_data, colWidths=[108, 108, 108, 108, 108])
    sev_table.setStyle(TableStyle([
        ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#f1f5f9')),
        ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
        ('ALIGN', (0,0), (-1,-1), 'CENTER'),
        ('PADDING', (0,0), (-1,-1), 6),
    ]))
    story.append(sev_table)
    story.append(Spacer(1, 15))

    # Findings Section
    story.append(Paragraph("Identified Security Findings & Remediation", heading_style))
    findings = scan_data.get('findings', [])
    if not findings:
        story.append(Paragraph("No security findings or misconfigurations detected.", body_style))
    else:
        findings_table_data = [[
            Paragraph("<b>Severity</b>", body_style),
            Paragraph("<b>Category</b>", body_style),
            Paragraph("<b>Finding / Evidence</b>", body_style),
            Paragraph("<b>Confidence / Review</b>", body_style),
            Paragraph("<b>Remediation</b>", body_style)
        ]]
        for f in findings:
            raw_evidence = f.get('evidence') or f.get('summary') or 'N/A'
            evidence = _esc(raw_evidence)
            if f.get('redacted_value'):
                evidence = f"{evidence}<br/>Redacted value: {_esc(f.get('redacted_value'))}"
            if f.get('severity_reason'):
                evidence = f"{evidence}<br/><i>Reason: {_esc(f.get('severity_reason'))}</i>"
            confidence_review = f"{_esc(f.get('confidence', 'N/A'))} / {_esc(f.get('review_status', 'pending'))}"
            title = _esc(f.get('title') or f.get('pattern_name') or 'Finding')
            category = _esc(f.get('category') or f.get('pattern_name') or 'Security')
            remediation = _esc(f.get('remediation') or 'Review and remediate as appropriate.')
            findings_table_data.append([
                Paragraph(f"<b>{_esc(f.get('severity'))}</b>", body_style),
                Paragraph(category, body_style),
                Paragraph(f"<b>{title}</b><br/>{evidence}", body_style),
                Paragraph(confidence_review, body_style),
                Paragraph(remediation, body_style)
            ])

        f_table = Table(findings_table_data, colWidths=[65, 85, 180, 95, 115])
        f_table.setStyle(TableStyle([
            ('BACKGROUND', (0,0), (-1,0), colors.HexColor('#e2e8f0')),
            ('GRID', (0,0), (-1,-1), 0.5, colors.HexColor('#cbd5e1')),
            ('VALIGN', (0,0), (-1,-1), 'TOP'),
            ('PADDING', (0,0), (-1,-1), 6),
        ]))
        story.append(f_table)

    doc.build(story)
    return output_path