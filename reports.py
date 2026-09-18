import os
from datetime import datetime
from xml.sax.saxutils import escape
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.lib import colors


def generate_report(ip, open_ports, closed_ports, filtered_ports, findings=None, advanced_results=None):

    if findings is None:
        findings = []
    if advanced_results is None:
        advanced_results = {}

    os.makedirs("reports", exist_ok=True)

    filename = f"reports/{ip}_report.pdf"
    doc = SimpleDocTemplate(filename, pagesize=letter)
    styles = getSampleStyleSheet()

    # Table cells that can hold long strings (remediation text, evidence,
    # URLs, banners, HTTP headers) must be Paragraph flowables to actually
    # wrap inside their column - plain strings never wrap and just run
    # off the page. cell()/header() wrap AND escape text, since banner
    # text, HTTP headers and redirect Location values come straight from
    # the scanned target and could otherwise break the mini-markup
    # Paragraph parses.
    cell_style   = ParagraphStyle('CellText',   parent=styles['Normal'], fontSize=8, leading=10)
    header_style = ParagraphStyle('HeaderText', parent=styles['Normal'], fontSize=9, leading=11, textColor=colors.white)

    def cell(text):
        return Paragraph(escape(str(text)), cell_style)

    def header(text):
        return Paragraph(escape(str(text)), header_style)

    story = []

    # Title
    story.append(Paragraph(f"Scan Report - {ip}", styles['Title']))
    story.append(Paragraph(f"Date: {datetime.now().strftime('%Y-%m-%d %H:%M')}", styles['Normal']))
    story.append(Spacer(1, 20))

    # Summary
    story.append(Paragraph("Summary", styles['Heading1']))
    story.append(Paragraph(f"Open Ports     : {len(open_ports)}", styles['Normal']))
    story.append(Paragraph(f"Closed Ports   : {len(closed_ports)}", styles['Normal']))
    story.append(Paragraph(f"Filtered Ports : {len(filtered_ports)}", styles['Normal']))
    story.append(Spacer(1, 20))

    # Open Ports Table
    if open_ports:
        story.append(Paragraph("Open Ports", styles['Heading1']))

        data = [["Port", "Service", "Status"]]
        for p in open_ports:
            data.append([str(p["port"]), p["service"], p["status"]])

        table = Table(data)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.red),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('GRID',       (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE',   (0, 0), (-1, -1), 9),
        ]))
        story.append(table)
        story.append(Spacer(1, 20))

    # Closed Ports Table
    if closed_ports:
        story.append(Paragraph("Closed Ports", styles['Heading1']))
        data = [["Port", "Service", "Status"]]
        for p in closed_ports:
            data.append([str(p["port"]), p["service"], p["status"]])

        table = Table(data)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.grey),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('GRID',       (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE',   (0, 0), (-1, -1), 9),
        ]))
        story.append(table)
        story.append(Spacer(1, 20))

    # Filtered Ports Table
    if filtered_ports:
        story.append(Paragraph("Filtered Ports", styles['Heading1']))
        data = [["Port", "Service", "Status"]]
        for p in filtered_ports:
            data.append([str(p["port"]), p["service"], p["status"]])

        table = Table(data)
        table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.orange),
            ('TEXTCOLOR',  (0, 0), (-1, 0), colors.white),
            ('GRID',       (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE',   (0, 0), (-1, -1), 9),
        ]))
        story.append(table)
        story.append(Spacer(1, 20))

    # Weak Configuration Findings Table
    story.append(Paragraph("Weak Configuration Findings", styles['Heading1']))
    if findings:
        data = [[header("Risk Score"), header("Port"), header("Service"), header("Remediation")]]
        for risk, port, service, remediation in findings:
            data.append([cell(risk), cell(port), cell(service), cell(remediation)])

        # NOTE: original colWidths (70+50+80+300=500) were wider than the
        # printable page width (~468pt with 1in margins), which combined
        # with the non-functional 'WORDWRAP' flag caused remediation text
        # to run straight off the page. Narrowed to fit, and cells are now
        # real Paragraphs so long remediation text wraps properly.
        table = Table(data, colWidths=[65, 45, 70, 280])
        table.setStyle(TableStyle([
            ('BACKGROUND',     (0, 0), (-1, 0), colors.darkred),
            ('GRID',           (0, 0), (-1, -1), 1, colors.black),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.lightyellow, colors.white]),
            ('VALIGN',         (0, 0), (-1, -1), 'TOP'),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("No weak configurations detected.", styles['Normal']))

    story.append(Spacer(1, 20))

    # ------------------------------------------------------------------
    # Advanced Detection Results
    #
    # advanced_results is an optional dict built by the caller from the
    # return values of the 5 Advanced Detection Engine functions:
    #   {
    #     "banner_disclosure": [...] ,        # list, from run_banner_disclosure()
    #     "https_redirect":    {...} | None,  # dict, from run_https_redirect_check()
    #     "directory_listing": [...],         # list, from run_directory_listing_check()
    #     "admin_interface":   [...],         # list, from run_admin_interface_check()
    #     "ftp_anonymous":     {...} | None,  # dict, from run_ftp_anonymous_check()
    #   }
    # A key is only present if that check actually ran. A list value of
    # [] / a dict value of None both mean "ran, nothing/not-applicable
    # found" - distinct from the key being absent entirely (check never
    # ran because Advanced Detection was skipped, or the required port
    # wasn't open).
    # ------------------------------------------------------------------
    if advanced_results:
        story.append(Paragraph("Advanced Detection Results", styles['Heading1']))
        story.append(Spacer(1, 8))

        # --- Banner Disclosure ---
        banner_findings = advanced_results.get("banner_disclosure")
        if banner_findings is not None:
            story.append(Paragraph("Banner Disclosure", styles['Heading2']))
            if banner_findings:
                data = [[header("Port"), header("Scheme"), header("Finding"), header("Evidence")]]
                for item in banner_findings:
                    data.append([
                        cell(item.get("port", "-")),
                        cell(item.get("scheme", "-")),
                        cell(item.get("finding", "-")),
                        cell(item.get("evidence", "-")),
                    ])
                table = Table(data, colWidths=[40, 55, 165, 200])
                table.setStyle(TableStyle([
                    ('BACKGROUND',     (0, 0), (-1, 0), colors.darkred),
                    ('GRID',           (0, 0), (-1, -1), 1, colors.black),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.lightyellow, colors.white]),
                    ('VALIGN',         (0, 0), (-1, -1), 'TOP'),
                ]))
                story.append(table)
            else:
                story.append(Paragraph("No banner disclosure detected. Banners are not exposed.", styles['Normal']))
            story.append(Spacer(1, 15))

        # --- HTTPS Redirect ---
        https_result = advanced_results.get("https_redirect")
        if https_result is not None:
            story.append(Paragraph("HTTPS Redirect Check", styles['Heading2']))
            status = https_result.get("status", "-")
            color = "green" if status == "SECURE" else ("red" if status in ("INSECURE", "ERROR") else "black")
            finding_txt  = escape(str(https_result.get("finding", "-")))
            evidence_txt = escape(str(https_result.get("evidence", "-")))
            story.append(Paragraph(
                f'<font color="{color}"><b>{finding_txt}</b></font> (Status: {escape(str(status))})',
                styles['Normal']
            ))
            story.append(Paragraph(f"Evidence: {evidence_txt}", styles['Normal']))
            story.append(Spacer(1, 15))

        # --- Directory Listing ---
        dir_findings = advanced_results.get("directory_listing")
        if dir_findings is not None:
            story.append(Paragraph("Directory Listing Check", styles['Heading2']))
            if dir_findings:
                data = [[header("Path"), header("URL"), header("Matched Signature")]]
                for item in dir_findings:
                    data.append([
                        cell(item.get("path", "-")),
                        cell(item.get("url", "-")),
                        cell(item.get("signature", "-")),
                    ])
                table = Table(data, colWidths=[80, 230, 150])
                table.setStyle(TableStyle([
                    ('BACKGROUND',     (0, 0), (-1, 0), colors.darkred),
                    ('GRID',           (0, 0), (-1, -1), 1, colors.black),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.lightyellow, colors.white]),
                    ('VALIGN',         (0, 0), (-1, -1), 'TOP'),
                ]))
                story.append(table)
            else:
                story.append(Paragraph("No directory listing detected across all checked paths.", styles['Normal']))
            story.append(Spacer(1, 15))

        # --- Admin Interface Exposure ---
        admin_findings = advanced_results.get("admin_interface")
        if admin_findings is not None:
            story.append(Paragraph("Admin Interface Exposure Check", styles['Heading2']))
            if admin_findings:
                data = [[header("Path"), header("Code"), header("Severity")]]
                for item in admin_findings:
                    code_txt = f"{item.get('code', '-')} {item.get('label', '')}".strip()
                    data.append([
                        cell(item.get("path", "-")),
                        cell(code_txt),
                        cell(item.get("severity", "-")),
                    ])
                table = Table(data, colWidths=[150, 70, 240])
                table.setStyle(TableStyle([
                    ('BACKGROUND',     (0, 0), (-1, 0), colors.darkred),
                    ('GRID',           (0, 0), (-1, -1), 1, colors.black),
                    ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.lightyellow, colors.white]),
                    ('VALIGN',         (0, 0), (-1, -1), 'TOP'),
                ]))
                story.append(table)
            else:
                story.append(Paragraph("No admin interfaces detected across all checked paths.", styles['Normal']))
            story.append(Spacer(1, 15))

        # --- FTP Anonymous Login ---
        ftp_result = advanced_results.get("ftp_anonymous")
        if ftp_result is not None:
            story.append(Paragraph("FTP Anonymous Login Check", styles['Heading2']))
            if ftp_result.get("vulnerable"):
                user_txt = escape(str(ftp_result.get("username", "-")))
                pass_txt = escape(str(ftp_result.get("password", "-")))
                story.append(Paragraph(
                    f'<font color="red"><b>VULNERABLE</b></font> - Logged in successfully with '
                    f'username "{user_txt}" and password "{pass_txt}".',
                    styles['Normal']
                ))
            else:
                reason_txt = escape(str(ftp_result.get("reason", "No anonymous credentials were accepted.")))
                story.append(Paragraph(
                    f'<font color="green"><b>SAFE</b></font> - {reason_txt}',
                    styles['Normal']
                ))
            story.append(Spacer(1, 15))

    doc.build(story)
    print(f"\n  Report saved: {filename}")