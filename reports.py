import os
from datetime import datetime
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib import colors


def generate_report(ip, open_ports, closed_ports, filtered_ports, findings=None):
    # FIX 1: Never use mutable default arguments in Python.
    # Using None and assigning inside the function is the correct pattern.
    if findings is None:
        findings = []

    os.makedirs("reports", exist_ok=True)

    filename = f"reports/{ip}_report.pdf"
    doc = SimpleDocTemplate(filename, pagesize=letter)
    styles = getSampleStyleSheet()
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

        # FIX 2: Removed p["risk"] — risk key does not exist in port dictionaries.
        # Port entries only have: port, service, status (see result.json / testing.py).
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
        data = [["Risk Score", "Port", "Service", "Remediation"]]
        for risk, port, service, remediation in findings:
            data.append([str(risk), str(port), service, remediation])

        table = Table(data, colWidths=[70, 50, 80, 300])
        table.setStyle(TableStyle([
            ('BACKGROUND',   (0, 0), (-1, 0), colors.darkred),
            ('TEXTCOLOR',    (0, 0), (-1, 0), colors.white),
            ('GRID',         (0, 0), (-1, -1), 1, colors.black),
            ('FONTSIZE',     (0, 0), (-1, -1), 8),
            ('ROWBACKGROUNDS', (0, 1), (-1, -1), [colors.lightyellow, colors.white]),
            ('WORDWRAP',     (3, 1), (3, -1), 1),
        ]))
        story.append(table)
    else:
        story.append(Paragraph("No weak configurations detected.", styles['Normal']))

    doc.build(story)
    print(f"\n  Report saved: {filename}")