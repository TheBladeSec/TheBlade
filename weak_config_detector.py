import json
import sys
import os
from banner_disclosure     import run_banner_disclosure
from https_redirect        import run_https_redirect_check
from ftp_anonymous         import run_ftp_anonymous_check
from directory_listing     import run_directory_listing_check
from admin_interface       import run_admin_interface_check
from reports               import generate_report


def load_results(file="result.json"):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    with open(os.path.join(base_dir, file), "r") as f:
        return json.load(f)

def load_port_file(filename):
    base_dir = os.path.dirname(os.path.abspath(__file__))
    filepath = os.path.join(base_dir, filename)
    if os.path.exists(filepath):
        with open(filepath, "r") as f:
            return json.load(f)
    return []

def get_status(results, port):
    for entry in results:
        if entry["port"] == port:
            return entry["status"]
    return None

def print_row(risk, port, service, remediation):
    risk_col    = f"{risk:<18}"
    port_col    = f"{str(port):^12}"
    service_col = f"{service:^16}"
    print(f"  {risk_col}  {port_col}  {service_col}  {remediation}")

def print_header():
    total = 125
    print("=" * total)
    print("WEAK CONFIGURATION DETECTION REPORT".center(90))
    print("=" * total)
    header_risk    = f"{'Risk Score(out of 10)':<18}"
    header_port    = f"{'Port No.':^12}"
    header_service = f"{'Service':^16}"
    header_remed   = "Remediation"
    print(f"  {header_risk}  {header_port}  {header_service}  {header_remed}")
    print("-" * total)

def check_ftp(results, findings):
    if get_status(results, 21) == "OPEN":
        findings.append((8.5, 21, "FTP", "Disable FTP and use SFTP or SCP instead."))

def check_telnet(results, findings):
    if get_status(results, 23) == "OPEN":
        findings.append((9.0, 23, "Telnet", "Disable Telnet and use SSH instead."))

def check_ssh(results, findings):
    if get_status(results, 22) == "OPEN":
        findings.append((3.0, 22, "SSH", "Restrict access to trusted IPs or VPN users."))

def check_http_without_https(results, findings):
    if get_status(results, 80) == "OPEN" and get_status(results, 443) != "OPEN":
        findings.append((7.0, 80, "HTTP", "HTTP is OPEN but HTTPS is CLOSED - Enable TLS."))

def check_database_ports(results, findings):
    db_services = {1433: "MSSQL", 3306: "MySQL", 5432: "PostgreSQL", 27017: "MongoDB"}
    for port, service in db_services.items():
        if get_status(results, port) == "OPEN":
            findings.append((8.0, port, service, "Restrict database access using firewalls."))

def check_rdp(results, findings):
    if get_status(results, 3389) == "OPEN":
        findings.append((8.5, 3389, "RDP", "Restrict access via VPN, firewall rules, or IP allowlists."))

def check_smb(results, findings):
    if get_status(results, 445) == "OPEN":
        findings.append((8.0, 445, "SMB", "Restrict SMB access and disable unnecessary shares."))

def check_vnc(results, findings):
    if get_status(results, 5900) == "OPEN":
        findings.append((7.5, 5900, "VNC", "Restrict access and use secure remote management."))

def check_snmp(results, findings):
    if get_status(results, 161) == "OPEN":
        findings.append((6.5, 161, "SNMP", "Disable if unused and avoid default community strings."))

def run_detection(ip, file="result.json"):
    print(f"\nLoading scan results from {file}...")
    results = load_results(file)
    print(f"Loaded {len(results)} port entries\n")

    findings = []
    check_ftp(results, findings)
    check_telnet(results, findings)
    check_ssh(results, findings)
    check_http_without_https(results, findings)
    check_database_ports(results, findings)
    check_rdp(results, findings)
    check_smb(results, findings)
    check_vnc(results, findings)
    check_snmp(results, findings)

    print_header()

    if findings:
        for risk, port, service, remediation in findings:
            print_row(f"[{risk}]", port, service, remediation)
    else:
        print("  No weak configurations detected.")

    print("=" * 125)
    print("Detection Complete")

    http_open  = get_status(results, 80)  == "OPEN"
    https_open = get_status(results, 443) == "OPEN"
    ssh_open   = get_status(results, 22)  == "OPEN"
    ftp_open   = get_status(results, 21)  == "OPEN"

    advanced_results = {}

    if http_open or https_open or ssh_open or ftp_open:
        print()
        choice = input("Do you want to do Advanced Detection? [Y/n]: ").strip().lower()
        if choice in ("", "y"):
            open_ports = []
            if http_open:  open_ports.append(80)
            if https_open: open_ports.append(443)
            if ssh_open:   open_ports.append(22)
            if ftp_open:   open_ports.append(21)

            advanced_results["banner_disclosure"] = run_banner_disclosure(ip, open_ports)
            advanced_results["https_redirect"]    = run_https_redirect_check(ip, open_ports)
            advanced_results["directory_listing"] = run_directory_listing_check(ip, open_ports)
            advanced_results["admin_interface"]   = run_admin_interface_check(ip, open_ports)
            advanced_results["ftp_anonymous"]     = run_ftp_anonymous_check(ip, open_ports)
        else:
            print("Skipping Advanced Detection.")

    # Generate PDF Report
    # Load the three separate port files written by testing.py
    print("\nGenerating PDF Report...")
    open_ports_data    = load_port_file("open_ports.json")
    closed_ports_data  = load_port_file("closed_ports.json")
    filtered_ports_data = load_port_file("filtered_ports.json")
    generate_report(ip, open_ports_data, closed_ports_data, filtered_ports_data, findings, advanced_results)


ip = sys.argv[1] if len(sys.argv) > 1 else input("\nEnter the IP Address that was scanned: ").strip()
run_detection(ip)