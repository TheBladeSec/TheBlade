import socket
import json
import os
from ping_sweep import ping_host

def get_next_scan_folder():
    base = "scans"
    os.makedirs(base, exist_ok=True)
    
    existing = [d for d in os.listdir(base) if d.startswith("scan_") and os.path.isdir(os.path.join(base, d))]
    numbers = []
    for d in existing:
        try:
            numbers.append(int(d.split("_")[1]))
        except:
            pass
    
    next_num = max(numbers) + 1 if numbers else 1
    folder = os.path.join(base, f"scan_{next_num}")
    os.makedirs(folder)
    return folder

def scan_port(ip, port):
    try:
        s = socket.socket()
        s.settimeout(1)
        result = s.connect_ex((ip, port))
        s.close()
        if result == 0:
            return "OPEN"
        else:
            return "CLOSED"
    except socket.timeout:
        return "FILTERED"
    except Exception as e:
        return f"ERROR:{e}"

def scan_service(port):
    service = {
        21: "FTP", 22: "SSH", 23: "Telnet",
        80: "HTTP", 443: "HTTPS", 445: "SMB",
        3306: "MySQL", 27017: "MongoDB",
        8080: "Web Admin", 8443: "Secure Admin",
        161: "SNMP", 3389: "RDP", 5900: "VNC",
        5432: "PostgreSQL", 1433: "MSSQL"
    }
    return service.get(port, "Unknown")

# --- Main ---
ip = input("Enter IP Address: ")

if ping_host(ip):
    print(f"{ip} is Alive")
    print("Starting Port Scan...\n")
else:
    print(f"{ip} is not responding")
    exit()

ports = [21, 22, 23, 80, 443, 445, 3389, 5900, 161, 1433, 3306, 5432, 27017, 8080, 8443]
open_ports = []
closed_ports = []
filtered_ports = []

for port in ports:
    status = scan_port(ip, port)
    service = scan_service(port)
    result = {"port": port, "service": service, "status": status}

    if status == "OPEN":
        print(f"Port {port} -> OPEN -> {service}")
        open_ports.append(result)
    elif status == "CLOSED":
        closed_ports.append(result)
    elif status == "FILTERED":
        filtered_ports.append(result)

# --- Save to auto folder ---
scan_folder = get_next_scan_folder()

with open(os.path.join(scan_folder, "result.json"), "w") as f:
    json.dump(open_ports + closed_ports + filtered_ports, f, indent=4)

with open(os.path.join(scan_folder, "open_ports.json"), "w") as f:
    json.dump(open_ports, f, indent=4)

with open(os.path.join(scan_folder, "closed_ports.json"), "w") as f:
    json.dump(closed_ports, f, indent=4)

with open(os.path.join(scan_folder, "filtered_ports.json"), "w") as f:
    json.dump(filtered_ports, f, indent=4)

# Save scan info (which IP, when)
import datetime
info = {
    "ip": ip,
    "scanned_at": datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    "open": len(open_ports),
    "closed": len(closed_ports),
    "filtered": len(filtered_ports)
}
with open(os.path.join(scan_folder, "scan_info.json"), "w") as f:
    json.dump(info, f, indent=4)

print(f"\nScan Complete — Results saved in: {scan_folder}")
print(f"Open Ports     : {len(open_ports)}")
print(f"Closed Ports   : {len(closed_ports)}")
print(f"Filtered Ports : {len(filtered_ports)}")

import subprocess
subprocess.run(["python", "weak_config_detector.py", ip])