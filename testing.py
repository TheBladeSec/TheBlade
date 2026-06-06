import socket
import json
from ping_sweep import ping_host
from colorama import init, Fore, Style

init(autoreset=True)
 
def print_banner():
    R = Fore.RED
    X = Style.RESET_ALL
    banner = f"""
{R}  ████████╗██╗  ██╗███████╗    ██████╗ ██╗      █████╗ ██████╗ ███████╗
  ╚══██╔══╝██║  ██║██╔════╝    ██╔══██╗██║     ██╔══██╗██╔══██╗██╔════╝
     ██║   ███████║█████╗      ██████╔╝██║     ███████║██║  ██║█████╗
     ██║   ██╔══██║██╔══╝      ██╔══██╗██║     ██╔══██║██║  ██║██╔══╝
     ██║   ██║  ██║███████╗    ██████╔╝███████╗██║  ██║██████╔╝███████╗
     ╚═╝   ╚═╝  ╚═╝╚══════╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝
 
  ───────────────────────────────────────────────────────────
      [ N E T W O R K   S E C U R I T Y   A U D I T O R ]
  ───────────────────────────────────────────────────────────
  Version 1.0
  [+] Port Scanner Loaded
  [+] Service Detection Engine Loaded
  [+] Configuration Analyzer Loaded
  [+] Advanced Detection Engine Loaded{X}
    """
    print(banner)
 
print_banner()

def scan_port(ip,port):
    try:
        s=socket.socket()
        s.settimeout(1)

        result=s.connect_ex((ip,port))
        s.close()

        if result==0:
            return "OPEN"
        else:
            return "CLOSED"

    except socket.timeout:
        return "FILTERED"
    except Exception as e:
        return f"ERROR:{e}"
    

def scan_service(port):
 service = {
    21:"FTP",22:"SSH",23:"Telnet",
    80:"HTTP",443:"HTTPS",445:"SMB",
    3306:"MySQl",27017:"MongoDB",
    8080:"Web Admin",8443:"Secure Admin",
    161:"SNMP",3389:"RDP",5900:"VNC",
    5432:"PostgreSQL",1433:"MSSQL"
}
 return service.get(port,"Unknown")


# def scan_risk(port):
#    if port in [21, 23, 445, 3389, 5900, 161, 1433, 3306, 5432, 27017, 8080, 8443]:
#        return "HIGH"
#    elif port in [22, 80]:
#        return "MEDIUM"
#    elif port == 443:
#        return "LOW"
#    else:
#        return "UNKNOWN"

ip=input("Enter IP Address = ")
if ping_host(ip):
    print(f"{ip} is Alive")
    print("Starting Port Scan...\n")
else:
    print(f"{ip} is not responding")
    exit()


ports=[21,22,23,80,443,445,3389,5900,161,1433,3306,5432,27017,8080,8443]
open_ports = []
closed_ports = []
filtered_ports = []

for port in ports:
    status=scan_port(ip,port)
    service=scan_service(port)
    # risk=scan_risk(port)
    result = {
        "port": port,
        "service": service,
        # "risk": risk,
        "status": status
    }
    if status=="OPEN":
        print()
        print(f"Port {port} -> OPEN -> {service}")
        open_ports.append(result)
    elif status=="CLOSED":
        closed_ports.append(result)
    elif status=="FILTERED":
        filtered_ports.append(result)
    

results = open_ports+closed_ports+filtered_ports
with open("result.json", "w") as file:
    json.dump(results, file, indent=4)

with open("open_ports.json", "w") as file:
    json.dump(open_ports, file, indent=4)

with open("closed_ports.json", "w") as file:
    json.dump(closed_ports, file, indent=4)

with open("filtered_ports.json", "w") as file:
    json.dump(filtered_ports, file, indent=4)


print("\nScan Complete")

print(f"Open Ports     : {len(open_ports)}")
print(f"Closed Ports   : {len(closed_ports)}")
print(f"Filtered Ports : {len(filtered_ports)}")

#print("\nReports Generated:")
#print("result.json")
#print("open_ports.json")
#print("closed_ports.json")
#print("filtered_ports.json")

import subprocess
subprocess.run(["python", "weak_config_detector.py", ip])