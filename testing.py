import socket
import json

def scan_port(ip,port):
    try:
        s=socket.socket()
        s.settimeout(2)

        result=s.connect_ex((ip,port))
        s.close()

        if result==0:
            return "OPEN"
        else:
            return "CLOSED"
        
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


def scan_risk(port):
    if port in [21, 23, 445, 3389, 5900, 161, 1433, 3306, 5432, 27017, 8080, 8443]:
        return "HIGH"
    elif port in [22, 80]:
        return "MEDIUM"
    elif port == 443:
        return "LOW"
    else:
        return "UNKNOWN"

url=input("Enter IP Address=")
ports=[21,22,23,80,443,445,3389,5900,161,1433,3306,5432,27017,8080,8443]
open_ports = []
closed_ports = []
filtered_ports = []

for port in ports:
       
    s= socket.socket()
    s.settimeout(1)
    try:
        result = s.connect_ex((url,port))
        if result == 0:
            open_ports.append({"ports": port,"services":scan_service(port), "Status":"Open","risk":scan_risk(port)})
        else:
            closed_ports.append({"ports": port,"services":scan_service(port),"Status":"Closed","risk":scan_risk(port)})
    except:
         filtered_ports.append({"ports": port,"services":scan_service(port),"Status":"Filtered","risk":scan_risk(port)})

results = open_ports+closed_ports+filtered_ports
with open("result.json","w") as file:
    json.dump(results,file,indent=4)


