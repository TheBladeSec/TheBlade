import socket
import csv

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
    service={
        21:"FTP",
        22:"SSH",
        23:"Telnet",
        80:"HTTP",
        443:"HTTPS",
        445:"SMB",
    }

    return service.get(port,"Unknown")


def scan_risk(port):
    if port in [21,23,445]:
        return "HIGH"
    elif port in [22,80]:
        return "MEDIUM"
    elif port==443:
        return "LOW"
    

url=input("Enter IP Address=")
ports=[21,22,23,80,443,445]

with open("Test.csv","w",newline="") as file:
    writer=csv.writer(file)

    writer.writerow(["IP","Port","STATUS","SERVICE","RISK"])
    print("Scanning Ports....")

    for port in ports:
        status=scan_port(url,port)
        service=scan_service(port)
        risk=scan_risk(port)

        print(f"PORT {port}->{status}->{service}->{risk}")
        writer.writerow([url,port,status,service,risk,])

