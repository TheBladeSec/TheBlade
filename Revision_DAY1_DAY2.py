import socket
import csv
import requests

def scan_service(url):
    if url.startswith("https://"):
        return "HTTPS"
    elif url.startswith("http://"):
        return "HTTP"

def scan_risks(url):
    if url.startswith("https://"):
        return "Low"
    elif url.startswith("http://"):
        return "MEDIUM"



url=input("Enter website=")
response=requests.get(url)
print(f"Status code={response.status_code}")
print(f"Server={response.headers.get("Server","Unknown")}\n")

service=scan_service(url)
risk=scan_risks(url)

print(f"Service Detected={service}")
print(f"Risk Level={risk}\n")

with open("web_audit.csv","w",newline="") as file:
    writer=csv.writer(file)
    writer.writerow(["URL","STATUS_CODE","SERVER","SERVICE","RISK"])

    writer.writerow([url,response.status_code,response.headers.get("Server","Unknown"),service,risk])



