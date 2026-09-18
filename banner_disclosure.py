import requests
import re
import socket
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def has_version(server_string):
    return bool(re.search(r"[\d]+\.[\d]+", server_string))

def check_http_banner(ip, port, scheme):
    url = f"{scheme}://{ip}:{port}"
    try:
        response = requests.get(url, timeout=5, verify=False, allow_redirects=True)
        server   = response.headers.get("Server")
        x_powered = response.headers.get("X-Powered-By")

        findings = []

        if server:
            if has_version(server):
                findings.append({
                    "finding" : "Banner Disclosure (with Version)",
                    "evidence": f"Server: {server}",
                    "port"    : port,
                    "scheme"  : scheme.upper()
                })
            else:
                findings.append({
                    "finding" : "Banner Disclosure (no version)",
                    "evidence": f"Server: {server}",
                    "port"    : port,
                    "scheme"  : scheme.upper()
                })

        if x_powered:
            findings.append({
                "finding" : "Technology Disclosure via X-Powered-By",
                "evidence": f"X-Powered-By: {x_powered}",
                "port"    : port,
                "scheme"  : scheme.upper()
            })

        return findings

    except requests.exceptions.SSLError:
        return []
    except requests.exceptions.ConnectionError:
        return []
    except Exception:
        return []

def check_raw_banner(ip, port, service_name):
    try:
        s = socket.socket()
        s.settimeout(5)
        s.connect((ip, port))
        banner = s.recv(1024).decode(errors="ignore").strip()
        s.close()

        if not banner:
            return None

        finding = {
            "port"   : port,
            "scheme" : service_name
        }

        if has_version(banner):
            finding["finding"]  = f"{service_name} Banner Disclosure (with Version)"
            finding["evidence"] = f"Banner: {banner}"
        else:
            finding["finding"]  = f"{service_name} Banner Disclosure (no version)"
            finding["evidence"] = f"Banner: {banner}"

        return finding

    except Exception:
        return None

def run_banner_disclosure(ip, open_ports):
    print("\n" + "=" * 80)
    print("ADVANCED DETECTION - BANNER DISCLOSURE".center(80))
    print("=" * 80)

    all_findings = []

    # HTTP / HTTPS
    if 80 in open_ports:
        print(f"\n  Connecting to HTTP://{ip}:80 ...")
        all_findings.extend(check_http_banner(ip, 80, "http"))

    if 443 in open_ports:
        print(f"\n  Connecting to HTTPS://{ip}:443 ...")
        all_findings.extend(check_http_banner(ip, 443, "https"))

    # SSH
    if 22 in open_ports:
        print(f"\n  Connecting to SSH://{ip}:22 ...")
        result = check_raw_banner(ip, 22, "SSH")
        if result:
            all_findings.append(result)

    # FTP
    if 21 in open_ports:
        print(f"\n  Connecting to FTP://{ip}:21 ...")
        result = check_raw_banner(ip, 21, "FTP")
        if result:
            all_findings.append(result)

    print()
    if all_findings:
        for item in all_findings:
            print(f"  Finding  : {item['finding']}")
            print(f"  Evidence : {item['evidence']}")
            print(f"  Port     : {item['port']} ({item['scheme']})")
            print()
    else:
        print("  No banner disclosure detected. Banners are not exposed.")

    print("=" * 80)
    print("Banner Disclosure Check Complete")

    return all_findings