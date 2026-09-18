import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# Sources: OWASP WSTG (OTG-CONFIG-005), SecLists, common CMS/framework defaults
ADMIN_PATHS = [
    # Generic Admin
    "/admin",
    "/admin/",
    "/admin/login",
    "/admin/login.php",
    "/admin/index.php",
    "/admin/index.html",
    "/administrator",
    "/administrator/",
    "/administrator/index.php",
    "/administration",
    "/administration/",
    "/adminpanel",
    "/adminpanel/",
    "/admin-panel",
    "/admin-panel/",
    "/admin_area",
    "/admin_area/",
    "/manage",
    "/manage/",
    "/management",
    "/management/",
    "/manager",
    "/manager/",
    "/moderator",
    "/moderator/",
    "/webadmin",
    "/webadmin/",
    "/siteadmin",
    "/siteadmin/",

    # Login Pages
    "/login",
    "/login/",
    "/login.php",
    "/login.html",
    "/login.asp",
    "/logon",
    "/logon.php",
    "/signin",
    "/signin/",
    "/sign-in",
    "/sign-in/",

    # Control Panels
    "/cpanel",
    "/cpanel/",
    "/panel",
    "/panel/",
    "/controlpanel",
    "/controlpanel/",
    "/control-panel",
    "/control-panel/",
    "/portal",
    "/portal/",

    # Dashboard
    "/dashboard",
    "/dashboard/",
    "/dashboard/login",

    # WordPress (OWASP WSTG listed)
    "/wp-admin",
    "/wp-admin/",
    "/wp-admin/admin.php",
    "/wp-login.php",
    "/wp-admin/about.php",

    # Joomla (OWASP WSTG listed)
    "/administrator/index.php",
    "/joomla/administrator",
    "/joomla/administrator/",

    # Drupal
    "/user/login",
    "/admin/config",
    "/drupal/admin",

    # Django (OWASP / SecLists)
    "/admin/",
    "/django-admin/",

    # phpMyAdmin (OWASP WSTG listed)
    "/phpmyadmin",
    "/phpmyadmin/",
    "/phpMyAdmin",
    "/phpMyAdmin/",
    "/pma",
    "/pma/",
    "/myadmin",
    "/myadmin/",
    "/mysqladmin",
    "/mysqladmin/",
    "/MySQLadmin",
    "/MySQLAdmin",

    # Database Admin
    "/dbadmin",
    "/dbadmin/",
    "/db",
    "/db/",
    "/database",
    "/database/",
    "/adminer",
    "/adminer.php",

    # Server / Infrastructure Admin
    "/server-status",
    "/server-info",
    "/status",
    "/info",
    "/phpinfo",
    "/phpinfo.php",
    "/xmlrpc.php",
    "/config",
    "/config/",
    "/setup",
    "/setup/",
    "/install",
    "/install/",

    # Webmin / Tomcat / Jenkins / Common Tools
    "/manager/html",
    "/host-manager/html",
    "/jenkins",
    "/jenkins/",
    "/solr",
    "/solr/",
    "/kibana",
    "/kibana/",
    "/grafana",
    "/grafana/",
    "/nagios",
    "/nagios/",
    "/zabbix",
    "/zabbix/",

    # Alternate / Backend Paths
    "/secure",
    "/secure/",
    "/backend",
    "/backend/",
    "/console",
    "/console/",
    "/sys",
    "/sys/",
    "/system",
    "/system/",
    "/root",
    "/root/",
    "/superadmin",
    "/superadmin/",
    "/superuser",
    "/superuser/",
    "/secret",
    "/secret/",
    "/private",
    "/private/",
    "/hidden",
    "/hidden/",
    "/internal",
    "/internal/",
]

def get_http_label(code):
    labels = {200: "OK", 401: "Unauthorized", 403: "Forbidden"}
    return labels.get(code, "")

def get_severity(code):
    if code == 200:
        return "HIGH   - Interface is fully accessible without authentication"
    elif code == 401:
        return "MEDIUM - Interface exists and requires authentication (Unauthorized)"
    elif code == 403:
        return "MEDIUM - Interface exists but access is forbidden"
    return "UNKNOWN"

def check_path(base_url, path):
    url = base_url.rstrip("/") + path
    try:
        response = requests.get(url, timeout=5, verify=False, allow_redirects=True)
        code = response.status_code

        if code in (200, 401, 403):
            return {
                "path": path,
                "url" : url,
                "code": code,
            }

    except requests.exceptions.ConnectionError:
        pass
    except requests.exceptions.Timeout:
        pass
    except Exception:
        pass

    return None

def run_admin_interface_check(ip, open_ports):
    print("\n" + "=" * 80)
    print("ADVANCED DETECTION - ADMIN INTERFACE EXPOSURE CHECK".center(80))
    print("=" * 80)

    if 80 not in open_ports and 443 not in open_ports:
        print("\n  Skipping Admin Interface Check.")
        print("  Reason: No HTTP or HTTPS port is open.")
        print("=" * 80)
        return []

    base_urls = []
    if 80 in open_ports:
        base_urls.append(f"http://{ip}")
    if 443 in open_ports:
        base_urls.append(f"https://{ip}")

    findings = []

    for base_url in base_urls:
        print(f"\n  Target  : {base_url}")
        print(f"  Paths   : {len(ADMIN_PATHS)} paths to check\n")

        for path in ADMIN_PATHS:
            print(f"  Checking {path:<45}", end="\r")
            result = check_path(base_url, path)
            if result:
                result["label"]    = get_http_label(result["code"])
                result["severity"] = get_severity(result["code"])
                findings.append(result)

        print(" " * 70, end="\r")

    print()

    if findings:
        print(f"  Found {len(findings)} admin interface(s) exposed:\n")
        for item in findings:
            print(f"  Finding  : Administrative Interface Exposed")
            print(f"  Evidence : {item['path']} returned {item['code']} {get_http_label(item['code'])}")
            print(f"  URL      : {item['url']}")
            print(f"  Severity : {get_severity(item['code'])}")
            print()
    else:
        print("  No admin interfaces detected across all checked paths.")

    print("=" * 80)
    print("Admin Interface Check Complete")

    return findings