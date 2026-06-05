import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

PATHS = [
    # General / Root
    "/",
    "/uploads/",
    "/upload/",
    "/files/",
    "/file/",
    "/backup/",
    "/backups/",
    "/bak/",
    "/old/",
    "/archive/",
    "/archives/",
    "/temp/",
    "/tmp/",
    "/cache/",
    # Media & Assets
    "/images/",
    "/image/",
    "/img/",
    "/assets/",
    "/static/",
    "/media/",
    "/videos/",
    "/audio/",
    "/css/",
    "/js/",
    "/fonts/",
    # Admin & Config
    "/admin/",
    "/administrator/",
    "/administration/",
    "/manage/",
    "/management/",
    "/panel/",
    "/dashboard/",
    "/config/",
    "/configs/",
    "/configuration/",
    "/settings/",
    "/setup/",
    "/install/",
    # Logs & Debug
    "/logs/",
    "/log/",
    "/debug/",
    "/error/",
    "/errors/",
    "/trace/",
    # Data & Docs
    "/data/",
    "/database/",
    "/db/",
    "/docs/",
    "/doc/",
    "/documents/",
    "/downloads/",
    "/download/",
    "/export/",
    "/exports/",
    "/reports/",
    "/report/",
    # Dev / Source
    "/src/",
    "/source/",
    "/dev/",
    "/test/",
    "/tests/",
    "/demo/",
    "/examples/",
    "/sample/",
    "/samples/",
    "/scripts/",
    "/script/",
    "/tools/",
    "/lib/",
    "/library/",
    "/vendor/",
    "/node_modules/",
    # User / Profile
    "/user/",
    "/users/",
    "/profile/",
    "/profiles/",
    "/account/",
    "/accounts/",
    # API & Backend
    "/api/",
    "/api/v1/",
    "/api/v2/",
    "/rest/",
    "/graphql/",
    "/private/",
    "/internal/",
    "/secret/",
    "/hidden/",
    "/resources/",
    "/content/",
    "/public/",
    # CMS Specific
    "/wp-content/uploads/",
    "/wp-includes/",
    "/wp-admin/",
    "/joomla/",
    "/drupal/",
    "/plugins/",
    "/themes/",
    "/templates/",
    "/modules/",
    # Storage
    "/storage/",
    "/store/",
    "/share/",
    "/shared/",
    "/cloud/",
    "/bucket/",
    "/attachments/",
    "/attachment/",
    "/inbox/",
    "/outbox/",
]

SIGNATURES = [
    # Apache
    "Index of /",
    "<title>Index of",
    "Index of /uploads",
    "Index of /backup",
    "[To Parent Directory]",
    # Nginx
    "<h1>Index of",
    "nginx directory listing",
    # IIS
    "Directory Listing",
    "To parent directory",
    "[dir]",
    "[file]",
    # Python built-in servers
    "Directory listing for",
    "Directory listing for /",
    # Lighttpd
    "lighttpd directory listing",
    "Directory Listing - /",
    # Generic
    "Parent Directory",
    "Last modified",
    "Name</a>",
    "Size</a>",
    "Description</a>",
    "../</a>",
    "?C=N&amp;O=D",
    "?C=M&amp;O=A",
    "?C=S&amp;O=A",
    "?C=D&amp;O=A",
]

def detect_signature(body):
    for signature in SIGNATURES:
        if signature.lower() in body.lower():
            return signature
    return None

def check_path(base_url, path):
    url = base_url.rstrip("/") + path
    try:
        response = requests.get(url, timeout=5, verify=False, allow_redirects=True)
        if response.status_code == 200:
            matched = detect_signature(response.text)
            if matched:
                return {
                    "path"     : path,
                    "url"      : url,
                    "status"   : response.status_code,
                    "signature": matched
                }
    except requests.exceptions.ConnectionError:
        pass
    except requests.exceptions.Timeout:
        pass
    except Exception:
        pass
    return None

def run_directory_listing_check(ip, open_ports):
    print("\n" + "=" * 80)
    print("ADVANCED DETECTION - DIRECTORY LISTING CHECK".center(80))
    print("=" * 80)

    # Only run if HTTP or HTTPS is open
    if 80 not in open_ports and 443 not in open_ports:
        print("\n  Skipping Directory Listing Check.")
        print("  Reason: No HTTP or HTTPS port is open.")
        print("=" * 80)
        return

    # Use HTTP if available, HTTPS if only that is open
    base_urls = []
    if 80 in open_ports:
        base_urls.append(f"http://{ip}")
    if 443 in open_ports:
        base_urls.append(f"https://{ip}")

    findings = []

    for base_url in base_urls:
        print(f"\n  Target  : {base_url}")
        print(f"  Paths   : {len(PATHS)} paths to check\n")
        for path in PATHS:
            print(f"  Checking {path:<35}", end="\r")
            result = check_path(base_url, path)
            if result:
                findings.append(result)
        print(" " * 60, end="\r")

    if findings:
        print(f"  Found {len(findings)} directory listing(s) enabled:\n")
        for item in findings:
            print(f"  Finding  : Directory Listing Enabled")
            print(f"  Evidence : Index of {item['path']}")
            print(f"  URL      : {item['url']}")
            print(f"  Matched  : {item['signature']}")
            print()
    else:
        print("  No directory listing detected across all checked paths.")

    print("=" * 80)
    print("Directory Listing Check Complete")
