import requests
import urllib3


urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

def run_https_redirect_check(ip, open_ports):
    print("\n" + "=" * 80)
    print("ADVANCED DETECTION - HTTPS REDIRECT CHECK".center(80))
    print("=" * 80)

    # Step 1: Verify both ports are open
    if 80 not in open_ports or 443 not in open_ports:
        print("\n  Skipping HTTPS Redirect Check.")
        print("  Reason: Both HTTP (Port 80) and HTTPS (Port 443) must be open.")
        print("=" * 80)
        return

    url = f"http://{ip}:80"
    print(f"\n  Requesting {url} ...")

    try:
        # Step 2: Request HTTP page, don't follow redirects so we can inspect them
        response = requests.get(url, timeout=5, verify=False, allow_redirects=False)

        status_code = response.status_code
        location    = response.headers.get("Location", "")

        print(f"  Status Code : {status_code}")
        print(f"  Location    : {location if location else 'Not Present'}")
        print()

        # Step 3 & 4: Check status code and location header
        is_redirect       = status_code in (301, 302)
        is_https_location = location.lower().startswith("https://")

        # Step 5: Determine result
        if is_redirect and is_https_location:
            print("  Finding  : HTTPS Redirect PRESENT")
            print(f"  Evidence : HTTP {status_code} -> {location}")
            print("  Status   : SECURE - HTTP traffic is redirected to HTTPS")
        elif is_redirect and not is_https_location:
            print("  Finding  : HTTPS Redirect ABSENT")
            print(f"  Evidence : HTTP {status_code} redirect found but Location is not HTTPS -> {location}")
            print("  Status   : INSECURE - Redirect does not point to HTTPS")
        else:
            print("  Finding  : HTTPS Redirect ABSENT")
            print(f"  Evidence : No redirect detected. HTTP returned status {status_code}")
            print("  Status   : INSECURE - HTTP traffic is not redirected to HTTPS")

    except requests.exceptions.ConnectionError:
        print(f"  ERROR: Could not connect to {url}")
        print("  Reason: HTTP port may not be serving a web page or is blocked.")
    except requests.exceptions.Timeout:
        print("  ERROR: Connection timed out.")
    except Exception as e:
        print(f"  ERROR: {e}")

    print("=" * 80)
    print("HTTPS Redirect Check Complete")

