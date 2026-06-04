import subprocess

def ping_host(ip):

    try:

        result = subprocess.run(
            ["ping", "-n", "1", ip],  # Windows
            capture_output=True,
            text=True
        )

        if "TTL=" in result.stdout:
            return True

        return False

    except Exception:
        return False