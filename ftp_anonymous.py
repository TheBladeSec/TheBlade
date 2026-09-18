from ftplib import FTP, error_perm, error_temp
import socket

ANONYMOUS_USERS = [
    "anonymous",
    "anon",
    "ftp",
    "guest",
    "test",
    "admin",
    "user",
    "public",
]

ANONYMOUS_PASSWORDS = [
    "anonymous",
    "anonymous@anonymous.com",
    "test@test.com",
    "guest@guest.com",
    "user@user.com",
    "ftp@ftp.com",
    "admin@admin.com",
    "",
]

def run_ftp_anonymous_check(ip, open_ports):
    print("\n" + "=" * 80)
    print("ADVANCED DETECTION - FTP ANONYMOUS LOGIN CHECK".center(80))
    print("=" * 80)


    if 21 not in open_ports:
        print("\n  Skipping FTP Anonymous Login Check.")
        print("  Reason: FTP (Port 21) is not open.")
        print("=" * 80)
        return None

    print(f"\n  Target : {ip}:21")
    print()

    # Step 1: Connect to FTP Server
    ftp = FTP()
    ftp.timeout = 5

    try:
        welcome = ftp.connect(ip, 21)
        code = welcome[:3]

        # Step 2: Check for 220 - Server Accepted Connection
        if code != "220":
            print(f"  Result   : FTP Service is Safe")
            print(f"  Reason   : Server did not return 220. Got: {welcome}")
            print("=" * 80)
            print("FTP Anonymous Login Check Complete")
            return {
                "vulnerable": False,
                "reason"    : f"Server did not return 220. Got: {welcome}",
            }

        print(f"  Status   : Connected  (220 - Server Accepted Connection)")
        print(f"  Banner   : {welcome.strip()}")
        print()

    except (socket.timeout, ConnectionRefusedError, OSError) as e:
        print(f"  ERROR    : Could not connect to FTP server.")
        print(f"  Detail   : {e}")
        print("=" * 80)
        print("FTP Anonymous Login Check Complete")
        return {
            "vulnerable": False,
            "reason"    : f"Could not connect to FTP server: {e}",
            "error"     : True,
        }

    # Step 3 & 4: Try anonymous usernames
    vulnerable = False
    successful_user = None
    successful_pass = None

    for username in ANONYMOUS_USERS:
        try:
            response = ftp.sendcmd(f"USER {username}")
            code = response[:3]

            # Step 4: Check for 331 - Username Accepted
            if code != "331":
                continue

            print(f"  Username : {username} accepted  (331 - Username OK, Password Required)")

            # Step 5 & 6: Try anonymous passwords
            for password in ANONYMOUS_PASSWORDS:
                try:
                    response = ftp.sendcmd(f"PASS {password}")
                    code = response[:3]

                    # Step 6: Check for 230 - Login Successful
                    if code == "230":
                        vulnerable      = True
                        successful_user = username
                        successful_pass = password if password else "(empty)"
                        break

                except error_perm:
                    continue
                except Exception:
                    continue

            if vulnerable:
                break

            # Reset connection for next username attempt
            try:
                ftp.quit()
            except Exception:
                pass

            ftp = FTP()
            ftp.timeout = 5
            ftp.connect(ip, 21)

        except error_perm:
            continue
        except error_temp:
            continue
        except Exception:
            continue

    try:
        ftp.quit()
    except Exception:
        pass

    print()
    if vulnerable:
        print(f"  Finding  : FTP Anonymous Login VULNERABLE")
        print(f"  Evidence : Logged in successfully with anonymous credentials")
        print(f"  Username : {successful_user}")
        print(f"  Password : {successful_pass}")
        print(f"  Code     : 230 - Login Successful")
    else:
        print(f"  Finding  : FTP Service is Safe")
        print(f"  Reason   : No anonymous credentials were accepted")

    print("=" * 80)
    print("FTP Anonymous Login Check Complete")

    if vulnerable:
        return {
            "vulnerable": True,
            "username"  : successful_user,
            "password"  : successful_pass,
        }
    else:
        return {
            "vulnerable": False,
            "reason"    : "No anonymous credentials were accepted",
        }