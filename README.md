# THE BLADE — Network Security Auditor

THE BLADE is a Python-based command-line prototype for **authorized network security assessments**. It performs a targeted TCP connect scan, applies rule-based checks to selected exposed services, optionally makes additional HTTP/HTTPS and FTP requests, and generates a PDF summary.

> **Project status:** Experimental / educational prototype. It is not a production-grade vulnerability scanner and its findings require manual verification.

## Disclaimer & Intended Use

THE BLADE was developed as a **cybersecurity hackathon project** to demonstrate network security auditing concepts, technical implementation, and practical security assessment techniques. It is an educational and experimental project, **not an industrial-grade security product**, and it has not been designed, tested, or certified for production-critical environments.

### Authorized Use Only
- THE BLADE is intended to be used only in environments where the user has explicit authorization to conduct security assessments.
- Users must obtain appropriate permission from the system or network owner before running scans or security checks.
- Unauthorized scanning, testing, or assessment of systems and networks is strictly discouraged.
- Users are responsible for ensuring that their use of THE BLADE complies with applicable laws, regulations, organizational policies, and authorization boundaries.

### Responsibility & Liability
The developers and contributors of THE BLADE do not authorize, encourage, or endorse unauthorized access, scanning, disruption, or misuse of computer systems.

Users are responsible for their actions while operating the tool, including obtaining authorization, selecting scan targets, configuring assessments, and handling scan results.

To the extent permitted by applicable law, the developers and contributors disclaim warranties and liability arising from the use, misuse, or inability to use this project. Nothing in this disclaimer excludes liability that cannot legally be excluded under applicable law.

**By using THE BLADE, you acknowledge that you are responsible for ensuring that your activities are authorized and lawful.**

## Important: this tool performs active scanning

THE BLADE is **not a passive monitoring tool**. Running it sends traffic to the selected target, including:

- A ping request to check whether the host responds.
- TCP connection attempts to a predefined set of 15 ports.
- Optional HTTP/HTTPS requests to check response headers, redirects, common directory-listing indicators, and possible administrative paths.
- Optional FTP authentication attempts using a small predefined set of common, guest, and anonymous-style login combinations.

These actions may be recorded by firewalls, intrusion-detection systems, web servers, or security monitoring platforms. Repeated FTP login attempts may trigger rate limits or account-lockout controls. HTTP requests may follow redirects, so check that redirect destinations are also within the authorized assessment scope.

**Only scan systems that you own or for which you have explicit permission.** Obtain written authorization, confirm the permitted IP addresses and checks, and agree on a testing window before running the tool. Do not use it against public, third-party, production, or fragile systems without explicit approval for these specific tests.

## Features

### 1. Targeted TCP port scan

The basic scan attempts TCP connections to these 15 ports:

`21, 22, 23, 80, 443, 445, 3389, 5900, 161, 1433, 3306, 5432, 27017, 8080, 8443`

The output groups detected ports into open, closed, and filtered categories. Service names are assigned from the port number using a built-in mapping; the tool does **not** perform comprehensive service fingerprinting or version detection during this stage. Port-state classification is basic and may not distinguish every firewall or network condition accurately.

### 2. Rule-based exposure checks

The configuration checks look for selected service-exposure patterns, including:

- FTP and Telnet exposure.
- SSH exposure.
- HTTP available without HTTPS on the checked ports.
- Exposed database ports (MSSQL, MySQL, PostgreSQL, and MongoDB).
- RDP, SMB, VNC, and SNMP exposure.

The numeric scores shown by this module are project-defined heuristics, **not CVSS scores** and not proof that a service is vulnerable. An exposed port can be legitimate in a particular environment; review each finding in context.

### 3. Optional advanced checks

After the basic scan, the tool can offer additional checks when relevant ports are open:

- **Banner disclosure:** reads selected HTTP/HTTPS response headers and SSH/FTP banners.
- **HTTPS redirect:** makes a basic check for an HTTP-to-HTTPS redirect. The current check recognizes HTTP 301 and 302 responses; it is not a full TLS or web-transport assessment.
- **Directory-listing indicators:** requests predefined common paths and looks for known directory-listing response signatures.
- **Possible administrative interfaces:** requests a predefined list of administrative-looking paths. HTTP response codes such as 200, 401, or 403 are only indicators; they do not prove that an administrative panel is usable or accessible without authentication.
- **FTP login check:** tries a limited, predefined set of candidate FTP usernames and passwords to identify whether one is accepted. This is an active authentication test, not merely a passive anonymous-login observation. It can trigger server monitoring or lockout policies.

Some HTTP checks currently disable TLS certificate verification. As a result, they should not be treated as certificate-validation or TLS-security tests.

### 4. Reports

The tool writes scan results as JSON files and generates a PDF report containing port results and the checks that were run.

## Requirements and platform notes

- Python 3
- `pip`
- Dependencies listed in `requirements.txt`:
  - `requests`
  - `urllib3`
  - `colorama`
  - `reportlab`

**Windows is the expected platform for the current implementation.** The host-availability check uses Windows-style `ping -n 1` arguments and looks for `TTL=` in the output. Linux and macOS support has not been established; the ping check may need changes before it works correctly on those systems.

## Installation

Clone the repository:

```bash
git clone https://github.com/TheBladeSec/TheBlade.git
cd TheBlade
```

Create and activate a virtual environment (recommended):

```powershell
python -m venv .venv
.venv\Scripts\Activate.ps1
```

Install the dependencies:

```bash
python -m pip install -r requirements.txt
```

If PowerShell blocks virtual-environment activation, use the Python executable inside `.venv\Scripts\` directly or follow Python's official virtual-environment guidance for your system.

## Usage

Run the command-line application:

```bash
python main.py
```

When prompted, enter the IP address of the authorized target. The current workflow first checks whether the host responds to ping. If it does not receive the expected response, the scan exits instead of proceeding. A host that blocks ICMP may therefore be treated as unavailable even if some TCP services are reachable.

After the port scan, the tool runs the rule-based exposure checks and may ask whether to run the optional advanced checks.

## Generated files

The following files are created at runtime:

| Output | Description |
|---|---|
| `result.json` | Combined results for the checked ports |
| `open_ports.json` | Ports classified as open |
| `closed_ports.json` | Ports classified as closed |
| `filtered_ports.json` | Ports classified as filtered |
| `reports/<target-ip>_report.pdf` | PDF summary of the scan and applicable findings |

These files may contain target addresses, service information, response headers, banners, and assessment results. The PDF can also contain a successful FTP username and password if the FTP check accepts a candidate. Protect generated reports as sensitive assessment data and do not commit them to the repository.

## Known limitations

- The basic scan checks only the 15 ports listed above using TCP connections; it does not perform UDP scanning. In particular, port 161 is probed over TCP even though SNMP is commonly exposed over UDP, so the current SNMP indicator does not establish whether UDP-based SNMP is exposed.
- Port-to-service labels are inferred from port numbers and are not confirmed by comprehensive service fingerprinting.
- Port-state classification and exposure scores are heuristic and can produce false positives or false negatives.
- Administrative-path responses and directory-listing signatures are indicators that need manual confirmation.
- The HTTPS redirect check is limited to a basic 301/302 redirect check.
- Some HTTPS requests currently skip certificate verification.
- The FTP check makes multiple candidate login attempts and should only be enabled when explicitly included in the authorized scope.
- The current ping implementation is Windows-oriented.
- The project has no claim of comprehensive vulnerability coverage and should not replace manual review or a properly scoped professional assessment.

## AI-assisted development and review status

Parts of THE BLADE were developed with assistance from Claude. The implementation has not yet received a complete independent code and security audit, and the maintainers may not have independently validated every implementation detail. Treat the code as experimental: inspect it before execution, test it in an isolated lab first, and independently verify findings before making security decisions. AI-assisted development does not guarantee correctness, safety, or originality.

## Contributors

- Noel Massey
- Joy Patel
- Om Rathwa
- Krunalsinh Parmar
- Nirmalsharan Patel

## License

THE BLADE is distributed under the [Apache License, Version 2.0](LICENSE). See the `LICENSE` file for the full terms.
