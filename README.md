# 🗡️ The Blade — Network Security Auditor

> A smart, modular network security auditing tool built for internal enterprise network assessments.  
> Scans target systems, detects running services, identifies weak configurations, and generates PDF reports.

---

## 📸 Preview

```
  ████████╗██╗  ██╗███████╗    ██████╗ ██╗      █████╗ ██████╗ ███████╗
  ╚══██╔══╝██║  ██║██╔════╝    ██╔══██╗██║     ██╔══██╗██╔══██╗██╔════╝
     ██║   ███████║█████╗      ██████╔╝██║     ███████║██║  ██║█████╗
     ██║   ██╔══██║██╔══╝      ██╔══██╗██║     ██╔══██║██║  ██║██╔══╝
     ██║   ██║  ██║███████╗    ██████╔╝███████╗██║  ██║██████╔╝███████╗
     ╚═╝   ╚═╝  ╚═╝╚══════╝   ╚═════╝ ╚══════╝╚═╝  ╚═╝╚═════╝ ╚══════╝

  ───────────────────────────────────────────────────────────
      [ N E T W O R K   S E C U R I T Y   A U D I T O R ]
  ───────────────────────────────────────────────────────────

  Version 1.0
  [+] Port Scanner Loaded
  [+] Service Detection Engine Loaded
  [+] Configuration Analyzer Loaded
  [+] Advanced Detection Engine Loaded
```

---

## ⚙️ Features

- **TCP Port Scanner** — Scans top 15 critical ports using TCP Connect scan
- **Service Detection Engine** — Identifies services running on open ports
- **Weak Configuration Detection** — Detects common misconfigurations with risk scores
- **Advanced Detection Suite:**
  - Banner Disclosure (HTTP, HTTPS, SSH, FTP)
  - HTTPS Redirect Check
  - Directory Listing Detection (100+ paths)
  - Admin Interface Exposure (OWASP-based path list)
  - FTP Anonymous Login Check
- **PDF Report Generation** — Structured report with all findings

---

## 🗂️ Project Structure

```
Socket-Scan/
│
├── testing.py                 # Main entry point — port scanner
├── weak_config_detector.py    # Orchestrator — runs all detection modules
│
├── banner_disclosure.py       # Advanced: banner grabbing (HTTP/SSH/FTP)
├── https_redirect.py          # Advanced: HTTPS redirect check
├── directory_listing.py       # Advanced: directory listing detection
├── admin_interface.py         # Advanced: admin interface exposure
├── ftp_anonymous.py           # Advanced: FTP anonymous login check
│
├── ping_sweep.py              # Ping sweep utility (multi-device, beta)
├── reports.py                 # PDF report generator
│
├── requirements.txt           # Third-party dependencies
├── README.md                  # This file
└── .gitignore                 # Files excluded from version control
```

---

## 🖥️ Supported Platforms

| Platform | Supported |
|----------|-----------|
| Windows  | ✅ Yes    |
| Linux    | ✅ Yes    |
| macOS    | ⚠️ Untested |

---

## 📦 Requirements

- Python 3.8 or higher
- pip

**Third-party dependencies** (installed via pip):

| Library      | Purpose                        |
|--------------|--------------------------------|
| `requests`   | HTTP requests for web checks   |
| `urllib3`    | SSL warning suppression        |
| `colorama`   | Terminal color output          |
| `reportlab`  | PDF report generation          |

> All other modules used (`socket`, `os`, `re`, `ftplib`, etc.) are part of Python's standard library and require no installation.

---

## 🚀 Installation

**1. Clone the repository**
```bash
git clone https://github.com/YourOrgName/Socket-Scan.git
cd Socket-Scan
```

**2. Install dependencies**
```bash
pip install -r requirements.txt
```

---

## ▶️ Usage

```bash
python testing.py
```

- Enter the target IP address when prompted
- Choose whether to run Advanced Detection after the basic scan
- A PDF report is automatically generated in the `reports/` folder

---

## 📊 Output Files

| File | Description |
|---|---|
| `reports/<ip>_report.pdf` | Full PDF security report |
| `open_ports.json` | List of open ports found |
| `closed_ports.json` | List of closed ports |
| `filtered_ports.json` | List of filtered ports |
| `result.json` | Combined scan results |

> These files are generated at runtime and are excluded from version control via `.gitignore`.

---

## ⚠️ Disclaimer

This tool is intended for **authorized security testing and educational purposes only**.  
Only use it against systems you **own** or have **explicit written permission** to test.  
The authors are not responsible for any misuse or damage caused by this tool.  
Unauthorized scanning may be **illegal** in your country.

---

## 👥 Contributors

 |Noel Massey|                                                
 |Joy Patel|                                                                                        
 |Om Rathwa|                                                                                                                           
 |Krunalsinh Parmar|                                                                                
 |Nirmalsharan Patel|                                                                                              

---

## 📄 License

This project is licensed under the **Apache License 2.0**.  
See the [LICENSE](LICENSE) file for details.
