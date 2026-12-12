# NetSecureX

**Tagline:** *Analyze. Assess. Secure.*  
**Project Type:** Network Security Assessment & Cybersecurity Toolkit  
**Author:** B.Tech Computer Science Engineering (Cybersecurity Specialization)

---

## 1. Project Overview

**NetSecureX** is a modular, defensive cybersecurity assessment platform engineered for network auditing, service reconnaissance, cryptographic analysis, and deterministic threat modeling. Designed specifically for educational environments, private security labs, and internal infrastructure reviews, NetSecureX enables security analysts to analyze assets, assess potential risks, and secure network services in accordance with the Principle of Least Privilege and Defense-in-Depth standards.

> ### ⚠️ MANDATORY SAFETY NOTICE: AUTHORIZED USE ONLY
> NetSecureX is strictly designed and coded for:
> - `localhost` (`127.0.0.1`)
> - Loopback network interfaces
> - Private RFC 1918 IPv4 lab subnets (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
> - Systems for which the operator holds explicit, documented authorization.
>
> **Strictly Prohibited:** Arbitrary public internet scanning, destructive exploitation, credential theft, persistence, evasion, or brute-force attacks. Every scan strictly requires explicit user confirmation of authorization.

---

## 2. Core Feature Matrix

1. **Cybersecurity Operations Dashboard:** Live metrics sourced directly from SQLite (Total Scans, Hosts Discovered, Open Ports, Service Counts, High/Medium/Low Risk Findings) with Chart.js risk and port state distributions.
2. **Password Strength & Entropy Analyzer:** In-memory, zero-retention credential analysis evaluating character diversity, Shannon entropy approximation, consecutive character repetitions, sequential patterns, and weak keyboard walks with defensive recommendations.
3. **Cryptographic Hash Generator:** Computes fixed-length one-way message digests (MD5, SHA-1, SHA-256, SHA-512) with pedagogical guidance on algorithm obsolescence and password hashing primitives (Argon2/bcrypt).
4. **Nmap Network Port Scanner:** Safe subprocess execution (never `shell=True`) of Nmap across Fast (`-F`), Service/Version (`-sV`), and Bounded Custom Port (`-p`) profiles.
5. **Network Host Discovery:** ICMP and ARP ping sweep (`-sn`) against authorized private lab subnets with MAC address and NIC vendor detection.
6. **Service Detection & Analysis:** Systematic categorization separating empirical observations, security considerations, and hardening recommendations.
7. **Rule-Based Security Assessment Engine:** Deterministic rule engine modeling:  
   $$\text{Asset} \longrightarrow \text{Threat} \longrightarrow \text{Security Concern} \longrightarrow \text{Potential Impact} \longrightarrow \text{Risk Level} \longrightarrow \text{Recommendation}$$
   - **Rule 1 (Telnet / Port 23):** High Risk — Cleartext credential transmission.
   - **Rule 2 (FTP / Port 21):** Medium Risk — Unencrypted file and session transfer.
   - **Rule 3 (HTTP / Port 80):** Informational — Cleartext web traffic; recommend HTTPS/HSTS.
   - **Rule 4 (SSH / Port 22):** Informational — Administrative entrypoint; recommend keys & ACLs.
   - **Rule 5 (Multiple Open Ports $\ge$ 5):** Medium Risk — Broad attack surface.
   - **Rule 6 (Unidentified Service):** Low / Informational — Unrecognized listening daemon.
8. **Risk Assessment Matrix:** Transparent rule-based classification (High, Medium, Low, Informational) without fabricated CVSS scores.
9. **Scan History & SQLite Persistence:** Full audit logging of scans, hosts, ports, and findings with multi-criteria search, risk filtering, and deletion.
10. **In-App Assessment Report:** Printable and PDF-friendly audit report with executive summaries, scope boundaries, methodology, finding breakdowns, and remediation matrices.

---

## 3. Technology Stack

- **Backend:** Python 3.10+, Flask, Werkzeug security utilities.
- **Network Reconnaissance:** Nmap 7.90+ with safe argument list execution and Python socket fallback.
- **Database:** SQLite3 with relational foreign keys and parameterized queries.
- **Cryptography:** Python standard library `hashlib` and `math`.
- **Frontend:** HTML5, CSS3, Bootstrap 5.3, Chart.js, JetBrains Mono typography.

---

## 4. Architecture & Data Flow

```
                      +-----------------------------+
                      |         Security Analyst     |
                      +--------------+--------------+
                                     |
                             HTTPS / Localhost
                                     v
                      +-----------------------------+
                      |   Bootstrap 5 / Web UI      |
                      +--------------+--------------+
                                     |
                           REST / Form Ingestion
                                     v
                      +-----------------------------+
                      |      Flask Core Backend     |
                      +--+--------+--------+-----+--+
                         |        |        |     |
         +---------------+        |        |     +----------------+
         v                        v        v                      v
+-----------------+ +-----------------+ +----------------+ +------------------+
| Password Engine | | Hash Generator  | | Target Scope   | | Assessment Rules |
| (Memory Only)   | | (hashlib)       | | Validator      | | (NSX-001..006)   |
+-----------------+ +-----------------+ +--------+-------+ +--------+---------+
                                                 |                  |
                                                 v                  |
                                        +----------------+          |
                                        | Nmap Subprocess|          |
                                        | (Safe Argv)    |          |
                                        +--------+-------+          |
                                                 |                  |
                                                 v                  v
                                        +-----------------------------+
                                        |      SQLite Database        |
                                        |  (scans, hosts, ports, recs)|
                                        +-----------------------------+
```

---

## 5. Project Directory Structure

```
netsecurex/
├── app.py                      # Flask application factory and server entrypoint
├── config.py                   # Centralized configuration and RFC 1918 scope definition
├── requirements.txt            # Python dependencies
├── README.md                   # Complete architectural and operational manual
│
├── scanner/                    # Network reconnaissance package
│   ├── __init__.py
│   ├── nmap_scanner.py         # Subprocess Nmap runner with target & port validators
│   ├── host_discovery.py       # Private subnet ping sweeps (-sn)
│   ├── port_scanner.py         # Controller wrapper for port audits
│   └── service_detector.py     # Service banner analysis and knowledgebase
│
├── security/                   # Security engines and rule definitions
│   ├── __init__.py
│   ├── password_analyzer.py    # Zero-retention entropy and diversity calculator
│   ├── hash_generator.py       # MD5, SHA-1, SHA-256, SHA-512 generator
│   ├── vulnerability_rules.py  # Deterministic security rules 1 through 6
│   ├── risk_assessment.py      # Quantitative risk weighting and categorization
│   └── recommendations.py      # Hardening recommendations and defense-in-depth principles
│
├── database/                   # Data layer
│   ├── __init__.py
│   ├── database.py             # SQLite connection factory and schema bootstrapper
│   └── models.py               # Parameterized Data Access Objects (User, Scan, Host, Port, Finding)
│
├── routes/                     # Flask HTTP and REST blueprints
│   ├── __init__.py
│   ├── auth.py                 # Werkzeug session management and authentication
│   ├── dashboard.py            # Overview statistics and telemetry aggregation
│   ├── scanner.py              # Port scan, host discovery, and service endpoints
│   ├── security.py             # Password and hashing endpoints
│   └── reports.py              # Audit history, report view, and delete handlers
│
├── templates/                  # Jinja2 responsive templates
│   ├── base.html               # Dark theme layout with sidebar, nav, and authorized banner
│   ├── login.html              # Secure analyst authentication interface
│   ├── dashboard.html          # Operational metrics and Chart.js graphs
│   ├── password.html           # Real-time password strength analyzer
│   ├── hashing.html            # Digest generator with educational comparison
│   ├── scanner.html            # Nmap scanner with mandatory authorization confirmation
│   ├── discovery.html          # Network host discovery ping sweep
│   ├── service-analysis.html   # Empirical observations vs. considerations vs. actions
│   ├── assessment.html         # Rule-based finding inspections (NSX-xxx)
│   ├── history.html            # SQLite audit log with search and risk filters
│   ├── report.html             # Printable / PDF security assessment report
│   └── about.html              # Portfolio documentation and ethical disclosure
│
├── static/                     # Static frontend assets
│   ├── css/
│   │   └── style.css           # Dark cybersecurity theme styles and print formatting
│   └── js/
│       ├── dashboard.js        # Chart.js initialization
│       ├── password.js         # Real-time password UI updates
│       ├── hashing.js          # Live hash calculations and clipboard copying
│       └── scanner.js          # Asynchronous scan dispatch and table rendering
│
└── tests/                      # Automated test suite
    ├── __init__.py
    ├── test_password.py        # Password analyzer test cases
    ├── test_hashing.py         # Cryptographic hash generator tests
    ├── test_scanner.py         # Target validation and safe execution tests
    └── test_risk.py            # Security rule engine and SQLite lifecycle tests
```

---

## 6. Installation & Setup Guide

### Step 1: Verify Python Installation
Ensure Python 3.10 or higher is installed:
```bash
python --version
# Output: Python 3.10.x or higher
```

### Step 2: Install Nmap
NetSecureX requires the Nmap network exploration tool.

- **Ubuntu / Debian:**
  ```bash
  sudo apt-get update
  sudo apt-get install -y nmap
  ```
- **Kali Linux:**
  ```bash
  sudo apt-get install -y nmap
  ```
- **Windows:**
  Download the official Windows installer from [nmap.org/download.html](https://nmap.org/download.html) and ensure Nmap is added to your system `PATH`.

Verify Nmap installation:
```bash
nmap --version
```

### Step 3: Set Up Python Virtual Environment
Navigate to the project root directory:
```bash
python -m venv venv
```

**Activate the virtual environment:**
- **Linux / macOS:**
  ```bash
  source venv/bin/activate
  ```
- **Windows (Command Prompt):**
  ```cmd
  venv\Scripts\activate.bat
  ```
- **Windows (PowerShell):**
  ```powershell
  venv\Scripts\Activate.ps1
  ```

### Step 4: Install Dependencies
```bash
pip install -r requirements.txt
```

---

## 7. Running the Application

Launch the Flask development server:
```bash
python app.py
```

The server initializes the SQLite database automatically (`database/netsecurex.db`) and verifies Nmap readiness.

Access the application in your browser:
```
http://127.0.0.1:5000
```

### First-Run Administrator Account Setup
When NetSecureX starts for the first time with an empty database:
1. The application automatically redirects to `/setup`.
2. The operator provisions a custom administrator username, password, and password confirmation.
3. The password must meet complexity requirements (minimum 10 characters and at least MEDIUM strength).
4. The password is cryptographically hashed using Werkzeug (`generate_password_hash`) and plaintext is never stored or logged.
5. Once provisioned, the first-run setup route is permanently locked and disabled. Subsequent accesses require authentication via `/login`.

---

## 8. Executing Automated Tests

NetSecureX includes a comprehensive automated test suite covering all modules:

Run all tests via Python's built-in `unittest`:
```bash
python -m unittest discover -s tests -p "test_*.py"
```

Or run individual module test suites:
```bash
python -m unittest tests/test_password.py
python -m unittest tests/test_hashing.py
python -m unittest tests/test_scanner.py
python -m unittest tests/test_risk.py
```

Expected output:
```
Ran 23 tests in 4.79s
OK
```

---

## 9. Defensive Security Controls

1. **Target Boundary Enforcement:** All user inputs are parsed via Python's `ipaddress` library. Scanning public internet destinations is strictly rejected.
2. **Command Injection Prevention:** Commands are executed strictly using array argument lists (`subprocess.run([binary, "-oX", "-", target])`). Shell execution (`shell=True`) is prohibited.
3. **Parameterized SQL Queries:** All database interactions utilize parameterized placeholders (`?`) to prevent SQL injection.
4. **Credential Privacy:** Passwords evaluated in the Password Strength Analyzer exist solely in volatile process memory and are never persisted or logged.
5. **Session Hardening:** HTTPOnly and SameSite cookie attributes are enforced across analyst sessions.

---

## 10. Educational Disclaimer & Limitations

NetSecureX is engineered for educational demonstration and academic security audits. The rule engine provides deterministic assessment heuristics based on standard network port protocols. It does not replace full-scope commercial enterprise vulnerability scanners (such as Tenable Nessus or OpenVAS) and does not perform active exploit verification.
