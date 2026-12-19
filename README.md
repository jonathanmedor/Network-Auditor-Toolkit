# Network Auditor Toolkit

<img width="1351" height="1004" alt="network Baseline and Segmentation Audit" src="https://github.com/user-attachments/assets/ddafc2f5-b8d4-474a-8a49-e59192e7d790" />

---

Automated, **read-only by default** PowerShell and Bash utilities for auditing Windows and Linux endpoints, reconciling Nmap XML (`-oX`) scan results against a shared JSON port and network segmentation baseline, and generating audit-ready compliance deliverables.

---

## Key Capabilities

- **Cross-Platform Baseline Policy (`configs/baseline_policy.json`):** Single source of truth defining authorized network zones (`DMZ`, `App-Tier`, `DB-Tier`, `Mgmt-VLAN`), CMDB host inventory, role-based allowed/prohibited TCP ports, and globally prohibited legacy/plaintext services (`FTP`, `Telnet`, `SMB`, `RDP`, `VNC`, `Redis`).
- **Automated Nmap XML Baseline Reconciliation (`powershell/Compare-NmapBaseline.ps1` & `bash/compare_nmap_baseline.sh`):**
  - `NET-ROGUE-001` *(Critical)* — Undocumented / rogue hosts not present in CMDB (`CIS 1.1`, `NIST 800-53 CM-8`).
  - `NET-PROHIB-001` *(Critical / High)* — Globally prohibited legacy or high-risk services exposed (`CIS 4.8`, `CIS 12.2`, `NIST 800-53 CM-7`, `SC-7`).
  - `NET-SEG-001` *(High)* — Zone/role segmentation policy violations (`CIS 12.2`, `NIST 800-53 SC-7`, `ISO 27001 A.8.22`).
  - `NET-DRIFT-001` *(Medium)* — Unauthorized open ports drifting from approved host role baselines (`CIS 4.8`, `NIST 800-53 CM-7`).
- **Read-Only Local Endpoint Auditors:**
  - Windows (`powershell/Invoke-EndpointAudit.ps1`): Collects listening TCP sockets, Windows Defender Firewall profiles, and active IPv4 interfaces into structured JSON.
  - Linux (`bash/audit_linux_endpoint.sh`): Collects `ss`/`netstat` listening sockets, `ufw`/`firewalld`/`iptables` state, and `sshd_config` hardening checks into Markdown.
- **Multi-Format Audit Deliverables:** Generates a standalone **HTML dashboard**, **Markdown report**, **CSV findings table**, and **JSON payload**.

---

## Project Structure

```text
Network-Auditor-Toolkit/
├── configs/
│   └── baseline_policy.json          # Shared zone, inventory, and port baseline schema
├── powershell/
│   ├── Compare-NmapBaseline.ps1      # Nmap XML baseline & segmentation auditor (HTML/MD/CSV/JSON)
│   └── Invoke-EndpointAudit.ps1      # Read-only Windows host socket & firewall auditor
├── bash/
│   ├── compare_nmap_baseline.sh      # Safe Linux Nmap wrapper & offline XML baseline auditor
│   └── audit_linux_endpoint.sh       # Read-only Linux host socket, firewall & SSH auditor
├── tests/
│   ├── sample_nmap_scan.xml          # Synthetic 5-host RFC 1918 Nmap XML fixture
│   └── Test-NetworkAuditor.ps1       # Automated PowerShell verification suite
├── output/                           # Generated sample baseline audit deliverables
└── LICENSE                           # MIT License
```

---

## Quick Start

### 1. Run the offline Nmap baseline audit (Windows PowerShell)

```powershell
.\powershell\Compare-NmapBaseline.ps1 -AuditDate "2026-12-10T16:45:00Z"
```

### 2. Run the automated verification test suite

```powershell
.\tests\Test-NetworkAuditor.ps1
```

### 3. Run the Bash offline baseline auditor (Linux / macOS / WSL)

```bash
bash bash/compare_nmap_baseline.sh --xml-file tests/sample_nmap_scan.xml --policy configs/baseline_policy.json
```

### 4. Run read-only local endpoint audits

```powershell
# Windows
.\powershell\Invoke-EndpointAudit.ps1 -OutputPath output\local_endpoint_audit.json
```

```bash
# Linux
bash bash/audit_linux_endpoint.sh output/linux_endpoint_audit.md
```

---

## Safety & Disclaimer

All scripts operate in **read-only audit mode** by default. Live scanning in `bash/compare_nmap_baseline.sh` requires the explicit `--confirm-authorized` safety flag — only scan networks you own or have written authorization to test. All hostnames, subnets (`10.20.x.x`), and Nmap scan fixtures in `configs/` and `tests/` are 100% synthetic sample data.

---

## Author & Portfolio

Built by **Jonathan Médor** — [GitHub](https://github.com/jonathanmedor) | [LinkedIn](https://www.linkedin.com/in/jonathan-medor)
