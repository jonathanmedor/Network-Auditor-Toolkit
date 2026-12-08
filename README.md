# Network Auditor Toolkit

> **Status:** Scaffolded / In Planning

Automated **PowerShell** and **Bash** utilities designed to audit active endpoints, identify open port and service discrepancies against approved baselines, and validate network segmentation policies.

---

## Planned Capabilities

- **Endpoint & Service Discovery (PowerShell / Bash):** Collect active listening ports, firewall profiles, routing tables, and interface configurations on Windows and Linux hosts.
- **Nmap Baseline Reconciliation:** Compare authorized port/service baselines (`configs/`) against live or sample Nmap XML/greppable scan outputs to flag unauthorized exposures.
- **Segmentation Policy Checks:** Verify VLAN/subnet isolation rules and flag unexpected cross-zone reachability mapped to **CIS Controls v8 (Control 4 & 12)** and **NIST SP 800-53 SC-7**.
- **Audit-Ready Reports:** Output structured JSON, CSV, and Markdown compliance summaries.

---

## Planned Project Structure

```text
Network-Auditor-Toolkit/
├── powershell/       # Windows endpoint, firewall, and port audit scripts (.ps1)
├── bash/             # Linux endpoint, Nmap wrapper, and baseline comparison scripts (.sh)
├── configs/          # Approved baseline port/service policies and subnet definitions
├── output/           # Generated scan diffs and compliance reports
├── tests/            # Synthetic test fixtures and Pester/ShellCheck validation scripts
└── LICENSE           # MIT License
```

---

## Safety & Disclaimer

All scripts are designed to run in **read-only audit mode** by default. Only run active network scans against networks and systems you own or have explicit written authorization to test. All sample configurations and IP addresses in `configs/` and `tests/` are 100% synthetic (RFC 5737 / RFC 1918 lab ranges).

---

## Author & Portfolio

Built by **Jonathan Médor** — [GitHub](https://github.com/jonathanmedor) | [LinkedIn](https://www.linkedin.com/in/jonathan-medor)
