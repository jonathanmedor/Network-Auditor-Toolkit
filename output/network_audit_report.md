# Network Baseline & Segmentation Audit Report

- **Audit Timestamp:** `2026-12-10T16:45:00Z`
- **Nmap Source:** `sample_nmap_scan.xml`
- **Baseline Policy Version:** `1.0.0`
- **Hosts Scanned:** `5` (`1` compliant)
- **Total Findings:** `7` (Critical: 4, High: 2, Medium: 1, Low: 0)

## Host Compliance Summary

| Host IP | Hostname | Zone | Role | Open Ports | Findings | Status |
| --- | --- | --- | --- | --- | ---: | --- |
| `10.20.10.10` | srv-web-dmz-01 | DMZ | web_dmz | `80/tcp, 443/tcp, 23/tcp, 445/tcp` | 2 | **Non-Compliant** |
| `10.20.20.15` | srv-app-01 | App-Tier | app_server | `22/tcp, 443/tcp, 8443/tcp, 6379/tcp, 8080/tcp` | 2 | **Non-Compliant** |
| `10.20.30.20` | srv-db-01 | DB-Tier | db_server | `22/tcp, 5432/tcp, 3389/tcp` | 1 | **Non-Compliant** |
| `10.20.99.5` | srv-jump-01 | Mgmt-VLAN | mgmt_jump | `22/tcp, 443/tcp` | 0 | **Compliant** |
| `10.20.20.99` | rogue-dev-vm | Unclassified | Unregistered | `21/tcp, 8000/tcp` | 2 | **Non-Compliant** |

## Detailed Findings

| ID | Severity | Category | Host | Zone | Port | Service | Frameworks | Recommended Action |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| `NET-001` | **Critical** | Prohibited Service Exposed | `10.20.10.10` (srv-web-dmz-01) | DMZ | `23/tcp` | telnet (Linux telnetd) | CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7 | Disable Telnet service immediately and enforce host/perimeter firewall deny rule for port 23. |
| `NET-002` | **Critical** | Prohibited Service Exposed | `10.20.10.10` (srv-web-dmz-01) | DMZ | `445/tcp` | microsoft-ds (Samba smbd) | CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7 | Disable SMB service immediately and enforce host/perimeter firewall deny rule for port 445. |
| `NET-003` | **Critical** | Prohibited Service Exposed | `10.20.20.15` (srv-app-01) | App-Tier | `6379/tcp` | redis (Redis key-value store) | CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7 | Disable Redis service immediately and enforce host/perimeter firewall deny rule for port 6379. |
| `NET-006` | **Critical** | Undocumented Host | `10.20.20.99` (rogue-dev-vm) | Unclassified | `21/tcp, 8000/tcp` | Multiple | CIS 1.1, CIS 1.2, NIST 800-53 CM-8 | Quarantine switch port/VLAN, identify asset owner, and either decommission or onboard into CMDB. |
| `NET-007` | **High** | Prohibited Service Exposed | `10.20.20.99` (rogue-dev-vm) | Unclassified | `21/tcp` | ftp (vsftpd) | CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7 | Disable FTP service immediately and enforce host/perimeter firewall deny rule for port 21. |
| `NET-005` | **High** | Prohibited Service Exposed | `10.20.30.20` (srv-db-01) | DB-Tier | `3389/tcp` | ms-wbt-server (xrdp) | CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7 | Disable RDP service immediately and enforce host/perimeter firewall deny rule for port 3389. |
| `NET-004` | **Medium** | Unauthorized Open Port | `10.20.20.15` (srv-app-01) | App-Tier | `8080/tcp` | http-proxy (debug-server) | CIS 4.8, NIST 800-53 CM-7 | Verify business justification; disable unapproved service or submit a formal firewall/baseline change request. |
