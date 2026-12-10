#!/usr/bin/env bash
# ==============================================================================
# audit_linux_endpoint.sh
# Read-only Linux endpoint network, listening port, firewall, and SSH auditor.
# Safe by default: never modifies system or firewall state.
# ==============================================================================
set -euo pipefail

OUTPUT_FILE="${1:-output/linux_endpoint_audit.md}"
mkdir -p "$(dirname "$OUTPUT_FILE")"

HOST_NAME="$(hostname -f 2>/dev/null || hostname)"
TIMESTAMP="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

{
  echo "# Linux Endpoint Network & Hardening Audit"
  echo ""
  echo "- **Hostname:** \`${HOST_NAME}\`"
  echo "- **Audit Timestamp (UTC):** \`${TIMESTAMP}\`"
  echo "- **Mode:** \`read-only\`"
  echo ""
  echo "## 1. Listening Network Sockets"
  echo ""
  echo '```text'
  if command -v ss >/dev/null 2>&1; then
    ss -tulnp 2>/dev/null || ss -tuln
  elif command -v netstat >/dev/null 2>&1; then
    netstat -tulnp 2>/dev/null || netstat -tuln
  else
    echo "Neither ss nor netstat is available."
  fi
  echo '```'
  echo ""
  echo "## 2. Host Firewall Status"
  echo ""
  echo '```text'
  if command -v ufw >/dev/null 2>&1; then
    ufw status verbose 2>/dev/null || echo "ufw installed (run with sudo for full ruleset)"
  elif command -v firewall-cmd >/dev/null 2>&1; then
    firewall-cmd --state 2>/dev/null || echo "firewalld not active"
    firewall-cmd --list-all 2>/dev/null || true
  elif command -v iptables >/dev/null 2>&1; then
    iptables -L -n 2>/dev/null || echo "iptables installed (run with sudo for rules)"
  else
    echo "No standard host firewall CLI detected."
  fi
  echo '```'
  echo ""
  echo "## 3. SSH Daemon Hardening Checks (CIS 5.2 / NIST AC-17)"
  echo ""
  if [[ -r /etc/ssh/sshd_config ]]; then
    echo '```text'
    grep -E '^\s*(PermitRootLogin|PasswordAuthentication|PubkeyAuthentication|Protocol|MaxAuthTries|AllowUsers|AllowGroups)' /etc/ssh/sshd_config || echo "Using system defaults"
    echo '```'
  else
    echo "Skipped: \`/etc/ssh/sshd_config\` not readable by current user."
  fi
} > "$OUTPUT_FILE"

echo "Linux endpoint audit report written to: ${OUTPUT_FILE}"
