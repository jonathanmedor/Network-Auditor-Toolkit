#!/usr/bin/env bash
# ==============================================================================
# compare_nmap_baseline.sh
# Safe-by-default Nmap XML baseline auditor for Linux/macOS environments.
# Supports offline XML analysis (--xml-file) or authorized live scans
# (--target <CIDR> --confirm-authorized).
# ==============================================================================
set -euo pipefail

XML_FILE="tests/sample_nmap_scan.xml"
POLICY_FILE="configs/baseline_policy.json"
TARGET=""
CONFIRM_AUTH=false

usage() {
  cat <<EOF
Usage: $0 [OPTIONS]
  --xml-file <path>       Offline Nmap XML (-oX) file to audit (default: tests/sample_nmap_scan.xml)
  --policy <path>         Baseline policy JSON (default: configs/baseline_policy.json)
  --target <cidr_or_ip>   Run live Nmap TCP connect/service scan against an authorized target
  --confirm-authorized    Required safety flag when using --target
  -h, --help              Show this help message
EOF
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --xml-file) XML_FILE="$2"; shift 2 ;;
    --policy) POLICY_FILE="$2"; shift 2 ;;
    --target) TARGET="$2"; shift 2 ;;
    --confirm-authorized) CONFIRM_AUTH=true; shift ;;
    -h|--help) usage; exit 0 ;;
    *) echo "Unknown argument: $1" >&2; usage; exit 1 ;;
  esac
done

if [[ -n "$TARGET" ]]; then
  if [[ "$CONFIRM_AUTH" != "true" ]]; then
    echo "ERROR: Live scanning requires --confirm-authorized to confirm explicit authorization." >&2
    exit 1
  fi
  if ! command -v nmap >/dev/null 2>&1; then
    echo "ERROR: nmap is not installed." >&2
    exit 1
  fi
  mkdir -p output
  XML_FILE="output/live_scan_$(date -u +%Y%m%dT%H%M%SZ).xml"
  echo "Running authorized Nmap scan against ${TARGET} -> ${XML_FILE}"
  nmap -sT -sV -Pn -oX "$XML_FILE" "$TARGET"
fi

if [[ ! -f "$XML_FILE" ]]; then
  echo "ERROR: Nmap XML file not found: $XML_FILE" >&2
  exit 1
fi
if [[ ! -f "$POLICY_FILE" ]]; then
  echo "ERROR: Policy JSON not found: $POLICY_FILE" >&2
  exit 1
fi

python3 - "$XML_FILE" "$POLICY_FILE" <<'PYEOF'
import json, sys, xml.etree.ElementTree as ET
from pathlib import Path

xml_path, policy_path = Path(sys.argv[1]), Path(sys.argv[2])
policy = json.loads(policy_path.read_text(encoding="utf-8"))
root = ET.parse(xml_path).getroot()

inv_by_ip = {h["ip"]: h for h in policy["host_inventory"]}
global_prohib = policy["global_prohibited_ports"]
findings = []

for host in root.findall("host"):
    ip = host.find("address").attrib["addr"]
    inv = inv_by_ip.get(ip)
    ports = [
        (int(p.attrib["portid"]), p.attrib["protocol"], (p.find("service").attrib.get("name", "unknown") if p.find("service") is not None else "unknown"))
        for p in host.findall("./ports/port")
        if p.find("state") is not None and p.find("state").attrib.get("state") == "open"
    ]
    if inv is None:
        findings.append(("Critical", ip, "ROGUE", f"Undocumented host with open ports: {[p[0] for p in ports]}"))
        continue
    baseline = policy["role_baselines"][inv["role"]]
    allowed = set(baseline["allowed_tcp_ports"])
    for port, proto, svc in ports:
        if str(port) in global_prohib:
            rule = global_prohib[str(port)]
            findings.append((rule["severity"], ip, f"{port}/{proto}", f"Prohibited {rule['service']} ({svc}) on {inv['hostname']}"))
        elif port not in allowed:
            findings.append(("Medium", ip, f"{port}/{proto}", f"Unauthorized port ({svc}) for role {inv['role']}"))

print(f"=== Bash Nmap Baseline Audit Complete ({xml_path.name}) ===")
print(f"Total Findings: {len(findings)}")
for sev, ip, port, msg in findings:
    print(f"  [{sev}] {ip} ({port}) - {msg}")
PYEOF
