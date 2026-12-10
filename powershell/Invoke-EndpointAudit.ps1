<#
.SYNOPSIS
    Read-only Windows endpoint network & firewall posture auditor.
.DESCRIPTION
    Collects active listening TCP ports, Windows Defender Firewall profile states,
    and active IPv4 interface addresses without modifying host configuration.
    Exports structured JSON suitable for baseline comparison or SIEM ingestion.
.PARAMETER OutputPath
    Path to write the JSON endpoint snapshot (default: output/local_endpoint_audit.json).
.EXAMPLE
    .\powershell\Invoke-EndpointAudit.ps1 -OutputPath output\local_endpoint_audit.json
#>
[CmdletBinding()]
param(
    [string]$OutputPath = "output\local_endpoint_audit.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$timestamp = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
$computerName = $env:COMPUTERNAME

# Collect listening TCP ports (read-only)
$listeningPorts = @()
try {
    $tcpConns = Get-NetTCPConnection -State Listen -ErrorAction Stop |
        Sort-Object LocalPort -Unique
    foreach ($conn in $tcpConns) {
        $procName = "unknown"
        try {
            $proc = Get-Process -Id $conn.OwningProcess -ErrorAction Stop
            $procName = $proc.ProcessName
        } catch { }

        $listeningPorts += [ordered]@{
            protocol       = "tcp"
            local_address  = $conn.LocalAddress
            local_port     = [int]$conn.LocalPort
            owning_pid     = [int]$conn.OwningProcess
            process_name   = $procName
        }
    }
} catch {
    Write-Warning "Get-NetTCPConnection unavailable in current environment: $_"
}

# Collect Windows Firewall profile status (read-only)
$firewallProfiles = @()
try {
    $profiles = Get-NetFirewallProfile -ErrorAction Stop
    foreach ($prof in $profiles) {
        $firewallProfiles += [ordered]@{
            name                    = $prof.Name
            enabled                 = [bool]$prof.Enabled
            default_inbound_action  = "$($prof.DefaultInboundAction)"
            default_outbound_action = "$($prof.DefaultOutboundAction)"
        }
    }
} catch {
    Write-Warning "Get-NetFirewallProfile unavailable in current environment: $_"
}

# Collect active IPv4 addresses (read-only)
$interfaces = @()
try {
    $ipAddrs = Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop |
        Where-Object { $_.IPAddress -notlike "127.*" -and $_.IPAddress -notlike "169.254.*" }
    foreach ($ip in $ipAddrs) {
        $interfaces += [ordered]@{
            interface_alias = $ip.InterfaceAlias
            ip_address      = $ip.IPAddress
            prefix_length   = [int]$ip.PrefixLength
        }
    }
} catch {
    Write-Warning "Get-NetIPAddress unavailable in current environment: $_"
}

$snapshot = [ordered]@{
    audit_timestamp   = $timestamp
    hostname          = $computerName
    os                = "Windows"
    mode              = "read-only"
    interfaces        = $interfaces
    firewall_profiles = $firewallProfiles
    listening_ports   = $listeningPorts
}

$outDir = Split-Path -Parent $OutputPath
if ($outDir -and -not (Test-Path $outDir)) {
    New-Item -ItemType Directory -Path $outDir -Force | Out-Null
}

$snapshot | ConvertTo-Json -Depth 5 | Set-Content -Path $OutputPath -Encoding UTF8
Write-Output "Endpoint audit snapshot written to: $OutputPath ($($listeningPorts.Count) listening TCP ports)"
