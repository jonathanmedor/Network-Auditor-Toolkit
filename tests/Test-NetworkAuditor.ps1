<#
.SYNOPSIS
    Automated verification tests for Network-Auditor-Toolkit.
.DESCRIPTION
    Runs Compare-NmapBaseline.ps1 against tests/sample_nmap_scan.xml and validates
    finding counts, severity classifications, rogue host detection, and all 4 output formats.
#>
Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

$repoRoot = Split-Path -Parent $PSScriptRoot
$scriptPath = Join-Path $repoRoot "powershell\Compare-NmapBaseline.ps1"
$xmlPath = Join-Path $repoRoot "tests\sample_nmap_scan.xml"
$policyPath = Join-Path $repoRoot "configs\baseline_policy.json"
$tempOut = Join-Path ([System.IO.Path]::GetTempPath()) ("net_audit_test_" + [guid]::NewGuid().ToString("N"))

function Assert-True {
    param([bool]$Condition, [string]$Message)
    if (-not $Condition) { throw "ASSERTION FAILED: $Message" }
    Write-Output "  [PASS] $Message"
}

try {
    Write-Output "Running Network-Auditor-Toolkit verification tests..."
    & $scriptPath -NmapXmlPath $xmlPath -PolicyPath $policyPath -OutputDir $tempOut -AuditDate "2026-12-10T16:45:00Z" | Out-Null

    $jsonFile = Join-Path $tempOut "network_findings.json"
    $csvFile  = Join-Path $tempOut "network_findings.csv"
    $mdFile   = Join-Path $tempOut "network_audit_report.md"
    $htmlFile = Join-Path $tempOut "network_dashboard.html"

    Assert-True (Test-Path $jsonFile) "JSON report generated"
    Assert-True (Test-Path $csvFile)  "CSV report generated"
    Assert-True (Test-Path $mdFile)   "Markdown report generated"
    Assert-True (Test-Path $htmlFile) "HTML dashboard generated"

    $data = Get-Content -Path $jsonFile -Raw -Encoding UTF8 | ConvertFrom-Json
    Assert-True ($data.summary.hosts_scanned -eq 5) "Scanned 5 hosts from sample Nmap XML"
    Assert-True ($data.summary.compliant_hosts -eq 1) "Exactly 1 compliant host (srv-jump-01)"
    Assert-True ($data.summary.total_findings -eq 7) "Detected 7 baseline/segmentation findings"

    $rogue = @($data.findings | Where-Object { $_.check_code -eq "NET-ROGUE-001" })
    Assert-True ($rogue.Count -eq 1 -and $rogue[0].host_ip -eq "10.20.20.99") "Flagged undocumented rogue host 10.20.20.99"

    $critPorts = @($data.findings | Where-Object { $_.severity -eq "Critical" -and $_.check_code -eq "NET-PROHIB-001" } | ForEach-Object { $_.port })
    Assert-True ($critPorts -contains "23/tcp" -and $critPorts -contains "445/tcp" -and $critPorts -contains "6379/tcp") "Flagged Critical prohibited services (Telnet 23, SMB 445, Redis 6379)"

    $drift = @($data.findings | Where-Object { $_.check_code -eq "NET-DRIFT-001" })
    Assert-True ($drift.Count -eq 1 -and $drift[0].port -eq "8080/tcp") "Flagged unauthorized open port 8080/tcp on app_server"

    $csvRows = @(Import-Csv -Path $csvFile)
    Assert-True ($csvRows.Count -eq $data.summary.total_findings) "CSV row count matches JSON finding count"

    Write-Output "All Network-Auditor-Toolkit tests passed!"
} finally {
    if (Test-Path $tempOut) {
        Remove-Item -Path $tempOut -Recurse -Force -ErrorAction SilentlyContinue
    }
}
