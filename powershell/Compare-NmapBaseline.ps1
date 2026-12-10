<#
.SYNOPSIS
    Reconciles Nmap XML scan results against a JSON baseline port & segmentation policy.
.DESCRIPTION
    Read-only offline analyzer that parses Nmap XML (-oX), maps discovered hosts to
    authorized inventory roles in configs/baseline_policy.json, flags unauthorized open
    ports, prohibited legacy services, and undocumented/rogue hosts, and generates
    HTML, Markdown, CSV, and JSON compliance reports.
.PARAMETER NmapXmlPath
    Path to the Nmap XML scan file (default: tests/sample_nmap_scan.xml).
.PARAMETER PolicyPath
    Path to the JSON baseline policy file (default: configs/baseline_policy.json).
.PARAMETER OutputDir
    Directory where audit reports will be written (default: output).
.PARAMETER AuditDate
    Reference date label for deterministic reporting (default: current UTC timestamp).
.EXAMPLE
    .\powershell\Compare-NmapBaseline.ps1 -NmapXmlPath tests\sample_nmap_scan.xml -PolicyPath configs\baseline_policy.json
#>
[CmdletBinding()]
param(
    [string]$NmapXmlPath = "tests\sample_nmap_scan.xml",
    [string]$PolicyPath = "configs\baseline_policy.json",
    [string]$OutputDir = "output",
    [string]$AuditDate = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path $NmapXmlPath)) {
    throw "Nmap XML file not found: $NmapXmlPath"
}
if (-not (Test-Path $PolicyPath)) {
    throw "Baseline policy JSON not found: $PolicyPath"
}

$runTimestamp = if ($AuditDate) { $AuditDate } else { (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ") }
$policy = Get-Content -Path $PolicyPath -Raw -Encoding UTF8 | ConvertFrom-Json

$xmlSettings = New-Object System.Xml.XmlReaderSettings
$xmlSettings.DtdProcessing = [System.Xml.DtdProcessing]::Ignore
$resolvedXmlPath = (Resolve-Path $NmapXmlPath).Path
$xmlReader = [System.Xml.XmlReader]::Create($resolvedXmlPath, $xmlSettings)
$nmapXml = New-Object System.Xml.XmlDocument
try {
    $nmapXml.Load($xmlReader)
} finally {
    $xmlReader.Dispose()
}

# Index authorized inventory by IP
$inventoryByIp = @{}
foreach ($item in $policy.host_inventory) {
    $inventoryByIp[$item.ip] = $item
}

$findings = New-Object System.Collections.Generic.List[object]
$hostSummaries = New-Object System.Collections.Generic.List[object]
$findingIndex = 1

function Add-Finding {
    param(
        [string]$Code,
        [string]$Severity,
        [string]$Category,
        [string]$HostIp,
        [string]$Hostname,
        [string]$Zone,
        [string]$Role,
        [string]$Port,
        [string]$Service,
        [string]$Summary,
        [string]$Frameworks,
        [string]$Action
    )
    $id = "NET-{0:D3}" -f $script:findingIndex
    $script:findingIndex++
    $script:findings.Add([PSCustomObject]@{
        finding_id         = $id
        check_code         = $Code
        severity           = $Severity
        category           = $Category
        host_ip            = $HostIp
        hostname           = $Hostname
        zone               = $Zone
        role               = $Role
        port               = $Port
        service            = $Service
        summary            = $Summary
        framework_refs     = $Frameworks
        recommended_action = $Action
    })
}

$hosts = @($nmapXml.SelectNodes("//nmaprun/host"))
foreach ($h in $hosts) {
    $addrNode = $h.SelectSingleNode("address[@addrtype='ipv4']")
    if ($null -eq $addrNode) { continue }
    $ip = $addrNode.GetAttribute("addr")
    $hnNode = $h.SelectSingleNode("hostnames/hostname")
    $scannedName = if ($null -ne $hnNode) { $hnNode.GetAttribute("name") } else { "unknown" }
    $openPorts = @()
    foreach ($p in @($h.SelectNodes("ports/port"))) {
        $stateNode = $p.SelectSingleNode("state")
        if ($null -ne $stateNode -and $stateNode.GetAttribute("state") -eq "open") {
            $svcNode = $p.SelectSingleNode("service")
            $svcName = if ($null -ne $svcNode -and $svcNode.HasAttribute("name")) { $svcNode.GetAttribute("name") } else { "unknown" }
            $svcProd = if ($null -ne $svcNode -and $svcNode.HasAttribute("product")) { $svcNode.GetAttribute("product") } else { "" }
            $openPorts += [PSCustomObject]@{
                port    = [int]$p.GetAttribute("portid")
                proto   = $p.GetAttribute("protocol")
                service = if ($svcProd) { "$svcName ($svcProd)" } else { $svcName }
            }
        }
    }

    $inv = $inventoryByIp[$ip]
    $isRogue = ($null -eq $inv)
    $zone = if ($inv) { $inv.zone } else { "Unclassified" }
    $role = if ($inv) { $inv.role } else { "Unregistered" }
    $hostname = if ($inv) { $inv.hostname } else { $scannedName }
    $hostFindingCount = 0

    if ($isRogue) {
        $portList = ($openPorts | ForEach-Object { "$($_.port)/$($_.proto)" }) -join ", "
        Add-Finding -Code "NET-ROGUE-001" -Severity "Critical" -Category "Undocumented Host" `
            -HostIp $ip -Hostname $hostname -Zone $zone -Role $role -Port $portList -Service "Multiple" `
            -Summary "Active host $ip ($hostname) is not registered in authorized network inventory." `
            -Frameworks "CIS 1.1, CIS 1.2, NIST 800-53 CM-8" `
            -Action "Quarantine switch port/VLAN, identify asset owner, and either decommission or onboard into CMDB."
        $hostFindingCount++
    }

    $roleBaseline = if ($inv) { $policy.role_baselines.($inv.role) } else { $null }
    $allowedPorts = if ($roleBaseline) { @($roleBaseline.allowed_tcp_ports | ForEach-Object { [int]$_ }) } else { @() }
    $roleProhibited = if ($roleBaseline) { @($roleBaseline.prohibited_tcp_ports | ForEach-Object { [int]$_ }) } else { @() }

    foreach ($op in $openPorts) {
        $portKey = "$($op.port)"
        $globalRule = $policy.global_prohibited_ports.PSObject.Properties[$portKey]

        if ($globalRule) {
            $ruleVal = $globalRule.Value
            Add-Finding -Code "NET-PROHIB-001" -Severity $ruleVal.severity -Category "Prohibited Service Exposed" `
                -HostIp $ip -Hostname $hostname -Zone $zone -Role $role -Port "$($op.port)/$($op.proto)" -Service $op.service `
                -Summary "Globally prohibited port $($op.port)/$($op.proto) ($($ruleVal.service)) is open on $hostname. $($ruleVal.reason)" `
                -Frameworks "CIS 4.8, CIS 12.2, NIST 800-53 CM-7, SC-7" `
                -Action "Disable $($ruleVal.service) service immediately and enforce host/perimeter firewall deny rule for port $($op.port)."
            $hostFindingCount++
        } elseif ($roleProhibited -contains $op.port) {
            Add-Finding -Code "NET-SEG-001" -Severity "High" -Category "Zone Policy Violation" `
                -HostIp $ip -Hostname $hostname -Zone $zone -Role $role -Port "$($op.port)/$($op.proto)" -Service $op.service `
                -Summary "Port $($op.port)/$($op.proto) is explicitly prohibited for role '$role' in zone '$zone'." `
                -Frameworks "CIS 12.2, NIST 800-53 SC-7, ISO 27001 A.8.22" `
                -Action "Close port $($op.port) and tighten inter-VLAN ACLs for the $zone zone."
            $hostFindingCount++
        } elseif (-not $isRogue -and ($allowedPorts -notcontains $op.port)) {
            Add-Finding -Code "NET-DRIFT-001" -Severity "Medium" -Category "Unauthorized Open Port" `
                -HostIp $ip -Hostname $hostname -Zone $zone -Role $role -Port "$($op.port)/$($op.proto)" -Service $op.service `
                -Summary "Port $($op.port)/$($op.proto) ($($op.service)) is open on $hostname but not approved in the '$role' baseline." `
                -Frameworks "CIS 4.8, NIST 800-53 CM-7" `
                -Action "Verify business justification; disable unapproved service or submit a formal firewall/baseline change request."
            $hostFindingCount++
        }
    }

    $hostSummaries.Add([PSCustomObject]@{
        host_ip       = $ip
        hostname      = $hostname
        zone          = $zone
        role          = $role
        open_ports    = ($openPorts | ForEach-Object { "$($_.port)/$($_.proto)" }) -join ", "
        finding_count = $hostFindingCount
        status        = if ($hostFindingCount -eq 0) { "Compliant" } else { "Non-Compliant" }
    })
}

# Sort findings by severity
$sevRank = @{ "Critical" = 0; "High" = 1; "Medium" = 2; "Low" = 3 }
$sortedFindings = @($findings | Sort-Object { $sevRank[$_.severity] }, host_ip, port)

$bySeverity = [ordered]@{
    Critical = @($sortedFindings | Where-Object { $_.severity -eq "Critical" }).Count
    High     = @($sortedFindings | Where-Object { $_.severity -eq "High" }).Count
    Medium   = @($sortedFindings | Where-Object { $_.severity -eq "Medium" }).Count
    Low      = @($sortedFindings | Where-Object { $_.severity -eq "Low" }).Count
}

$compliantHosts = @($hostSummaries | Where-Object { $_.status -eq "Compliant" }).Count
$summary = [ordered]@{
    audit_timestamp = $runTimestamp
    nmap_source     = (Split-Path -Leaf $NmapXmlPath)
    policy_version  = $policy.policy_version
    hosts_scanned   = $hostSummaries.Count
    compliant_hosts = $compliantHosts
    total_findings  = $sortedFindings.Count
    by_severity     = $bySeverity
}

if (-not (Test-Path $OutputDir)) {
    New-Item -ItemType Directory -Path $OutputDir -Force | Out-Null
}

# 1. JSON report
$jsonPath = Join-Path $OutputDir "network_findings.json"
$jsonPayload = [ordered]@{
    summary  = $summary
    hosts    = $hostSummaries.ToArray()
    findings = $sortedFindings
}
$jsonPayload | ConvertTo-Json -Depth 6 | Set-Content -Path $jsonPath -Encoding UTF8

# 2. CSV report
$csvPath = Join-Path $OutputDir "network_findings.csv"
$sortedFindings | Export-Csv -Path $csvPath -NoTypeInformation -Encoding UTF8

# 3. Markdown report
$mdPath = Join-Path $OutputDir "network_audit_report.md"
$mdLines = New-Object System.Collections.Generic.List[string]
$mdLines.Add("# Network Baseline & Segmentation Audit Report")
$mdLines.Add("")
$mdLines.Add("- **Audit Timestamp:** ``$runTimestamp``")
$mdLines.Add("- **Nmap Source:** ``$($summary.nmap_source)``")
$mdLines.Add("- **Baseline Policy Version:** ``$($summary.policy_version)``")
$mdLines.Add("- **Hosts Scanned:** ``$($summary.hosts_scanned)`` (``$compliantHosts`` compliant)")
$mdLines.Add("- **Total Findings:** ``$($summary.total_findings)`` (Critical: $($bySeverity.Critical), High: $($bySeverity.High), Medium: $($bySeverity.Medium), Low: $($bySeverity.Low))")
$mdLines.Add("")
$mdLines.Add("## Host Compliance Summary")
$mdLines.Add("")
$mdLines.Add("| Host IP | Hostname | Zone | Role | Open Ports | Findings | Status |")
$mdLines.Add("| --- | --- | --- | --- | --- | ---: | --- |")
foreach ($hs in $hostSummaries) {
    $mdLines.Add("| ``$($hs.host_ip)`` | $($hs.hostname) | $($hs.zone) | $($hs.role) | ``$($hs.open_ports)`` | $($hs.finding_count) | **$($hs.status)** |")
}
$mdLines.Add("")
$mdLines.Add("## Detailed Findings")
$mdLines.Add("")
$mdLines.Add("| ID | Severity | Category | Host | Zone | Port | Service | Frameworks | Recommended Action |")
$mdLines.Add("| --- | --- | --- | --- | --- | --- | --- | --- | --- |")
foreach ($f in $sortedFindings) {
    $mdLines.Add("| ``$($f.finding_id)`` | **$($f.severity)** | $($f.category) | ``$($f.host_ip)`` ($($f.hostname)) | $($f.zone) | ``$($f.port)`` | $($f.service) | $($f.framework_refs) | $($f.recommended_action) |")
}
$mdLines -join "`n" | Set-Content -Path $mdPath -Encoding UTF8

# 4. Standalone HTML Dashboard
$htmlPath = Join-Path $OutputDir "network_dashboard.html"
$findingRowsHtml = ($sortedFindings | ForEach-Object {
    $cls = "badge-" + $_.severity.ToLower()
    $escSummary = [System.Net.WebUtility]::HtmlEncode($_.summary)
    $escAction  = [System.Net.WebUtility]::HtmlEncode($_.recommended_action)
    $escSvc     = [System.Net.WebUtility]::HtmlEncode($_.service)
    "<tr><td><code>$($_.finding_id)</code></td><td><span class='badge $cls'>$($_.severity)</span></td><td><strong>$($_.category)</strong><div class='sub'>$escSummary</div></td><td><code>$($_.host_ip)</code><div class='sub'>$($_.hostname) ($($_.zone))</div></td><td><code>$($_.port)</code><div class='sub'>$escSvc</div></td><td>$($_.framework_refs)</td><td>$escAction</td></tr>"
}) -join "`n"

$hostRowsHtml = ($hostSummaries | ForEach-Object {
    $cls = if ($_.status -eq "Compliant") { "badge-ok" } else { "badge-high" }
    "<tr><td><code>$($_.host_ip)</code></td><td>$($_.hostname)</td><td>$($_.zone)</td><td>$($_.role)</td><td><code>$($_.open_ports)</code></td><td><span class='badge $cls'>$($_.status)</span></td></tr>"
}) -join "`n"

$htmlDoc = @"
<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8" />
<meta name="viewport" content="width=device-width, initial-scale=1" />
<title>Network Baseline &amp; Segmentation Audit Dashboard</title>
<style>
  :root { --bg:#0f172a; --surface:#1e293b; --s2:#0b1220; --border:#334155; --text:#f8fafc; --muted:#94a3b8; --accent:#38bdf8; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--text); }
  .wrap { max-width:1320px; margin:0 auto; padding:28px 24px 48px; }
  header { border-bottom:1px solid var(--border); padding-bottom:16px; margin-bottom:22px; }
  h1 { margin:0; font-size:1.6rem; }
  .meta { color:var(--muted); font-size:0.88rem; margin-top:4px; }
  .kpis { display:grid; grid-template-columns:repeat(auto-fit,minmax(180px,1fr)); gap:14px; margin-bottom:24px; }
  .kpi { background:var(--surface); border:1px solid var(--border); border-radius:10px; padding:16px; }
  .kpi-l { color:var(--muted); font-size:0.75rem; text-transform:uppercase; letter-spacing:0.05em; }
  .kpi-v { font-size:1.65rem; font-weight:700; margin-top:4px; }
  h2 { font-size:1.05rem; margin:22px 0 10px; }
  .tbl { overflow-x:auto; background:var(--surface); border:1px solid var(--border); border-radius:10px; }
  table { width:100%; border-collapse:collapse; font-size:0.86rem; }
  th,td { padding:10px 12px; text-align:left; border-bottom:1px solid var(--border); vertical-align:top; }
  th { background:var(--s2); color:var(--muted); font-size:0.74rem; text-transform:uppercase; }
  code { background:var(--s2); padding:2px 5px; border-radius:4px; font-size:0.8rem; }
  .sub { color:var(--muted); font-size:0.77rem; margin-top:2px; }
  .badge { display:inline-block; padding:3px 9px; border-radius:999px; font-size:0.75rem; font-weight:700; }
  .badge-critical { background:rgba(239,68,68,0.18); color:#fca5a5; border:1px solid #ef4444; }
  .badge-high { background:rgba(249,115,22,0.18); color:#fdba74; border:1px solid #f97316; }
  .badge-medium { background:rgba(234,179,8,0.18); color:#fde047; border:1px solid #eab308; }
  .badge-ok { background:rgba(16,185,129,0.18); color:#6ee7b7; border:1px solid #10b981; }
</style>
</head>
<body>
<div class="wrap">
  <header>
    <h1>Network Baseline &amp; Segmentation Audit Dashboard</h1>
    <div class="meta">Audit Timestamp: <code>$runTimestamp</code> &middot; Source: <code>$($summary.nmap_source)</code> &middot; Policy v<code>$($summary.policy_version)</code></div>
  </header>
  <div class="kpis">
    <div class="kpi"><div class="kpi-l">Hosts Scanned</div><div class="kpi-v" style="color:var(--accent);">$($summary.hosts_scanned)</div></div>
    <div class="kpi"><div class="kpi-l">Compliant Hosts</div><div class="kpi-v" style="color:#10b981;">$compliantHosts</div></div>
    <div class="kpi"><div class="kpi-l">Critical Findings</div><div class="kpi-v" style="color:#ef4444;">$($bySeverity.Critical)</div></div>
    <div class="kpi"><div class="kpi-l">High / Medium</div><div class="kpi-v" style="color:#f97316;">$($bySeverity.High) / $($bySeverity.Medium)</div></div>
  </div>
  <h2>Host Compliance Summary</h2>
  <div class="tbl"><table><thead><tr><th>Host IP</th><th>Hostname</th><th>Zone</th><th>Role</th><th>Open Ports</th><th>Status</th></tr></thead><tbody>$hostRowsHtml</tbody></table></div>
  <h2>Baseline &amp; Segmentation Findings ($($summary.total_findings))</h2>
  <div class="tbl"><table><thead><tr><th>ID</th><th>Severity</th><th>Category &amp; Summary</th><th>Host / Zone</th><th>Port / Service</th><th>Frameworks</th><th>Recommended Action</th></tr></thead><tbody>$findingRowsHtml</tbody></table></div>
</div>
</body>
</html>
"@
$htmlDoc | Set-Content -Path $htmlPath -Encoding UTF8

Write-Output "=== Network Baseline & Segmentation Audit Complete ==="
Write-Output "Hosts Scanned   : $($summary.hosts_scanned) ($compliantHosts compliant)"
Write-Output "Total Findings  : $($summary.total_findings) (Critical=$($bySeverity.Critical), High=$($bySeverity.High), Medium=$($bySeverity.Medium), Low=$($bySeverity.Low))"
Write-Output "Generated Reports:"
Write-Output "  - $htmlPath"
Write-Output "  - $mdPath"
Write-Output "  - $csvPath"
Write-Output "  - $jsonPath"
