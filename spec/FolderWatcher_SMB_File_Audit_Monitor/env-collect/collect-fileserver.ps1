<#
================================================================================
 SMB FILE AUDIT MONITOR — Environment Collection: FILE SERVER
--------------------------------------------------------------------------------
 READ-ONLY. Makes no changes.
 RUN ON: EVERY file server that will run a Watcher Service, in both environments.
 REQUIRES: Administrator (auditpol and SACL reads need elevation).

 HOW TO RUN:
   .\collect-fileserver.ps1 -OutFile fs-FS01.json
   # limit to specific shares:
   .\collect-fileserver.ps1 -Shares "Finance","HR" -OutFile fs-FS01.json

 ANSWERS: Is "Audit File System" enabled? Do the shares have SACLs? Is the
          Security log big enough? What is the UNC->local path mapping?
          Without these, the watcher produces NoSubject for everything.
          ALSO (optional-feature checks, spec 3b.4/3b.5, GPO Phase 1b):
          Is "Audit File Share" already on unexpectedly? Are 5140/5145 events
          already present? Which shares match the sensitivity-keyword heuristic
          and are therefore candidates for EnableFileShareAuditing?
================================================================================
#>
[CmdletBinding()]
param(
    [string]$OutFile = "fileserver-findings.json",
    [string[]]$Shares,
    # Same default list as appsettings.template.json MlSettings:SensitiveDirectoryKeywords -
    # override if yours differs. Used only to SUGGEST EnableFileShareAuditing candidates
    # (GPO_AUDIT_CONFIGURATION.md Phase 1b.1); it doesn't set anything.
    [string[]]$SensitivityKeywords = @("confidential","hr","payroll","legal","executive","finance","secret")
)

$ErrorActionPreference = "Continue"
if (-not ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
      ).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Write-Warning "Not elevated - audit policy and SACL results will be incomplete. Re-run as Administrator."
}

$r = [ordered]@{ collectedAt=(Get-Date).ToString("o"); hostName=$env:COMPUTERNAME }

Write-Host "=== Host ===" -ForegroundColor Cyan
$cs = Get-CimInstance Win32_ComputerSystem
$os = Get-CimInstance Win32_OperatingSystem
$r.host = [ordered]@{
    computerName=$env:COMPUTERNAME; domain=$cs.Domain; partOfDomain=$cs.PartOfDomain
    os=$os.Caption; osVersion=$os.Version
    dotnetRuntimes = @(try { (& dotnet --list-runtimes 2>$null) } catch { "dotnet not found" })
    longPathsEnabled = try { (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\FileSystem' -Name LongPathsEnabled -EA Stop).LongPathsEnabled } catch { 0 }
}
Write-Host ("  {0} / {1} / domain={2}" -f $env:COMPUTERNAME,$os.Caption,$cs.Domain)

Write-Host "=== Audit policy (must be Success for File System) ===" -ForegroundColor Cyan
$r.auditPolicy = @{}
foreach ($sub in @("File System","Handle Manipulation","Audit Policy Change")) {
    $out = (auditpol /get /subcategory:"$sub" 2>&1 | Out-String)
    $enabled = $out -match "Success"
    $r.auditPolicy[$sub] = @{ raw=$out.Trim(); successEnabled=$enabled }
    Write-Host ("  {0}: {1}" -f $sub, $(if($enabled){"Success ENABLED"}else{"*** NOT ENABLED - watcher will get no identity ***"}))
}

Write-Host "=== Audit File Share (optional - only relevant if this server gets flagged, spec 3b.4) ===" -ForegroundColor Cyan
# Unlike File System above, OFF is the expected default here - this is informational, not a
# failure. What matters is whether reality matches the decision: this check tells you the
# CURRENT state so you can compare it against MonitoredServer.EnableFileShareAuditing once
# the app exists. If this comes back ON and you didn't expect it (no domain-wide GPO reason),
# that's worth investigating - see the existing-events check below for corroborating evidence.
$fsOut = (auditpol /get /subcategory:"File Share" 2>&1 | Out-String)
$fsEnabled = $fsOut -match "Success"
$r.auditPolicy["File Share"] = @{ raw=$fsOut.Trim(); successEnabled=$fsEnabled }
Write-Host ("  File Share: {0}" -f $(if($fsEnabled){"Success ENABLED"}else{"not enabled (expected default)"}))

Write-Host "=== Security event log ===" -ForegroundColor Cyan
try {
    $log = Get-WinEvent -ListLog Security
    $r.securityLog = [ordered]@{
        maximumSizeMB=[math]::Round($log.MaximumSizeInBytes/1MB,0)
        recordCount=$log.RecordCount; logMode=$log.LogMode.ToString()
        isEnabled=$log.IsEnabled
        # Rollover before the watcher reads = permanently lost attribution.
        adequate = ($log.MaximumSizeInBytes -ge 512MB)
    }
    Write-Host ("  size={0}MB mode={1} {2}" -f $r.securityLog.maximumSizeMB,$log.LogMode,
        $(if($r.securityLog.adequate){""}else{"*** UNDERSIZED - raise to >=512MB ***"}))
} catch { $r.securityLog = @{ error=$_.Exception.Message } }

Write-Host "=== Existing 5140/5145 events (detects prior/unexpected File Share auditing) ===" -ForegroundColor Cyan
try {
    $shareEvents = Get-WinEvent -FilterHashtable @{LogName='Security'; Id=5140,5145} -MaxEvents 5 -EA Stop
    $r.existingFileShareEvents = [ordered]@{
        found=$true; sampleCount=$shareEvents.Count
        mostRecent=$shareEvents[0].TimeCreated.ToString("o")
    }
    Write-Warning ("  Found {0}+ events already - File Share auditing appears to be producing data on this server" -f $shareEvents.Count)
    Write-Warning "  even though it isn't part of this system's design yet. Check whether a domain-wide GPO baseline enabled it, and factor the existing volume into any sizing decision if you later flag this server."
} catch {
    $r.existingFileShareEvents = @{ found=$false }
    Write-Host "  none found (expected - matches File Share auditing being off by default)"
}

Write-Host "=== Recent audit event rate (rough proxy for 5145 volume if File Share auditing is later enabled) ===" -ForegroundColor Cyan
try {
    $since = (Get-Date).AddHours(-1)
    $recentCount = (Get-WinEvent -FilterHashtable @{LogName='Security'; Id=4663; StartTime=$since} -EA SilentlyContinue | Measure-Object).Count
    $r.recentAuditRate = [ordered]@{ eventId=4663; windowHours=1; count=$recentCount }
    Write-Host ("  {0} File System audit events (4663) in the last hour - 5145 volume would be roughly the same order of magnitude if enabled here (Microsoft's own guidance calls Audit File Share high-volume)" -f $recentCount)
} catch { $r.recentAuditRate = @{ error=$_.Exception.Message } }

Write-Host "=== Event Log Readers membership (should be ONLY the watcher service account) ===" -ForegroundColor Cyan
# Decision (talked through in the spec, Component 10.9 / "Requirements for scrubbing"): this group
# is scoped to the watcher service account only, not general IT staff - it narrows routine read
# access to the Security log's raw usernames. NOTE: this check cannot and does not evaluate Domain
# Admin access, which is inherent to the OS and independent of this group (see spec Component 10.11).
try {
    $group = Get-LocalGroupMember -Group "Event Log Readers" -EA Stop
    $r.eventLogReaders = @($group | ForEach-Object { $_.Name })
    Write-Host ("  members: {0}" -f ($r.eventLogReaders -join ', '))
    if ($r.eventLogReaders.Count -gt 1) {
        Write-Warning "  More than one member - confirm all but the watcher service account are expected here."
    } elseif ($r.eventLogReaders.Count -eq 0) {
        Write-Warning "  Empty - the watcher service account needs to be added, or it will get no events."
    }
} catch { $r.eventLogReaders = @{ error = $_.Exception.Message }; Write-Warning "  Could not read group membership: $_" }

Write-Host "=== Shares and SACLs ===" -ForegroundColor Cyan
$r.shares = @()
$all = Get-SmbShare -EA SilentlyContinue | Where-Object { -not $_.Special -and $_.Name -ne 'SYSVOL' -and $_.Name -ne 'NETLOGON' }
if ($Shares) { $all = $all | Where-Object { $Shares -contains $_.Name } }

foreach ($sh in $all) {
    $sensitivityMatch = [bool]($SensitivityKeywords | Where-Object {
        $sh.Name -imatch [regex]::Escape($_) -or $sh.Path -imatch [regex]::Escape($_) })

    $e = [ordered]@{
        name=$sh.Name
        uncPath="\\$env:COMPUTERNAME\$($sh.Name)"
        localPath=$sh.Path                 # <-- the UNC->local mapping the watcher needs
        saclPresent=$false; saclDetail=$null; inheritanceOk=$false
        # Suggestion only (GPO_AUDIT_CONFIGURATION.md Phase 1b.1) - does not set anything.
        sensitivityKeywordMatch=$sensitivityMatch
    }
    try {
        $acl = Get-Acl -Path $sh.Path -Audit -EA Stop
        $rules = @($acl.Audit)
        $e.saclPresent = $rules.Count -gt 0
        $e.saclDetail = @($rules | ForEach-Object {
            @{ identity=$_.IdentityReference.Value; rights=$_.FileSystemRights.ToString()
               flags=$_.AuditFlags.ToString(); inheritance=$_.InheritanceFlags.ToString() } })
        # (OI)(CI) inheritance is what makes subfolders audited; without it you get
        # attribution on the root only and NoSubject everywhere below.
        $e.inheritanceOk = [bool]($rules | Where-Object {
            $_.InheritanceFlags -match 'ContainerInherit' -and $_.InheritanceFlags -match 'ObjectInherit' })
        $e.fileCount = (Get-ChildItem $sh.Path -Recurse -File -EA SilentlyContinue | Measure-Object).Count
    } catch { $e.error = $_.Exception.Message }
    $r.shares += $e
    Write-Host ("  {0} -> {1}  SACL={2} inherit={3}{4}" -f $sh.Name,$sh.Path,
        $(if($e.saclPresent){"yes"}else{"*** NO ***"}), $(if($e.inheritanceOk){"OI/CI"}else{"*** missing ***"}),
        $(if($sensitivityMatch){"  [sensitivity keyword match - candidate for EnableFileShareAuditing]"}else{""}))
}

$sensitiveShareCount = @($r.shares | Where-Object { $_.sensitivityKeywordMatch }).Count
$r.fileShareAuditingCandidate = [ordered]@{
    recommend = ($sensitiveShareCount -gt 0)
    matchingShareCount = $sensitiveShareCount
    reason = if ($sensitiveShareCount -gt 0) {
        "$sensitiveShareCount share(s) match the sensitivity-keyword heuristic"
    } else {
        "no shares matched; flag only if this server has a risk history instead (spec GPO Phase 1b.1)"
    }
}
Write-Host ("`nFileShareAuditing candidate: {0} ({1})" -f $r.fileShareAuditingCandidate.recommend, $r.fileShareAuditingCandidate.reason) `
    -ForegroundColor $(if($r.fileShareAuditingCandidate.recommend){"Yellow"}else{"Gray"})

Write-Host "=== Time sync (skew > 2s widens the correlation window) ===" -ForegroundColor Cyan
$r.timeSync = @{ source=(w32tm /query /source 2>&1|Out-String).Trim()
                 status=(w32tm /query /status 2>&1|Out-String).Trim()
                 utcNow=(Get-Date).ToUniversalTime().ToString("o") }
Write-Host ("  source: {0}" -f $r.timeSync.source)

Write-Host "=== Connectivity ===" -ForegroundColor Cyan
$r.connectivity = @()
foreach ($t in @(@{h="labsql.lab.local";p=1433},@{h="sql01.ap-architekten.local";p=1433})) {
    $ok=$false; try { $c=New-Object Net.Sockets.TcpClient; $ok=$c.ConnectAsync($t.h,$t.p).Wait(3000) -and $c.Connected; $c.Close() } catch {}
    $r.connectivity += @{ target="$($t.h):$($t.p)"; open=$ok }
}

$r | ConvertTo-Json -Depth 8 | Set-Content $OutFile -Encoding UTF8
Write-Host "`nWritten: $OutFile" -ForegroundColor Green
Write-Host "Record in ENVIRONMENT.md: audit policy state, per-share SACL+inheritance, log size, UNC->local map," -ForegroundColor Yellow
Write-Host "  plus: File Share audit state, any existing 5140/5145 events, and the EnableFileShareAuditing candidate flag." -ForegroundColor Yellow
