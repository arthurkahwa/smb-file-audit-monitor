<#
================================================================================
 SMB FILE AUDIT MONITOR — Environment Collection: ACTIVE DIRECTORY
--------------------------------------------------------------------------------
 READ-ONLY. Makes no changes.

 RUN ON: any domain-joined Windows machine in EACH forest, once per forest.
   Development: a machine in lab.local
   Production:  a machine in ap-architekten.local

 HOW TO RUN (normal user is sufficient; no elevation needed):
   .\collect-ad.ps1 -OutFile ad-lab.json
   .\collect-ad.ps1 -OutFile ad-prod.json

 PRIVACY: by default this reports group member COUNTS, not names. Member names
 are personal data and this project's whole premise is not scattering identity
 into ungoverned places. Use -IncludeMembers only if you need the names, and
 handle the output accordingly.

 ANSWERS: What is the NetBIOS name? Do the required groups exist? Is LDAPS
          available (required for the non-domain-joined Mac)?
================================================================================
#>
[CmdletBinding()]
param(
    [string]$OutFile = "ad-findings.json",
    [string[]]$RequiredGroups = @("FileAuditAdmins","SecurityAuditors"),
    [switch]$IncludeMembers
)

$ErrorActionPreference = "Continue"
$r = [ordered]@{ collectedAt = (Get-Date).ToString("o"); collectedBy = $env:USERNAME; fromHost = $env:COMPUTERNAME }

Write-Host "=== Domain identity ===" -ForegroundColor Cyan
try {
    $d = Get-CimInstance Win32_ComputerSystem
    $ntds = [DirectoryServices.ActiveDirectory.Domain]::GetCurrentDomain()
    $forest = $ntds.Forest

    # NetBIOS name is NOT reliably derivable from the DNS name - hyphenated names
    # are often shortened at domain creation. This reads the authoritative value.
    $rootDse = [ADSI]"LDAP://RootDSE"
    $cfgNC   = $rootDse.configurationNamingContext
    $searcher = New-Object DirectoryServices.DirectorySearcher(
        [ADSI]"LDAP://CN=Partitions,$cfgNC",
        "(&(objectClass=crossRef)(dnsRoot=$($ntds.Name)))", @("nETBIOSName"))
    $netbios = $searcher.FindOne().Properties["netbiosname"][0]

    $r.domain = [ordered]@{
        dnsName          = $ntds.Name
        netbiosName      = $netbios          # <-- the value to put in ENVIRONMENT.md
        forestName       = $forest.Name
        domainMode       = $ntds.DomainMode.ToString()
        forestMode       = $forest.ForestMode.ToString()
        pdcEmulator      = $ntds.PdcRoleOwner.Name
        domainControllers= @($ntds.DomainControllers | ForEach-Object { $_.Name })
    }
    Write-Host ("  DNS: {0}   NetBIOS: {1}" -f $ntds.Name, $netbios) -ForegroundColor Green
} catch { $r.domain = @{ error = $_.Exception.Message }; Write-Warning "Domain: $_" }

Write-Host "=== LDAP / LDAPS reachability ===" -ForegroundColor Cyan
# LDAPS matters: from the non-domain-joined Mac, a simple bind over 389 sends the
# password in cleartext with no Kerberos wrapping. 636 must work.
$r.ldap = @()
foreach ($dc in @($r.domain.domainControllers)) {
    foreach ($p in 389,636,3268) {
        $ok = $false
        try {
            $c = New-Object Net.Sockets.TcpClient
            $ok = $c.ConnectAsync($dc,$p).Wait(3000) -and $c.Connected
            $c.Close()
        } catch {}
        $r.ldap += [ordered]@{ dc=$dc; port=$p; open=$ok
                               purpose = switch($p){389{"LDAP (cleartext bind - NOT acceptable from Mac)"}
                                                    636{"LDAPS (REQUIRED for Mac dev)"}
                                                    3268{"Global Catalog"}} }
        Write-Host ("  {0}:{1} {2}" -f $dc,$p,$(if($ok){"OPEN"}else{"closed"}))
    }
}

Write-Host "=== Required groups ===" -ForegroundColor Cyan
# Group names are configured WITHOUT a domain prefix and must exist in BOTH forests
# with identical names, or dev/prod parity breaks.
$r.groups = @()
foreach ($g in $RequiredGroups) {
    $entry = [ordered]@{ name=$g; exists=$false }
    try {
        $s = New-Object DirectoryServices.DirectorySearcher
        $s.Filter = "(&(objectClass=group)(sAMAccountName=$g))"
        $found = $s.FindOne()
        if ($found) {
            $entry.exists = $true
            $entry.distinguishedName = $found.Properties["distinguishedname"][0]
            $entry.scope = $found.Properties["grouptype"][0]
            $members = @($found.Properties["member"])
            $entry.memberCount = $members.Count
            if ($IncludeMembers) { $entry.members = $members }   # personal data
        }
    } catch { $entry.error = $_.Exception.Message }
    $r.groups += $entry
    Write-Host ("  {0}: {1}{2}" -f $g, $(if($entry.exists){"EXISTS"}else{"*** MISSING ***"}),
                                    $(if($entry.exists){" ($($entry.memberCount) members)"}else{""}))
}

Write-Host "=== Candidate service accounts ===" -ForegroundColor Cyan
$r.serviceAccounts = @()
foreach ($n in @("svc-sfam-watcher","svc-sfam-web","svc-sfam-sql")) {
    try {
        $s = New-Object DirectoryServices.DirectorySearcher
        $s.Filter = "(&(objectCategory=user)(sAMAccountName=$n))"
        $r.serviceAccounts += [ordered]@{ name=$n; exists=[bool]$s.FindOne() }
    } catch { $r.serviceAccounts += @{ name=$n; error=$_.Exception.Message } }
}
$r.serviceAccounts | ForEach-Object { Write-Host ("  {0}: {1}" -f $_.name, $(if($_.exists){"exists"}else{"not present (create at deploy)"})) }

Write-Host "=== Time source (clock skew breaks event correlation) ===" -ForegroundColor Cyan
try {
    $r.timeSync = @{ status = (w32tm /query /status 2>&1 | Out-String).Trim()
                     source = (w32tm /query /source 2>&1 | Out-String).Trim() }
    Write-Host ("  source: {0}" -f $r.timeSync.source)
} catch { $r.timeSync = @{ error = $_.Exception.Message } }

$r | ConvertTo-Json -Depth 6 | Set-Content -Path $OutFile -Encoding UTF8
Write-Host "`nWritten: $OutFile" -ForegroundColor Green
Write-Host "Record in ENVIRONMENT.md: netbiosName, LDAPS(636) open?, groups exist?" -ForegroundColor Yellow
