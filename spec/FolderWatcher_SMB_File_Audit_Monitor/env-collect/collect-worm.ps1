<#
================================================================================
 SMB FILE AUDIT MONITOR — Environment Collection: WORM DIGEST STORE
--------------------------------------------------------------------------------
 *** THIS SCRIPT WRITES A SMALL PROBE FILE *** (the only non-read-only collector).
 It must, because the question "is this share genuinely write-once?" cannot be
 answered by inspection - only by trying to modify and delete a file and
 confirming that BOTH fail.

 RUN ON: a Windows host that can reach the digest share, in each environment.
 HOW TO RUN:
   .\collect-worm.ps1 -SharePath "\\LABWORM\LedgerDigests"  -OutFile worm-lab.json
   .\collect-worm.ps1 -SharePath "\\WORM01.ap-architekten.local\LedgerDigests" -OutFile worm-prod.json

 WHY THIS MATTERS: SQL Server's own docs state a machine administrator can bypass
 engine checks and tamper with database files directly. The external immutable
 digest is the ONLY thing converting "an admin could tamper" into "an admin
 cannot tamper UNDETECTABLY". If this share is not write-once, or if the same
 team administers both it and the DB host, the tamper-evidence guarantee is void.
================================================================================
#>
[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SharePath, [string]$OutFile="worm-findings.json")

$ErrorActionPreference="Continue"
$r=[ordered]@{ collectedAt=(Get-Date).ToString("o"); sharePath=$SharePath; fromHost=$env:COMPUTERNAME; runAs=$env:USERNAME }

Write-Host "=== Reachability ===" -ForegroundColor Cyan
$r.reachable = Test-Path $SharePath
if (-not $r.reachable) {
    Write-Warning "Share not reachable - cannot assess. Recording and exiting."
    $r | ConvertTo-Json -Depth 6 | Set-Content $OutFile -Encoding UTF8; return
}

Write-Host "=== Permissions (who can write here?) ===" -ForegroundColor Cyan
try {
    $acl = Get-Acl $SharePath
    $r.owner = $acl.Owner
    $r.permissions = @($acl.Access | ForEach-Object {
        @{ identity=$_.IdentityReference.Value; rights=$_.FileSystemRights.ToString()
           type=$_.AccessControlType.ToString(); inherited=$_.IsInherited } })
    Write-Host ("  owner: {0}" -f $acl.Owner)
    # Anyone with Delete/FullControl here can destroy the trust anchor.
    $r.principalsWithDelete = @($acl.Access | Where-Object {
        $_.AccessControlType -eq 'Allow' -and
        ($_.FileSystemRights -match 'FullControl' -or $_.FileSystemRights -match 'Delete') } |
        ForEach-Object { $_.IdentityReference.Value }) | Select-Object -Unique
    if ($r.principalsWithDelete) { Write-Warning ("Principals with Delete/FullControl: {0}" -f ($r.principalsWithDelete -join ', ')) }
} catch { $r.permissions=@{error=$_.Exception.Message} }

Write-Host "=== Immutability probe (writes a file, then tries to modify and delete it) ===" -ForegroundColor Cyan
$probe = Join-Path $SharePath ("__sfam_worm_probe_{0}.txt" -f (Get-Date -f yyyyMMddHHmmss))
$r.probe=[ordered]@{ path=$probe }
try {
    "SMB File Audit Monitor WORM probe $(Get-Date -f o)" | Set-Content $probe -EA Stop
    $r.probe.writeSucceeded = $true; Write-Host "  write: OK (expected)"

    try { "TAMPERED" | Set-Content $probe -EA Stop
          $r.probe.modifyBlocked=$false; Write-Warning "  modify: SUCCEEDED - *** NOT write-once ***" }
    catch { $r.probe.modifyBlocked=$true; Write-Host "  modify: blocked (expected for WORM)" -ForegroundColor Green }

    try { Remove-Item $probe -Force -EA Stop
          $r.probe.deleteBlocked=$false; Write-Warning "  delete: SUCCEEDED - *** NOT write-once; probe removed ***" }
    catch { $r.probe.deleteBlocked=$true; Write-Host "  delete: blocked (expected for WORM)" -ForegroundColor Green }
} catch { $r.probe.writeSucceeded=$false; $r.probe.error=$_.Exception.Message
          Write-Warning "  write FAILED: $($_.Exception.Message)" }

$r.assessment = if ($r.probe.modifyBlocked -and $r.probe.deleteBlocked) { "WORM_CONFIRMED" }
                elseif ($r.probe.writeSucceeded) { "NOT_WORM - writable and mutable. Tamper-evidence guarantee is NOT met." }
                else { "INDETERMINATE - could not write" }
Write-Host ("`nASSESSMENT: {0}" -f $r.assessment) -ForegroundColor $(if($r.assessment -eq "WORM_CONFIRMED"){"Green"}else{"Red"})

if ($r.probe.deleteBlocked) { Write-Host "NOTE: probe file could not be removed and will remain on the share." -ForegroundColor Yellow }

$r | ConvertTo-Json -Depth 6 | Set-Content $OutFile -Encoding UTF8
Write-Host "Written: $OutFile" -ForegroundColor Green
Write-Host "ALSO ANSWER BY HAND: who administers this share, and is that the same team that administers the DB host?" -ForegroundColor Yellow
