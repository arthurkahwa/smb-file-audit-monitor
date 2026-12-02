# Quick Reference: GPO & NTFS Audit Setup

## One-liner deployment (run as Administrator on each file server)

```powershell
# Step 1: Enable Audit File System policy (required)
auditpol /set /subcategory:"File System" /success:enable
auditpol /set /subcategory:"Handle Manipulation" /success:enable   # 4656/4658

# Step 1b: Enable Audit File Share - FLAGGED SERVERS ONLY, not every server.
# Only run this where MonitoredServer.EnableFileShareAuditing = true (Servers page toggle).
# No SACL needed - audits ALL shares on the box once on. See GPO_AUDIT_CONFIGURATION.md Phase 1b.
auditpol /set /subcategory:"File Share" /success:enable

# Step 2: Size Security log to 1 GB and set to overwrite
wevtutil sl Security /ms:1073741824 /rt:true

# Step 3: Apply SACL to each monitored share (repeat for each share path)
# ACHTUNG: icacls kann keine SACLs setzen – "/grant ...(S)" erzeugt einen DACL-Eintrag (S = Synchronize).
# SACL daher per PowerShell (Everyone, Erfolg, OI/CI; Leserechte nur bei EnableReadAuditing ergänzen):
foreach ($p in "D:\Shares\Finance","D:\Shares\HR","D:\Shares\Legal") {
  $acl = Get-Acl $p -Audit
  $r = [Security.AccessControl.FileSystemRights]"CreateFiles,AppendData,WriteData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership"
  $sid = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"
  $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($sid,$r,"ContainerInherit,ObjectInherit","None","Success")))
  Set-Acl $p $acl
}

# Step 4: Verify
auditpol /get /subcategory:"File System"
wevtutil gl Security
```

---

## Verification Checklist

```powershell
# 1. Audit policy enabled?
auditpol /get /subcategory:"File System"
# Expected: Success: Enable

# 1b. Audit File Share enabled? (optional)
auditpol /get /subcategory:"File Share"

# 2. Security log sized?
wevtutil gl Security | findstr "maxSize"
# Expected: 1073741824 (1 GB) or larger

# 3. SACL applied?
(Get-Acl "D:\Shares\Finance" -Audit).Audit
# Erwartet: Everyone, Success, ContainerInherit/ObjectInherit

# 4. Test event captured?
# Create/edit/delete a file, then:
Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 1
# Expected: Recent event with your username and file path

# 5. After Watcher deployed, check health:
# Web app Dashboard → Servers → [server] → Details → "Audit Config Status"
# Expected: "SACL status: OK", "Audit policy: Enabled"
```

---

## Minimal Group Policy Object (GPO) settings

If deployed via Active Directory GPO instead of local auditpol:

```
Path: Computer Configuration > Windows Settings > Security Settings > 
      Advanced Audit Policy Configuration > Audit Policies > Object Access

Policy: Audit File System
  ✓ Successes are audited
  (optionally also: Failures)
```

---

## NTFS SACL Summary

**For each monitored share, run (as Administrator):**

```powershell
$p   = "D:\path\to\share"
$acl = Get-Acl $p -Audit
$r   = [Security.AccessControl.FileSystemRights]"CreateFiles,AppendData,WriteData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership"
$sid = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"
$acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($sid,$r,"ContainerInherit,ObjectInherit","None","Success")))
Set-Acl $p $acl
```

Bedeutung:
- `S-1-1-0` = Everyone (SID)
- `ContainerInherit,ObjectInherit` = vererbt auf Ordner und Dateien (OI/CI)
- `Success` = Erfolgsüberwachung
- `icacls` ist hierfür **ungeeignet**: `/grant "*S-1-1-0:(OI)(CI)(S)"` setzt einen DACL-Eintrag (Synchronize), keinen SACL.

**Prüfen:**
```powershell
(Get-Acl $p -Audit).Audit
```
Erwartet: Everyone, Success, ContainerInherit/ObjectInherit

---

## Security Event Log sizing

```powershell
# Current size
wevtutil gl Security

# Set to 1 GB and overwrite when full
wevtutil sl Security /ms:1073741824 /rt:true

# Verify
wevtutil gl Security
```

---

## If nothing works: Diagnostic steps

1. **Policy applied?**
   ```powershell
   gpupdate /force
   auditpol /get /subcategory:"File System"
   ```

2. **SACL present?**
   ```powershell
   (Get-Acl "D:\Shares\Finance" -Audit).Audit
   ```

3. **Log full?**
   ```powershell
   # Check size vs. max
   Get-WinEvent -ListLog Security | select MaximumKilobytes, OldestRecordNumber, RecordCount
   
   # Clear if needed (loses old events)
   wevtutil cl Security
   ```

4. **Create test file and check log:**
   ```powershell
   # Create test file
   New-Item "D:\Shares\Finance\TEST.txt" -Force
   
   # Check for event 4663 within 5 seconds
   Get-WinEvent -FilterHashtable @{LogName='Security'; ID=4663} -MaxEvents 1 | 
     Format-List TimeCreated, Message
   ```

5. **Watcher health check:**
   ```
   Web app → Servers → [file server] → Details → "Audit Config Status"
   Should show: SACL Status = OK, Audit Policy = Enabled
   ```

---

## Common fixes

| Problem | Fix |
|---------|-----|
| No events in Security log | `auditpol /set /subcategory:"File System" /success:enable` |
| UNKNOWN user attribution | SACL per `Set-Acl` setzen (siehe „NTFS SACL Summary“) |
| Security log fills quickly | `wevtutil sl Security /ms:1073741824 /rt:true` |
| New subfolders not audited | Use `(CI)` flag and apply to share root with `/T` (recursive) |
| Clock skew warning | Sync NTP: `w32tm /resync` |

---

## Event IDs to expect

- **4663**: File access (Create/Read/Write/Delete)
- **4660**: Delete object
- **4656**: Handle requested (less common)
- **4670**: Permissions changed (optional, if tracked)
- **5140/5145**: Share access / detailed per-file share check (optional — adds client IP as enrichment; see Phase 1b in the full guide)

All should show:
- **Subject**: your username
- **Object Name**: file path
- **Access Mask**: the operation bits (decoded by Watcher → Create/Update/Delete)

---

**For full troubleshooting, see `GPO_AUDIT_CONFIGURATION.md`**
