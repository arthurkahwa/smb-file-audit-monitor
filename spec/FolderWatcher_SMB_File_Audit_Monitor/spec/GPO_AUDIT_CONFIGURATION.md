# SMB File Audit Monitor — Group Policy & NTFS Audit Configuration

This guide covers the exact Group Policy Objects (GPOs) and NTFS audit settings required for the Watcher Service to capture file-system events and the acting user from the Windows Security Event Log.

---

## Phase 1: Group Policy — "Audit File System" (all file servers)

### 1.1 via Group Policy Editor (gpedit.msc or domain GPO)

Navigate to:
```
Computer Configuration > Windows Settings > Security Settings > Advanced Audit Policy Configuration > Audit Policies > Object Access
```

**Set the following policies to audit Success (and/or Success & Failure, depending on sensitivity):**

| Policy | Setting | Note |
|--------|---------|------|
| **Audit File System** | Success | Logs event 4663 (attempt to access object), 4660 (attempt to delete), 4656 (handle requested) |
| **Audit Removable Storage** | Success | (Optional: recommended to catch USB/external drive activity) |

### 1.2 via auditpol (command-line, per-server)

On each file server, as Administrator:

```powershell
# Enable Audit File System for Success
auditpol /set /subcategory:"File System" /success:enable /failure:disable

# (Optional) Enable for both Success and Failure
auditpol /set /subcategory:"File System" /success:enable /failure:enable

# Verify
auditpol /get /subcategory:"File System"
```

**Expected output:**
```
Audit File System
  Success: Enable
  Failure: (Enable or Disable)
```

### 1.3 Security Event Log sizing

The Security log fills quickly under heavy file-server load. Resize it **before** enabling auditing:

**Via Group Policy Editor:**
```
Computer Configuration > Windows Settings > Security Settings > Event Log > Security
```
- **Maximum log size** — set to at least **512 MB** (1 GB recommended for busy servers)
- **Retention method** — set to **Overwrite events as needed** (so the log doesn't stop recording on full)

**Via PowerShell (per-server):**

```powershell
# Set Security log to 1 GB and overwrite-as-needed
wevtutil sl Security /ms:1073741824 /rt:true
# Verify
wevtutil gm Security
```

---

## Phase 1b: Group Policy — "Audit File Share" (selective — flagged servers only)

**This is a distinct audit subcategory from "Audit File System" (Phase 1) — it audits access to *shares*, not files, and requires no per-folder SACL configuration.** It's an optional enrichment: the Watcher's primary attribution (who, what, when) comes entirely from File System auditing + FileSystemWatcher correlation. This adds the client's source IP address to a correlated event when available.

**Deliberately selective, not blanket.** Because this subcategory audits every share on a server with no way to scope it per-share, and Microsoft's own guidance flags it as high-volume, it's applied only to servers an admin has explicitly flagged — `MonitoredServer.EnableFileShareAuditing = true`, toggled on the Servers page (or via `PUT /api/servers/{id}`). **Run the steps below only on servers you've flagged**, not across the fleet by default.

### 1b.1 Deciding which servers to flag

There's no automatic detection for this — it's an admin judgment call — but two things already in the spec are useful signals rather than a new mechanism to build:

- **Sensitivity**: servers hosting shares that match `MlSettings:SensitiveDirectoryKeywords` (`confidential`, `hr`, `payroll`, `legal`, `executive`, `finance`, `secret`) are natural candidates — these are exactly the shares where "who, and from where" matters most during an investigation.
- **Risk history**: a server that has already produced `High`/`Critical` `RiskLevel` events is a reasonable candidate to flag going forward, on the logic that the extra detail is worth more where suspicious activity has already occurred.

Flag first, verify the OS policy is actually applied (1b.5 below), *then* run the auditpol command — don't do it in the other order, or the flag sits there with nothing backing it and the drift check (1b.5) will (correctly) complain.

### 1b.2 Enable via auditpol (only on a flagged server)

```powershell
# Enable Audit File Share for Success
auditpol /set /subcategory:"File Share" /success:enable

# Verify
auditpol /get /subcategory:"File Share"
```

### 1b.3 What's different from "Audit File System"

- **No SACL needed.** Once this policy is enabled, **every share on the server is audited automatically** — there's no per-share opt-in the way NTFS SACLs work for File System auditing. This means administrative shares (`C$`, `ADMIN$`, `IPC$`) and any share outside your `MonitoredShares` list will also generate audit events. The Watcher only correlates events for shares it recognizes; events for anything else simply age out and get scrubbed without being matched to anything (see `EventIdsToScrub` in the config template).
- **Higher volume.** Event 5145 fires on essentially every per-file access check over SMB, similar in frequency to 4663. Factor this into Security log sizing (Phase 1.3) on any server you flag.
- **A watcher only looks for these events on its own server if that server is flagged.** An unflagged server's watcher doesn't query for 5140/5145 at all — there's nothing collected, nothing retained, matching the admin's choice not to enable this there.

### 1b.4 New event IDs

| Event ID | Meaning | Key fields |
|----------|---------|------------|
| **5140** | A network share object was accessed (connection-level) | `ShareName`, `SubjectUserName`, `IpAddress` |
| **5145** | A network share object was checked to see whether the client can be granted the desired access (per-file, detailed) | `ShareName`, `RelativeTargetName` (the file), `IpAddress`, `IpPort`, `SubjectUserName`, `AccessMask` |

5145 is the one worth correlating — it carries the same file-level granularity as 4663, plus the client's address, which 4663 doesn't have.

### 1b.5 Verification catches the flagged-but-not-applied gap

This is checked automatically, not just by convention. If a server is flagged (`EnableFileShareAuditing = true`) but `auditpol /get /subcategory:"File Share"` shows it's not actually enabled, the Watcher's periodic verification (spec Component 3b.5) catches the mismatch and raises the same class of alert as a missing SACL — a flag with nothing behind it doesn't fail silently. Check `AuditConfigCheckRecord.FileShareAuditPolicyOk` on the Security & Integrity page if you want to confirm this directly rather than wait for an alert.

---

## Phase 2: NTFS SACL Configuration (on each monitored share)

File System auditing in Group Policy is *system-wide*. Now you must configure the **System Access Control List (SACL)** on the actual folders you want to monitor. Without a SACL entry, even with the audit policy enabled, the Security log won't record accesses — and the Watcher will emit `UNKNOWN` attribution silently.

### 2.1 Using NTFS GUI (File Properties → Auditing)

1. Navigate to the monitored share root (e.g. `D:\Shares\Finance`)
2. Right-click → **Properties** → **Security** tab → **Advanced**
3. Click the **Auditing** tab
4. Click **Edit** (admin required)
5. Click **Add** and enter **Everyone** (or **Authenticated Users** for domain-only users)
6. Configure the following **Successful Access** events (check all boxes below):
   ```
   ☑ Traverse Folder / Execute File
   ☑ List Folder / Read Data
   ☑ Read Attributes
   ☑ Read Extended Attributes
   ☑ Create Files / Write Data
   ☑ Create Folders / Append Data
   ☑ Write Attributes
   ☑ Write Extended Attributes
   ☑ Delete Subfolders and Files
   ☑ Delete
   ☑ Read Permissions
   ☑ Change Permissions
   ☑ Take Ownership
   ```
7. **Apply to**: select **"This folder, subfolders and files"** (inherited to all children)
8. Click **OK** → **OK** → **OK**

### 2.2 Using PowerShell (Set-Acl)

Als Administrator ausführen (Lesen/Schreiben des SACL erfordert `SeSecurityPrivilege`):

```powershell
$SharePath = "D:\Shares\Finance"

# Schreib-, Lösch-, Rechte- und Besitzänderungen; Leserechte nur bei EnableReadAuditing ergänzen
$rights = [Security.AccessControl.FileSystemRights]"CreateFiles,AppendData,WriteData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership"
$sid    = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"   # Everyone, sprachunabhängig

$acl  = Get-Acl $SharePath -Audit          # -Audit ist nötig, sonst wird der SACL nicht gelesen
$rule = New-Object Security.AccessControl.FileSystemAuditRule(
    $sid, $rights, "ContainerInherit,ObjectInherit", "None", "Success")
$acl.AddAuditRule($rule)
Set-Acl -Path $SharePath -AclObject $acl

# Prüfen
(Get-Acl $SharePath -Audit).Audit
```

### 2.3 icacls ist für SACLs ungeeignet

`icacls` kann **keine** SACLs setzen. `icacls <pfad> /grant:s "*S-1-1-0:(OI)(CI)(S)"` legt einen **DACL**-Eintrag an (`S` = Synchronize) – der Share bleibt ohne Überwachung, der Watcher erhält keine 4663-Events und meldet `NoSubject`. Immer `Set-Acl` (2.2) verwenden, z. B. für mehrere Shares:

```powershell
$rights = [Security.AccessControl.FileSystemRights]"CreateFiles,AppendData,WriteData,WriteAttributes,WriteExtendedAttributes,Delete,DeleteSubdirectoriesAndFiles,ChangePermissions,TakeOwnership"
$sid    = New-Object Security.Principal.SecurityIdentifier "S-1-1-0"   # Everyone
foreach ($p in "D:\Shares\Finance","D:\Shares\HR","D:\Shares\Legal") {
  $acl = Get-Acl $p -Audit
  $acl.AddAuditRule((New-Object Security.AccessControl.FileSystemAuditRule($sid,$rights,"ContainerInherit,ObjectInherit","None","Success")))
  Set-Acl $p $acl
  (Get-Acl $p -Audit).Audit   # prüfen: Everyone, Success, ContainerInherit/ObjectInherit
}
```

Leserechte (`ReadData`) nur ergänzen, wenn `EnableReadAuditing = true`.

---

## Phase 3: Verification

### 3.1 Check Group Policy is applied (on the file server)

```powershell
# Refresh Group Policy (local only; doesn't require domain reboot)
gpupdate /force

# Verify Audit File System is enabled
auditpol /get /subcategory:"File System"

# Should show:
# Audit File System
#   Success: Enable
#   Failure: (Enable or Disable, depending on config)
```

### 3.2 Check NTFS SACLs are in place

```powershell
# SACL auf dem Share-Stamm prüfen (icacls zeigt keine SACLs an)
(Get-Acl "D:\Shares\Finance" -Audit).Audit |
    Select-Object IdentityReference, FileSystemRights, InheritanceFlags, AuditFlags

# Erwartet: Everyone | CreateFiles, ... | ContainerInherit, ObjectInherit | Success
```

### 3.3 Trigger a test event and verify the Security log

1. **On the file server**, open a test share in Explorer (e.g. `\\localhost\Finance`)
2. **Create a test file** and **edit it**
3. **Delete the test file**
4. Open **Event Viewer** → **Windows Logs** → **Security**
5. Look for the most recent events with IDs **4663** (file access), **4660** (delete), or **4656** (open)
6. **Double-click one** and verify the details include:
   - **Subject**: your username
   - **Object Name**: the full path to your test file
   - **Access Mask** / **Accesses**: the operation you performed (e.g. `CreateKey`, `DeleteKey`)

**If you see no events:**
- Verify the audit policy is enabled (`auditpol /get`)
- Verify the SACL is in place (`(Get-Acl <pfad> -Audit).Audit`)
- Check that **Security Log is not full** (clear old events if needed: `wevtutil cl Security`)
- Restart the file server service or wait up to 15 minutes for policy application

### 3.4 Validate the Watcher can correlate

Once you deploy the Watcher Service:
1. Go to the **Servers page** in the web app
2. Locate the newly registered watcher
3. Click **View Details** → **Audit Config Status**
4. Verify **"SACL status: OK"** and **"Audit policy: Enabled"**
5. On the **Dashboard**, create/edit/delete a test file in a monitored share
6. Within 3–5 seconds, a new event should appear in the **Live Feed** showing:
   - Timestamp
   - File path
   - Your username (resolved from the Security Event Log)
   - The action (Create/Update/Delete)

---

## Deployment Checklist

For each file server:

- [ ] **Group Policy**: Audit File System enabled (auditpol /get)
- [ ] **Security Event Log**: sized to ≥512 MB, set to overwrite-as-needed
- [ ] **NTFS SACLs**: applied to each monitored share root with OI/CI, Success (`(Get-Acl <pfad> -Audit).Audit`)
- [ ] **Watcher Service**: installed, registered, shows Online on Servers page
- [ ] **Audit Config Check**: passes (Servers page → Details → Audit Config Status)
- [ ] **Test event**: a manual file operation produces a Security Event (4663/4660) within seconds
- [ ] **Dashboard**: test event appears attributed to the acting user within 5 seconds

---

## Troubleshooting

### No Security events appearing (4663/4660 not logged)

**Symptom:** Watcher is running, files are being created/deleted, but no events appear in Event Viewer → Security log.

**Causes & fixes:**
1. **Audit policy not enabled** — run `auditpol /set /subcategory:"File System" /success:enable`
2. **SACL not in place** — per `Set-Acl` setzen (Abschnitt 2.3), prüfen mit `(Get-Acl <pfad> -Audit).Audit`
3. **Security log is full** — clear it: `wevtutil cl Security` (will discard old events)
4. **Security log size too small** — increase to 512 MB+: `wevtutil sl Security /ms:1073741824`
5. **Group Policy not applied to the file server** — run `gpupdate /force` and restart the file server service or reboot

### Events logged but Watcher shows "UNKNOWN" user

**Symptom:** Dashboard events appear with `UserName = "UNKNOWN"`.

**Causes & fixes:**
1. **SACL missing on subdirectories** — the Watcher only audits paths that have a SACL. If a user writes to a subfolder without its own SACL, and the parent SACL doesn't inherit properly, you'll get no Security event. Apply SACLs with `ContainerInherit,ObjectInherit` via `Set-Acl` (section 2.3) to ensure inheritance.
2. **Correlation window too narrow** — if the Security Event Log and FileSystemWatcher event are >2s apart, they won't correlate. This is rare but can happen under load. The Watcher's `CorrelationWindowMs` config can be increased (default 2000 ms).
3. **Security log rolled over** — if the log fills and rolls before the Watcher reads it, events are lost. Increase log size and/or decrease the interval between reads.

### SACL not applying to new subfolders

**Symptom:** New subfolders created in a monitored share don't inherit the SACL.

**Fix:** Den SACL per `Set-Acl` (Abschnitt 2.3) mit `ContainerInherit,ObjectInherit` auf den Share-Stamm setzen. Neue Unterordner erben ihn automatisch. Bestehende Unterordner mit deaktivierter Vererbung prüfen:
```powershell
Get-ChildItem "D:\Shares\Finance" -Directory -Recurse | Where-Object { (Get-Acl $_.FullName -Audit).AreAuditRulesProtected }
```
Für diese Ordner die Vererbung wieder aktivieren (`$acl.SetAuditRuleProtection($false,$true); Set-Acl`).

### Clock skew warning in Watcher logs

**Symptom:** Watcher logs include "Clock skew exceeds MaxClockSkewMs; widening correlation window."

**Cause:** The file server's clock is drifting >2s from the SQL Server's clock.

**Fix:** Ensure NTP (time synchronization) is enabled and working on both the file server and the SQL Server. In Windows:
```powershell
# Check NTP sync status
w32tm /query /status

# Resync with NTP server
w32tm /resync

# If needed, set NTP server
w32tm /config /manualpeerlist:time.nist.gov /syncfromflags:manual /reliable:yes /update
net stop w32time
net start w32time
```

---

## Advanced: Filtering & Minimization

### Reduce audit noise (optional)

If the Security log is being flooded with read events, consider:

1. **Disable read auditing** in the Watcher config:
   ```json
   {
     "CollectionEngine": {
       "EnableReadAuditing": false
     }
   }
   ```

2. **Exclude specific folders** from the SACL (e.g. temp directories):
   ```powershell
   # Überwachung für einen Temp-Ordner aufheben (nur SACL; icacls /remove würde die DACL-Rechte entfernen)
   $acl = Get-Acl "D:\Shares\Finance\~Temp" -Audit
   $acl.SetAuditRuleProtection($true, $false)   # Vererbung des SACL unterbrechen, geerbte Regeln verwerfen
   Set-Acl "D:\Shares\Finance\~Temp" $acl
   ```

3. **Use a more specific principal** instead of Everyone:
   ```powershell
   # Nur authentifizierte Benutzer überwachen (nicht LOCAL SYSTEM) – SID S-1-5-11 statt S-1-1-0 in 2.2
   $sid = New-Object Security.Principal.SecurityIdentifier "S-1-5-11"
   ```

### Monitor audit coverage (Component 3b.6)

The Watcher periodically verifies that SACLs and the audit policy are still in place. If a configuration drifts (e.g., a SACL is accidentally removed), the Servers page will show a red warning: **"Audit Config Status: FAILED"**. This is by design — it prevents silent, unmonitored activity.

---

## Summary Table: Event IDs

| Event ID | Meaning | Key Fields |
|----------|---------|------------|
| **4656** | A handle to an object was requested | `ObjectName` (path), `Subject` (user), `AccessMask` (operation bits) |
| **4663** | An attempt was made to access an object | `ObjectName`, `Subject`, `AccessMask` (most common for file operations) |
| **4660** | An attempt was made to delete an object | `ObjectName`, `Subject` (signals delete operations) |
| **4670** | Permissions on an object were changed | `ObjectName`, `OldSd` / `NewSd` (optional; enable if tracking permission changes) |
| **5140** | Network share accessed (connection-level, optional — Phase 1b) | `ShareName`, `SubjectUserName`, `IpAddress` |
| **5145** | Detailed per-file share access check (optional, enrichment — Phase 1b) | `ShareName`, `RelativeTargetName`, `IpAddress`, `SubjectUserName` |

The Watcher correlates these with FileSystemWatcher events to produce the final audit record. 5140/5145 are optional and only add the client IP as enrichment on an already-correlated event — they're never required for attribution.

---

## References

- [Microsoft: Audit Object Access](https://learn.microsoft.com/en-us/windows/security/threat-protection/auditing/audit-object-access)
- [Microsoft: icacls command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/icacls)
- [Microsoft: auditpol command reference](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/auditpol)
- [Microsoft: File Server Auditing Best Practices](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/)
