# FolderWatcher — SMB File Audit Monitor: Project Archive

On-prem SMB file audit monitor for a German architecture firm
(ap-architekten.local prod, lab.local dev). SQL Server 2022 ledger,
ASP.NET Core web app on IIS, SwiftUI iPad app. Archive assembled 2026-10-17.

**Read first:** `docs/OPEN_GAPS.md` — the application code is NOT yet
written; this archive is spec + schema + config + deployment tooling.

## Layout

| Folder | Contents |
|---|---|
| `spec/` | `SMB_FILE_AUDIT_MONITOR_SPEC.md` (the living spec), `PROJECT_STRUCTURE.md` (solution layout + .csproj stubs), `GPO_AUDIT_CONFIGURATION.md` / `GPO_QUICK_REFERENCE.md` (NTFS/audit policy), `IMPLEMENTATION_COMPLETE.md` / `BLOCKER_FIXES_SUMMARY.md` (earlier status summaries — note `IMPLEMENTATION_COMPLETE.md` overstates readiness, see OPEN_GAPS) |
| `database/` | `init-database.sql` — ledger DB, tables, roles, audit spec (SQL Server 2022; Docker/Linux and native Windows) |
| `config/` | `appsettings.template.json` (full key schema), `.Development.json` (lab.local), `.Production.json` (ap-architekten.local), `.LocalDev.json` (macOS workstation) |
| `deploy/` | `install-all.ps1` (single-command installer: prompts, confirms, rolls out DB + SACLs + watchers + IIS WebApp), `install-service.ps1` (watcher), `install-webapp.ps1` (IIS), `deployment.manifest.psd1` (topology manifest). Keep these four together. **Never executed against a real Windows host — run on lab.local first.** |
| `tests/` | `CorrelatorTests.cs` — test-first target for the correlation engine (Component 3b) |
| `ui/` | `audit-console-themed.html` — themed audit console UI mockup |
| `env-collect/` | Read-only environment discovery scripts (AD, SQL, file server, Docker host, WORM share, Mac) + `ENVIRONMENT.md` template |
| `docs/` | `OPEN_GAPS.md` (what's missing), `DECISIONS.md` (locked architectural decisions) |

## Running the installer

```powershell
cd deploy
.\install-all.ps1                                   # interactive: prompts, shows config, asks to confirm
.\install-all.ps1 -ManifestPath .\deployment.manifest.psd1   # from a manifest, still confirms first
```

See the header of `install-all.ps1` for prerequisites and what is
deliberately NOT self-healed (WinRM, SQL role grants, certificates).
