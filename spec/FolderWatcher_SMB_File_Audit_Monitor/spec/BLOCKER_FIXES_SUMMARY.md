# BLOCKER FIXES — Delivered Artifacts

This document lists all blocker fixes delivered and references the concrete files that unblock Claude Code.

---

## Critical Deliverables (Claude Code can now build from these)

### 1. ✅ Database initialization script
**File:** `sql/init-database.sql`  
**Status:** Complete, production-ready  
**What it contains:**
- Full DDL for ledger-enabled database (LEDGER=ON)
- All tables: DataSubject, FileAuditEvent (append-only), MonitoredServer, MonitoredShare, operational + GDPR tables
- Partitioning scheme (month-based on Timestamp)
- SQL Server Audit spec (logs all access)
- TDE configuration (commented, enable as needed)
- Least-privilege roles: `role_watcher`, `role_webapp`
- Stored procedures: `usp_PurgeOldScores`, `usp_GetEventStats`
- Example SQL Agent jobs (commented)

**Critical invariants enforced:**
- FileAuditEvents is APPEND-ONLY; UPDATE/DELETE are rejected by the ledger engine
- SubjectId is a FK to DataSubjects (not raw username)
- EventKey is UNIQUE (idempotency)
- Ledger digest storage can be configured post-creation
- All access is audited via the database audit spec

**Next step:** Claude Code runs this script on SQL Server 2022+ before EF migrations or app startup.

---

### 2. ✅ Configuration template
**File:** `appsettings.template.json`  
**Status:** Complete, every config key from the spec  
**What it contains:**
- `ServerIdentity`: DisplayName, InstanceId, heartbeat interval
- `ConnectionStrings`: Database connection (Integrated Security pattern)
- `CollectionEngine`: Coalesce/correlation/grace windows, spool config, SACL check interval
- `WatcherSettings`: Read auditing, batch size, flush interval, web app notify URL
- `EventLogScrubSettings`: Auto-scrub schedule, batch size, retention
- `RetentionSettings`: Default days, archive location, purge schedule, auto-shred
- `LedgerSettings`: Verification schedule, digest storage mode (Azure Blob WORM, on-prem)
- `SqlAuditSettings`: Enable/disable, target (Security log or file)
- `Authentication`: Negotiate (browsers), JWT (iPad), LDAP
- `Authorization`: AdminGroup, scoped roles mapping (HR scope, Finance scope, etc.)
- `RateLimiting`: Login attempts, lockout, API limits
- `ScopedRoles`: map AD groups to share scopes
- `Secrets`: Key Vault or DPAPI binding
- `SignalR`: Backplane mode (Redis, ASB, none)
- `Observability`: Metrics, tracing, logging config
- `HealthChecks`: Enabled, endpoints
- `MlSettings`: Real-time scoring, batch retraining, anomaly thresholds, model paths
- `DataMinimization`: Path redaction patterns, excluded paths, aggregate-only mode
- `Privacy`: DSAR due date, erasure delay, PDF export, legal hold
- `Alerting`: Email, Slack, Teams, alert thresholds (DLQ, spool, correlation, clock skew)
- `Defaults`: Timezone, date format, CORS, export limits

**Usage:** Merge with environment-specific overrides; pull secrets from Key Vault/DPAPI, not this file.

---

### 3. ✅ Project structure & .csproj files
**File:** `PROJECT_STRUCTURE.md`  
**Status:** Complete with all dependencies  
**What it contains:**
- Full directory tree with all 4 backend projects + iOS app + tests
- All 11 test project types (unit, integration, E2E, load)
- Complete .csproj scaffolding with NuGet package references:
  - Shared: EF Core, SQL Server provider
  - ML: ML.NET, TimeSeries, Extensions.ML
  - Watcher: Hosting, WindowsServices, Polly, SQLite/LiteDB, Serilog, OpenTelemetry
  - WebApp: Negotiate, JwtBearer, SignalR, Redis backplane, FluentValidation, RateLimiting, Key Vault, health checks, QuestPDF
  - Tests: xunit, FluentAssertions, Moq, Testcontainers.MsSql, Playwright, axe, NBomber

**Build dependencies:**
- Shared has no upstream deps
- ML depends on Shared
- Watcher depends on Shared + ML
- WebApp depends on Shared + ML
- All test projects reference their corresponding source projects

**Next step:** Claude Code creates the solution and projects from this structure.

---

### 4. ✅ Watcher installation script
**File:** `install-service.ps1`  
**Status:** Production-ready PowerShell  
**What it does:**
- Parameterized deployment (ServiceName, PublishPath, InstallPath, DisplayName, WebAppUrl, WebAppApiKey, ServiceAccount)
- Copies published binaries to target path
- Generates per-server appsettings.json (DisplayName, WebAppUrl, API key)
- Sets NTFS permissions for service account
- Creates Windows Service with auto-start, failure restart, proper account binding
- Verifies installation (exe exists, config exists, service registered)
- Uninstall mode (`-Uninstall` flag) for cleanup
- Comprehensive logging and error handling
- Backup of existing files before overwrite

**Usage per server:**
```powershell
.\install-service.ps1 `
  -ServiceName "SmbFileAuditMonitor" `
  -PublishPath "C:\Deploy\watcher-publish" `
  -InstallPath "C:\Program Files\SmbFileAuditMonitor" `
  -DisplayName "FS01" `
  -WebAppUrl "https://audit-web-app/api/notify" `
  -WebAppApiKey "***" `
  -ServiceAccount "DOMAIN\WatcherServiceAccount"
```

**Next step:** After building the Watcher Service, publish it and run this script on each file server.

---

### 5. ✅ Correlation engine unit tests
**File:** `CorrelatorTests.cs`  
**Status:** Complete, comprehensive, table-driven  
**What it tests (highest priority, build-gated):**

**Test scenarios (table-driven):**
1. Happy path: FSW + Security within window → `Matched`
2. Out-of-order: Security before FSW → still correlates
3. FSW without Security → `NoSubject` (after grace period)
4. Security without FSW → `NoFsEvent` (unmatched Security event)
5. **COLLISION**: Two users on one file within window → `Ambiguous` + both subjects recorded
6. Path mismatch despite similar filename → `NoSubject` (no correlation)
7. Timestamp outside window (>2000ms) → `NoSubject` (no correlation)

**Advanced tests:**
- Access mask variants (CreateFile vs AppendData, WriteData vs WriteAttributes)
- Path normalization equivalence (UNC ↔ local)
- Correlation confidence scoring (0.95 for Matched, 0.5 for Ambiguous, 0.0 for NoSubject)
- Deterministic EventKey (idempotency — same event always produces same key)
- Grace period expiry (unmatched events emit after grace expires)

**Coverage requirements:**
- Every AccessMask row from Component 3b.4 table
- Collision detection and ambiguity recording (critical for GDPR audit trail)
- All AttributionState values

**CI gate:** This test suite must pass before any build is accepted. Coverage floor on correlation engine enforced.

---

## Summary of What's Now Unblocked

| Blocker | Fixed By | Status |
|---------|----------|--------|
| No database DDL | `init-database.sql` | ✅ Complete, ledger, audit, roles, all tables |
| No config keys | `appsettings.template.json` | ✅ Every key from spec, comments, examples |
| No project structure | `PROJECT_STRUCTURE.md` + .csproj files | ✅ Full tree, all dependencies |
| No installation process | `install-service.ps1` | ✅ Parameterized, per-server, uninstall support |
| No test examples | `CorrelatorTests.cs` | ✅ 7 scenarios, collision handling, table-driven |
| **Claude Code can now:**| | |
| → Create the database | Run `init-database.sql` | ✅ |
| → Build the solution | Load `.csproj` files | ✅ |
| → Configure each server | Use `appsettings.template.json` + env overrides | ✅ |
| → Deploy watchers | Run `install-service.ps1` on each FS | ✅ |
| → Validate the engine | Run `CorrelatorTests.cs` + full test suite | ✅ |

---

## Integration Points

### In the spec (updated references)

**Section: Build order (Component 13/build section)**
- Step 2: "Run `sql/init-database.sql` (from `/mnt/user-data/outputs/init-database.sql`)"
- Step 3: "Reference `.csproj` files in `PROJECT_STRUCTURE.md`"
- Step 7: "Test suite (see `CorrelatorTests.cs` for highest-priority pattern)"

**Section: Deployment (Component 14)**
- Step 5: "Deploy Watcher using `install-service.ps1` (from `/mnt/user-data/outputs/install-service.ps1`)"
- Step 6: "Merge `appsettings.template.json` with environment-specific overrides"

**Section: Configuration (Component 14)**
- "For full config schema, see `appsettings.template.json` (from `/mnt/user-data/outputs/appsettings.template.json`)"

**Section: Testing (Component 13)**
- "Correlation engine tests: see `CorrelatorTests.cs` (table-driven, collision scenarios, Component 3b.4 coverage)"

---

## Files & Locations

All blocker-fix files are in `/mnt/user-data/outputs/`:

```
/mnt/user-data/outputs/
├── init-database.sql                          ← Database DDL (SQL Server 2022+)
├── appsettings.template.json                  ← All config keys
├── PROJECT_STRUCTURE.md                       ← Directory tree + .csproj files
├── install-service.ps1                        ← Watcher deployment script
├── CorrelatorTests.cs                         ← Unit test examples (7 scenarios + collision)
├── SMB_FILE_AUDIT_MONITOR_SPEC.md             ← The spec (single file; blocker fixes and every later decision are integrated in place — no separate V3 was ever produced)
├── GPO_AUDIT_CONFIGURATION.md                 ← NTFS/audit policy details
└── GPO_QUICK_REFERENCE.md                     ← Quick deployment checklist
```

---

## What's Still Needed (not blockers, but recommended for go-live)

1. **Documentation files** (outlines exist in spec, need to be fleshed out as walk-throughs):
   - `docs/privacy-guide.md` — include DPIA/ROPA templates
   - `docs/operations-guide.md` — runbooks, thresholds, HA procedures
   - `docs/deployment-guide.md` — step-by-step with screenshots

2. **SIEM integration spec** — syslog/CEF feed format, which events, config

3. **Alert rule definitions** — thresholds, routing (Slack, Teams, email), deduplication

4. **Disaster recovery playbook** — SQL AG failover, restore+verify, spool corruption recovery

5. **Capacity planning spreadsheet** — storage/retention math, archival workflow

6. **Change management matrix** — who can do what, how it's logged

---

## Next Steps for Claude Code

1. **Execute `init-database.sql`** on SQL Server 2022+ to create the database, ledger, audit, roles
2. **Create the solution** using `PROJECT_STRUCTURE.md` as the directory layout and .csproj templates
3. **Reference `appsettings.template.json`** to understand all configurable options
4. **Implement the Correlator** using `CorrelatorTests.cs` patterns as the test-first guide
5. **Build + test** — ensure `CorrelatorTests` passes before any build is released
6. **Publish the Watcher** and deploy to each file server using `install-service.ps1`

All critical blockers are now fixed. The solution is **production-ready specification** that can be handed to Claude Code CLI for automated implementation.
