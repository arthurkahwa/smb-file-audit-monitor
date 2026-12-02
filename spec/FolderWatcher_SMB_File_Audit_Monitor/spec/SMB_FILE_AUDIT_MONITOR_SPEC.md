# SMB File Audit Monitor — Project Specification

## Overview

Build a real-time file auditing system that monitors one or more Active Directory (AD) SMB file shares, captures every file operation (Create, Read, Update, Delete), records which AD user performed it, persists all events to MS SQL Server, and surfaces them through a secured ASP.NET Core web application and a native iPad app with real-time UI updates. Only AD administrators may access the web UI and iPad app. The system uses ML.NET to detect anomalies, classify risk, and provide intelligent insights. Audit entries are scrubbed from the Windows Security Event Log after successful database ingestion to keep the log clean.

The Watcher Service is designed for **multi-server deployment**: a separate instance runs on each monitored file server (required, because the Windows Security Event Log that contains the acting username is local to each server), and all instances write to one central SQL Server database. Every event is tagged with its originating server, and watcher instances register themselves and report health via heartbeat.

The central audit table is **tamper-evident and audit-capable** using SQL Server 2022 Ledger (append-only ledger table with cryptographic verification) plus a SQL Server Audit specification that logs all access to the audit database itself. This detects tampering by the application, a compromised service account, an external attacker, or accidental modification — reliably and without exception. It does **not** protect against the small number of individuals who hold both database-host and digest-store administrative access in this deployment; that residual trust boundary is a deliberate, documented acceptance (Component 10.11), not a gap in the mechanism.

This is a **production-grade, bullet-proof** specification. It guarantees no silent data loss (a durable on-disk spool plus an idempotency key make the capture pipeline effectively exactly-once, with a replayable dead-letter queue for anything that still fails), it gets the hard correctness details of event capture right (Component 3b — AccessMask decoding, save-storm coalescing, FSW⇄Security-log correlation with collision handling, path normalization, SACL verification, and downtime reconciliation), and it is comprehensive on error handling, observability, security hardening, scale/HA, a smooth accessible UI, and an automated test suite that gates the build.

Because the system processes **usernames and identifiable employee activity, it is built to satisfy the GDPR/DSGVO** — but with a **security-first retention posture**: per-user attribution of who accessed which file is **deliberately retained** as a forensic audit trail, lawful under the controller's legitimate interest / legal obligation (Art. 6(1)(f)/(c)) and **exempt from erasure under Art. 17(3)**. The immutable ledger stores only an opaque pseudonym; the real identity lives in a single governed table and is retained for a **3-year statutory window** (§§ 195/199 BGB), after which — and only if no legal hold applies — it becomes deletion-eligible and is crypto-shredded without breaking the tamper-evident ledger. Identity is contained to that one table (logs, dead-letter payloads, and the spool are pseudonymized, not identity-bearing), raw-identity access is gated to a dedicated **`SecurityAuditor`** scope with every lookup audited, data is minimized (read-auditing off by default, configurable path-PII redaction), and the deliverables include DPIA/ROPA/privacy-notice templates as go-live gates. There is **no works council** at this firm, so § 87 BetrVG co-determination does not apply; transparency (Art. 13 notice) takes its place.

---

## Solution name

`SmbFileAuditMonitor`

## Solution structure

```
SmbFileAuditMonitor/
├── SmbFileAuditMonitor.sln
├── src/
│   ├── SmbFileAuditMonitor.Shared/              # Class library — shared models, DTOs, DB context
│   ├── SmbFileAuditMonitor.ML/                   # Class library — ML.NET models, training, prediction
│   ├── SmbFileAuditMonitor.WatcherService/       # Worker Service — capture/correlation/spool/scrub (Components 3, 3b)
│   └── SmbFileAuditMonitor.WebApp/               # ASP.NET Core — SignalR + REST API + admin UI
│       └── wwwroot/css/theme.css                 # console design tokens + components (see Component 4b)
├── tests/                                        # automated suite — gates the build (Component 13)
│   ├── SmbFileAuditMonitor.Shared.Tests/
│   ├── SmbFileAuditMonitor.ML.Tests/
│   ├── SmbFileAuditMonitor.WatcherService.Tests/ # correlation engine table-tests (priority)
│   ├── SmbFileAuditMonitor.WebApp.Tests/
│   ├── SmbFileAuditMonitor.IntegrationTests/      # Testcontainers SQL 2022: ledger, idempotency, GDPR
│   └── SmbFileAuditMonitor.LoadTests/
├── ios/
│   └── SmbFileAuditMonitor/                      # Swift/SwiftUI iPad app (Xcode project)
│       ├── SmbFileAuditMonitor.xcodeproj
│       ├── Models/
│       ├── Views/
│       ├── ViewModels/
│       ├── Services/
│       └── Info.plist
├── sql/
│   └── init-database.sql
├── docs/
│   ├── deployment-guide.md
│   ├── configuration-guide.md
│   ├── ipad-app-guide.md
│   ├── ml-guide.md
│   ├── design-system.md                          # console theme tokens, components, color semantics
│   ├── security-guide.md                         # ledger, digests, SQL audit, hardening, IR runbook
│   ├── privacy-guide.md                          # GDPR/DSGVO: DPIA + ROPA + privacy-notice templates, DSAR/erasure procedures
│   ├── operations-guide.md                       # runbooks: health, dead-letter replay, reconciliation, alerts, HA/failover
│   └── testing-guide.md                          # test matrix, how to run unit/integration/GDPR/a11y/load, CI gate
├── .github/workflows/ci.yml                      # build + test gate (Component 13.7)
├── README.md
└── appsettings.template.json
```

---

## Target frameworks

- Backend: .NET 8.0 (LTS), C# 12
- Database: **MS SQL Server 2022 running as a Docker container on Ubuntu Server**, on-premises (Ledger is a 2022 feature). This is a **Linux** SQL Server — several Windows-SQL assumptions do not hold; see Component 0.7. **Azure SQL is out of scope.**
- iPad app: Swift 5.9+, SwiftUI, minimum iOS/iPadOS 17.0

---

## Component 0: Deployment environments & environment parity

This system runs **entirely on-premises**: on-prem Active Directory, on-prem SQL Server, on-prem file servers, on-prem digest storage. **There is no cloud dependency** — no Azure Key Vault, no Azure Blob/Confidential Ledger, no Azure Service Bus. Any cloud-flavoured guidance elsewhere in this document is superseded by this component.

### 0.1 The two environments

| | **Development / test** | **Production** |
|---|---|---|
| AD forest/domain | `lab.local` | `ap-architekten.local` |
| NetBIOS domain | `LAB` | `AP-ARCHITEKTEN` (confirm actual NetBIOS name at deploy time) |
| Admin AD group | `FileAuditAdmins` | `FileAuditAdmins` |
| Security scope group | `SecurityAuditors` | `SecurityAuditors` |
| SQL host | local/lab SQL Server 2022 | production SQL Server 2022 |
| Database name | `FileAuditDb` | `FileAuditDb` |
| Digest WORM target | lab write-once share | production write-once share/appliance |
| ASPNETCORE_ENVIRONMENT | `Development` | `Production` |

### 0.2 Parity principle (mandatory)

**The same compiled binaries must run in both environments with no code changes and no recompile.** Everything that differs between `lab.local` and `ap-architekten.local` is **configuration only**, and is confined to a single environment file per tier. Concretely:

- **No domain name, DC hostname, server name, share path, or group SID may be hardcoded** anywhere in source. Compile-time constants for any of these are a defect.
- **Group names are configured without the domain prefix.** Configure `FileAuditAdmins`, not `LAB\FileAuditAdmins`. The application resolves group membership against the **current** domain at runtime (from the authenticated principal's own domain / `Domain.GetCurrentDomain()`), so the identical config string works in both forests. This is the single most important rule for dual-environment parity.
- **LDAP is discovered, not hardcoded.** Bind by **domain name** (`lab.local` / `ap-architekten.local`), not by DC hostname — let DC locator find a live controller. `ldap://dc01.lab.local` is a defect; it pins to one DC and breaks on DC replacement.
- **Usernames are never parsed for a domain.** Accept UPN (`user@lab.local`) and down-level (`LAB\user`) at login; normalise to a SID internally. All identity keys (`DataSubject.SubjectKey` = HMAC of SID) are SID-based, so they're domain-shaped but not domain-parsed.
- **Connection strings use Integrated Security** and differ only in the `Server=` value.

### 0.3 Configuration layering

Standard .NET configuration precedence, lowest to highest:

```
appsettings.json                 ← shared, environment-agnostic, committed to source control
appsettings.Development.json     ← lab.local values         (committed; contains no secrets)
appsettings.Production.json      ← ap-architekten.local values (committed; contains no secrets)
Environment variables            ← per-host overrides
DPAPI / Windows credential store ← ALL secrets (never in any appsettings file)
```

Selection is by the `ASPNETCORE_ENVIRONMENT` variable (web app) / `DOTNET_ENVIRONMENT` (watcher worker service). Set it once per machine at install time; `install-service.ps1` takes it as a parameter.

**Only these keys may differ between the two environment files**: `ActiveDirectory:DomainName`, `ConnectionStrings:DefaultConnection` (server portion), `WatcherSettings:WebAppNotifyUrl`, `LedgerSettings:DigestStorageTarget`, and log/archive paths. Everything else — thresholds, windows, retention, role names, colour tokens — is identical, so behaviour observed in `lab.local` is behaviour you get in `ap-architekten.local`.

### 0.4 On-prem substitutions (replacing cloud services)

| Concern | On-prem implementation |
|---|---|
| **Secrets** | **Windows DPAPI** (machine-scoped) via a custom `IConfigurationProvider`, or Windows Credential Manager. Secrets are written at install time by `install-service.ps1` and never appear in any config file or source. Rotation = rewrite the protected blob + restart. |
| **Ledger digest storage** | **On-prem WORM, written by an external scheduled job.** SQL Server's *automatic* digest upload supports **Azure Storage only** — it cannot target an on-prem path, so `LEDGER_DIGEST_STORAGE_ENDPOINT` is unusable here. The web app's ledger service calls `sys.sp_generate_database_ledger_digest` on a schedule and writes each JSON digest to a WORM share. Custody is ideally independent of the DB/host admins (0.6); **in this deployment it is not** — see Component 10.11. |
| **SignalR backplane** | Single web instance → **no backplane needed** (default). If the web tier is scaled out, use **on-prem Redis**; the Azure Service Bus option is removed. |
| **HA** | A single Docker container is **not** an HA configuration — see 0.7. Durability comes from mounted volumes + backups; the watcher's durable spool absorbs SQL downtime. A true Linux Availability Group is possible but is a separate project. |
| **CI** | Self-hosted/on-prem runner; Testcontainers spins up **the same `mssql/server:2022-latest` image** used in production — genuine engine parity between laptop, CI, and prod. |
| **Data residency** | Everything is on the firm's own infrastructure in-country — the GDPR transfer question (10.7) resolves trivially. |

### 0.5 Development workstation: macOS, **not** domain-joined

Code is authored on a **Mac with network access to the lab.local domain controller, but not joined to the domain**. This is workable, but it is not a symmetric dev environment — a large part of this system is Windows-only by nature, and pretending otherwise produces code that compiles on the Mac and fails on a file server.

**The hard constraint: the Watcher Service cannot run on macOS.** Its entire job is reading the Windows Security Event Log and inspecting NTFS SACLs. There is no macOS equivalent and no shim. The Mac can *edit, compile, and unit-test* the watcher; it can never *run* it meaningfully. Any dev loop that assumes otherwise is broken.

#### What runs where

| Component | macOS workstation | Windows host in `lab.local` |
|---|---|---|
| `Shared` library | ✅ build + test | ✅ |
| `ML` library | ✅ build + test | ✅ |
| **Component 3b engine** (correlation, coalescing, path, dedup) | ✅ build + **full unit tests** (fakes injected) | ✅ |
| `WatcherService` host (Event Log, SACL, share resolution) | ⚠️ compiles only — **cannot run** | ✅ **only here** |
| `WebApp` | ✅ runs (JWT/LDAPS auth path only) | ✅ full (adds Negotiate) |
| Integration tests (Testcontainers SQL 2022) | ✅ via Rosetta (see below) | ✅ |
| Event-log / SACL / NTFS integration tests | ❌ | ✅ **only here** |
| Playwright E2E + axe a11y | ✅ | ✅ |
| **iPad app (Xcode)** | ✅ **only here** | ❌ |

The Mac is *required* for the iPad app, so this is a two-machine workflow by necessity, not just by preference: **Mac for authoring + iOS + engine unit tests; a Windows VM or lab file server in `lab.local` for anything touching Windows security APIs.**

#### Windows-only APIs — all must sit behind an interface

Every Windows-only dependency is injected, so the engine's logic is testable on the Mac and only the thin adapter is Windows-bound. This is not optional: it is what makes the correctness core (Component 3b) developable on this workstation at all.

| Windows-only API | Interface | macOS dev implementation |
|---|---|---|
| `System.Diagnostics.Eventing.Reader` (`EventLogWatcher`, IDs 4663/4660/4656) | `IEventLogReader` | `FakeEventLogReader` replaying recorded/synthetic event fixtures |
| `System.Security.AccessControl` SACL inspection | `ISaclVerifier` | `AlwaysConfiguredSaclVerifier` (dev) — must be exercised for real in lab |
| `System.Security.Cryptography.ProtectedData` (DPAPI) | `ISecretStore` | `UserSecretsStore` (`dotnet user-secrets`) |
| `NetShareGetInfo` P/Invoke (UNC→local resolution) | `IShareResolver` | `StaticMapShareResolver` from config |
| `Microsoft.AspNetCore.Authentication.Negotiate` | registered conditionally | not registered on macOS; JWT/LDAPS only |
| `System.DirectoryServices.AccountManagement` | `IIdentityResolver` | **do not use** — not cross-platform. Use `System.DirectoryServices.Protocols`, which **is** |

Guard platform code with `OperatingSystem.IsWindows()` and annotate adapters `[SupportedOSPlatform("windows")]` so the analyzer catches leakage at compile time. Target frameworks: `Shared`, `ML`, and all engine test projects target **`net8.0`** (cross-platform); only `WatcherService` and its Windows adapters target **`net8.0-windows`**. If a `net8.0` project won't build on the Mac, a Windows API has leaked into shared code — treat it as a defect, not an inconvenience.

**`FileSystemWatcher` behaves differently on macOS** (FSEvents) than on Windows (`ReadDirectoryChangesW`): different coalescing, different rename semantics, no `ERROR_NOTIFY_ENUM_DIR` overflow signal. Therefore **Component 3b unit tests must never drive the real `FileSystemWatcher`** — they inject synthetic event sequences through `IEventCoalescer`/`ICorrelator`. This keeps tests deterministic and identical on both platforms, and it is why the table-driven design in Component 13.2 matters here.

#### Authenticating from a non-joined Mac

There is no machine account and no Kerberos ticket by default, so Windows Negotiate/SSO is unavailable. **The iPad's JWT-over-LDAP path doubles as the Mac developer's auth path** — no extra mechanism is introduced:

- **LDAP must be LDAPS (636) or StartTLS.** A simple bind over plain 389 sends the bind password in cleartext across the network; from an unjoined host there is no Kerberos wrapping to save you. The lab DC needs a certificate for this. Treat plain-389 simple bind as prohibited, in dev as well as prod.
- Bind credentials on the Mac come from `dotnet user-secrets`, never from a file in the repo.
- Optional: `krb5.conf` + `kinit` gives real Kerberos from the Mac (and enables Integrated Security to SQL). More faithful to production, more setup. Document as the advanced path.

#### SQL Server access from the Mac

Integrated Security requires Kerberos, which an unjoined Mac lacks unless `kinit` is configured. Two options:

1. **SQL login, dev only** (simplest). A dedicated login mapped to `role_webapp`, password in `dotnet user-secrets`. **This is a real divergence from production**, which uses Integrated Security exclusively — so the auth path is the one thing the Mac does *not* rehearse faithfully. Accept it knowingly and verify Integrated Security on the Windows lab host before promotion.
2. **`kinit` + Integrated Security** (faithful). Configure `krb5.conf` for `LAB.LOCAL`, obtain a ticket, and use the production-shaped connection string.

Local **Testcontainers** integration tests: the `mssql/server:2022-latest` image is **amd64-only** — there is no ARM64 SQL Server build, and the ARM-native Azure SQL Edge alternative was retired in September 2025. On Apple Silicon it runs under **Rosetta 2** emulation, which is acceptable for development. Enable *Use Rosetta for x86/amd64 emulation* in Docker Desktop and pin `--platform=linux/amd64`. Expect slower container startup; raise Testcontainers' readiness timeout accordingly.

#### The `LocalDev` workstation profile

`appsettings.LocalDev.json` (selected by `ASPNETCORE_ENVIRONMENT=LocalDev`) is a **workstation profile, not a third deployment environment**. It exists solely to accommodate what an unjoined Mac cannot do, and it is the **only** place divergence from the Dev/Prod parity model is tolerated. It differs *only* in: auth mode (no Negotiate), secret store (user-secrets, not DPAPI), and SQL auth mode. It must never carry different correlation windows, retention values, or role names — divergence there would silently invalidate the lab-as-rehearsal guarantee.

**`LocalDev` is not a sign-off environment.** Green tests on the Mac mean the logic is right; they say nothing about SACL configuration, Event Log correlation, Negotiate auth, or DPAPI. **Promotion to `ap-architekten.local` requires a passing run on a Windows host in `lab.local` first** — that is the real gate, and the Mac is upstream of it.

---

### 0.6 SQL Server platform portability (Linux container in dev → Windows native in prod)

The two environments run SQL Server on **different operating systems**:

| | Development (`lab.local`) | Production (`ap-architekten.local`) |
|---|---|---|
| Host | **Docker container on Ubuntu Server** | **Native install on Windows Server** |
| Engine | SQL Server 2022 (Linux) | SQL Server 2022 (Windows) |
| SQL auth to DB | SQL login | **Integrated Security** (trivial on Windows) |
| Audit target | `TO FILE` on a mounted volume | `TO FILE` on a local path |

The **database engine is the same on both**, so Ledger, TDE, partitioning, roles, T-SQL, and EF Core behave identically. What differs is everything *around* the engine: filesystem paths, authentication, and OS-integration features. Seamlessness is achieved by **refusing to depend on any of them**.

#### 0.6.1 The portability contract (eight rules)

These are binding design rules, not suggestions. Violating any one of them reintroduces a dev/prod divergence that will not surface until deployment.

1. **SQL never touches the filesystem for application purposes.** No `xp_cmdshell`, no OLE automation, no `BULK INSERT` from UNC, no writing digests/exports/archives from T-SQL. All file I/O is done by the **.NET application**, which runs on Windows in both environments. This single rule eliminates most of the platform surface — Linux SQL has no UNC/SMB semantics, and depending on them would hard-block the container.
2. **All scheduled work is application-driven, never SQL Agent.** Digest generation, retention expiry, and score purge run from the web app's hosted services. SQL Agent exists on both platforms but is disabled by default in the container and configured differently — depending on it creates divergence for no benefit.
3. **Server audit is `TO FILE` on both.** Windows *could* use `TO SECURITY_LOG`; Linux **cannot**. Using `TO FILE` everywhere gives one code path; only the directory differs, and the script derives it (rule 5).
4. **Collation is set explicitly and identically** (`Latin1_General_CI_AS`) on both. Platform defaults are not guaranteed to match, and **`EventKey` uniqueness and canonical-path dedup depend on collation** — a case-sensitive collation would treat `\\FS01\Finance\a.xlsx` and `\\fs01\finance\a.xlsx` as distinct and silently break deduplication. This is the highest-consequence, lowest-visibility divergence available; set it at database creation.
5. **`init-database.sql` detects the platform and adapts.** `SELECT SERVERPROPERTY('HostPlatform')` returns `Linux` or `Windows`. The script uses it to choose the audit directory (`/var/opt/mssql/audit/` vs `C:\SQLAudit\`). **One script, both platforms, no manual edit** — an edited-per-environment script is exactly the drift this design exists to prevent.
6. **Connect by `host,port`, never by named instance.** Linux has no named instances. Standardising on `Server=host,1433` works identically on Windows and keeps the connection string shape constant.
7. **Authentication differs only inside the connection string.** Dev uses a SQL login; production uses `Integrated Security=true`. `Microsoft.Data.SqlClient` handles both with **zero code difference** — auth mode is a config concern, and the connection string is already an environment-specific key. No `#if`, no branch.
8. **Match the container's edition to production's.** Set `MSSQL_PID` in the container to the production edition. The default Developer edition has **Enterprise-equivalent features**; if production runs Standard, you can build against a feature that will not deploy, and discover it at go-live. Confirm Ledger availability for the production edition before procurement — the entire tamper-evidence design depends on it.

#### 0.6.2 What this buys

With the contract held, the application layer is genuinely identical: same DDL script, same EF Core code, same roles, same queries, same scheduled jobs, same digest mechanism. **The only environment-specific SQL values are the server address and the auth mode**, both already isolated in `appsettings.{Environment}.json`.

A useful consequence: since automatic ledger digest upload is **Azure-only** and therefore unavailable in *both* environments, both use the same external, app-driven digest mechanism (0.6.3). The platform split costs nothing here.

#### 0.6.3 Ledger digests — identical mechanism on both platforms

**SQL Server's automatic digest upload supports Azure Storage accounts only.** There is no on-prem target, so `LEDGER_DIGEST_STORAGE_ENDPOINT` is unusable in this deployment regardless of platform. Instead, on both:

- The **web app's ledger service** calls `sys.sp_generate_database_ledger_digest` on a schedule (default **every 30 minutes**) and writes the timestamped JSON to the WORM share over SMB. The web app runs on Windows in both environments, so this is one code path.
- **Verification** passes the collected digests as a JSON array to `sys.sp_verify_database_ledger`; results are recorded in `LedgerVerificationRecords`.
- **Residual window**: tampering between two digests is undetectable. The 30-minute default is a security parameter and must be documented in the DPIA.

#### 0.6.4 Dev-only container concerns (do not leak into production thinking)

These apply to the lab container and have **no production analogue** — but they do affect whether lab results mean anything:

- **Volumes.** `/var/opt/mssql` and the audit directory must be **named volumes**, or a `docker rm` destroys the lab's audit trail. Pin an explicit image tag, never `:latest`, so the engine version can't shift under a running test.
- **`docker` group membership is effectively root** — `docker exec`, volume access, and image replacement all give direct access to the data files. In the lab this is merely untidy; treat it as a rehearsal for the production rule that **DBA-equivalent access must be named, reviewed, and logged**.
- **Certificates.** The lab may use `TrustServerCertificate=true`; **production must not** — it requires a real certificate, and that difference must be tested before go-live rather than discovered at it.

#### 0.6.5 Production-only concerns

- **Integrated Security works natively** on Windows SQL — no keytab, no `adutil`, no domain-joining a Linux host. The complexity that AD auth would impose on a container simply does not arise, which is a good reason to keep production on Windows.
- Service accounts for the watcher and web app map to `role_watcher` / `role_webapp` as AD logins; **no password exists anywhere**. Never connect as `sa`.
- **A single SQL host is not HA.** Availability is absorbed by the **watcher's durable spool** (Component 3b.8) — events queue on each file server and drain when SQL returns. If true HA is needed later, an Availability Group changes only the connection string.

#### 0.6.6 Testing implication

Testcontainers uses the **Linux** image, so integration tests validate the *engine*, which is what they should validate — Ledger append-only enforcement, verification-on-tamper, idempotency, and constraint behaviour are all engine-level and platform-identical.

They do **not** validate the Windows-platform surface: Integrated Security, the production audit path, or certificate enforcement. **Those must be verified once on the production-shaped host before go-live.** Add this to the promotion checklist (0.7) — a green Testcontainers run is necessary but not sufficient.

---

### 0.7 Testing in lab.local, deploying to ap-architekten.local

The lab is a **structural mirror**, not a copy of production data:
- Create the same AD groups (`FileAuditAdmins`, `SecurityAuditors`) and at least two test users, one in each group, so scoped-authorization behaviour is exercised.
- Create at least two monitored shares with **different scope names** so per-share scoping is genuinely tested (a single-share lab silently passes broken scoping).
- Apply the **same NTFS SACL and audit-policy configuration** as production (see the GPO guide) — a lab without SACLs produces `NoSubject` attribution for everything and gives false confidence in the correlation engine.
- Use **synthetic events only**. Never restore production audit data into `lab.local`: it contains retained employee attribution, and the lab is outside the DPIA's scope and access controls.
- **Promotion procedure**: publish once → deploy the *same* artifacts to production → set `ASPNETCORE_ENVIRONMENT=Production` → write production secrets via DPAPI → run the **same** `init-database.sql` against the production SQL Server (it self-adapts to Windows via `SERVERPROPERTY('HostPlatform')`). No rebuild, no code edit, no config edit beyond the environment file already committed.
- **Platform-surface checks that the Linux lab CANNOT cover** — verify these on the Windows SQL host before go-live, because no amount of green lab testing exercises them:
  - `Integrated Security=true` actually connects, and `role_watcher`/`role_webapp` map to the right AD service accounts
  - TLS with a **real certificate** (`TrustServerCertificate=false`) — the lab's `true` hides certificate problems entirely
  - The audit directory exists, is writable, and is **not** on the same volume as the ledger digest WORM store
  - Collation on the production database is `Latin1_General_CI_AS`, matching the lab — otherwise `EventKey` dedup diverges
  - The production **edition** supports Ledger

---

## Component 1: Shared library (`SmbFileAuditMonitor.Shared`)

### Models

```csharp
// ============================================================
// CORE IMMUTABLE AUDIT FACT — stored in an APPEND-ONLY LEDGER table.
// INSERT only. Never updated, never deleted (see retention notes).
// ML scores live in a SEPARATE table so this record stays immutable.
//
// GDPR/DSGVO: this table holds NO raw personal identifier. The acting
// user is referenced only by SubjectId — an opaque pseudonym. The real
// DOMAIN\user lives in the separate, erasable DataSubject table, so a
// person can be erased (crypto-shredded) without mutating the ledger.
// File paths are sanitized of personal data before insert (see Component 3b).
// ============================================================
public class FileAuditEvent
{
    public long Id { get; set; }                    // bigint identity PK
    public string FilePath { get; set; }            // sanitized path, max 1000 chars
    public string Action { get; set; }              // "Create" | "Update" | "Delete" | "Rename" | "PermissionChange" | "Move"
    public long SubjectId { get; set; }             // FK to DataSubject (pseudonym — NOT the raw username)
    public DataSubject Subject { get; set; }
    public DateTime Timestamp { get; set; }         // UTC
    public string? OldFilePath { get; set; }        // populated for Rename/Move (sanitized)
    public string MachineName { get; set; }         // originating file server hostname (required)
    public int MonitoredShareId { get; set; }       // FK to MonitoredShare
    public MonitoredShare MonitoredShare { get; set; }
    public int MonitoredServerId { get; set; }      // FK to MonitoredServer (which watcher produced this)
    public MonitoredServer MonitoredServer { get; set; }
    public string AttributionState { get; set; }    // "Matched"|"NoSubject"|"NoFsEvent"|"Ambiguous"|"Reconciled" (Component 3b)
    public double CorrelationConfidence { get; set; } // 0–1, how the row was derived (Component 3b)
    public string EventKey { get; set; }             // deterministic dedup/idempotency key (Component 3b.9) — unique
    public string? ClientIpAddress { get; set; }     // optional enrichment from a correlated Audit File Share event (5145); null if not available or accessed locally on the file server

    // NOTE: No ML fields here. ML enrichment is in FileAuditEventScore
    // because append-only ledger tables do not permit UPDATE.
    public FileAuditEventScore? Score { get; set; }  // 1:1 navigation, nullable until scored
}

// ============================================================
// DATA SUBJECT (GDPR) — the ONLY place a raw username is stored.
// One row per distinct acting user. SECURITY-FIRST RETENTION: identity is
// DELIBERATELY retained for the 3-year statutory window (BGB ss 195/199) as a
// forensic audit trail; erasure requests are exempt for the audit scope under
// Art. 17(3). Crypto-shred (null UserName/DisplayName/Sid, set ErasedAt) happens
// ONLY after the retention-expiry job marks a subject deletion-eligible (window
// elapsed, no legal hold, no open request). The pseudonym (Id) stays in the
// ledger and stops resolving to a person. Regular (mutable) table. See spec 10.4/10.5.
// ============================================================
public class DataSubject
{
    public long Id { get; set; }                    // bigint identity PK — the pseudonym used in the ledger
    public string SubjectKey { get; set; }          // stable opaque token (e.g. HMAC of SID), unique, used for lookup
    public string? UserName { get; set; }           // DOMAIN\sAMAccountName — retained for 3y; NULLED only on post-expiry shred
    public string? DisplayName { get; set; }        // friendly name — NULLED only on post-expiry shred
    public string? Sid { get; set; }                // AD SID (stable across renames) — NULLED only on post-expiry shred
    public DateTime FirstSeen { get; set; }         // UTC
    public DateTime LastSeen { get; set; }          // UTC
    public bool LegalHold { get; set; }             // if true, subject can never become deletion-eligible (active investigation/legal claim)
    public DateTime? ErasureRequestedAt { get; set; }
    public DateTime? ErasedAt { get; set; }         // when crypto-shredded post-expiry; non-null => identity removed
}

// ============================================================
// MUTABLE ML ENRICHMENT — separate table, regular or updatable-ledger.
// Written AFTER the event row is inserted. Keeps the audit fact pristine.
// ============================================================
public class FileAuditEventScore
{
    public long FileAuditEventId { get; set; }      // PK + FK to FileAuditEvent.Id (1:1)
    public FileAuditEvent FileAuditEvent { get; set; }
    public double? AnomalyScore { get; set; }       // 0.0–1.0, null if not yet scored
    public string? RiskLevel { get; set; }          // "Low" | "Medium" | "High" | "Critical" | null
    public bool? IsSuspicious { get; set; }         // ML binary classification result
    public DateTime? ScoredAt { get; set; }         // UTC, when ML scoring completed
    public string? ModelVersion { get; set; }       // which model version produced the score
}

// ============================================================
// MONITORED FILE SERVER — one row per watcher instance / file server.
// Enables multi-server deployment, health tracking, and per-server scoping.
// ============================================================
public class MonitoredServer
{
    public int Id { get; set; }                     // int identity PK
    public string MachineName { get; set; }         // hostname, unique (e.g. "FILESRV01")
    public string InstanceId { get; set; }          // GUID generated per watcher install, unique
    public string DisplayName { get; set; }         // friendly name for UI
    public bool IsEnabled { get; set; }             // admin can disable a whole server
    public DateTime RegisteredAt { get; set; }      // UTC, first registration
    public DateTime? LastHeartbeatAt { get; set; }  // UTC, updated every heartbeat interval
    public string? WatcherVersion { get; set; }     // assembly version of the watcher service
    public string? IpAddress { get; set; }          // last reported IP, informational
    public DateTime? LastScrubAt { get; set; }      // UTC, last event-log scrub on this server
    public bool EnableFileShareAuditing { get; set; } // admin opt-in; "flagged" for the optional 5140/5145 client-IP enrichment (3b.4 step 7). Default false — most servers don't need this.
    // Health is derived: Online if LastHeartbeatAt within 2× heartbeat interval, else Offline.
}

public class MonitoredShare
{
    public int Id { get; set; }                     // int identity PK
    public int MonitoredServerId { get; set; }      // FK — which server hosts this share
    public MonitoredServer MonitoredServer { get; set; }
    public string UncPath { get; set; }             // \\server\share (or local path on that server)
    public string DisplayName { get; set; }         // friendly name for UI
    public bool IsEnabled { get; set; }             // soft enable/disable without deleting
    public bool IncludeSubdirectories { get; set; } // default true
    public string FileFilter { get; set; }          // default "*.*"
    public DateTime CreatedAt { get; set; }         // UTC
    public DateTime? LastEventAt { get; set; }      // UTC, updated on each event received
    public string? ExcludePatterns { get; set; }    // JSON array: ["~$*","*.tmp"]
}

public class EventLogScrubRecord
{
    public long Id { get; set; }
    public int MonitoredServerId { get; set; }       // FK — which server was scrubbed
    public DateTime ScrubTimestamp { get; set; }     // UTC
    public int EventsProcessed { get; set; }        // how many log entries examined
    public int EventsScrubbed { get; set; }          // how many removed
    public string TriggerType { get; set; }          // "Scheduled" | "OnDemand"
    public int DurationMs { get; set; }
}

public class MlModelMetadata
{
    public int Id { get; set; }
    public string ModelName { get; set; }            // "AnomalyDetection" | "RiskClassification"
    public DateTime TrainedAt { get; set; }
    public int TrainingEventCount { get; set; }
    public double Accuracy { get; set; }             // last evaluation metric
    public string ModelFilePath { get; set; }        // path to .zip model file
    public bool IsActive { get; set; }
}

// ============================================================
// LEDGER VERIFICATION AUDIT — records each tamper-check run and result.
// ============================================================
public class LedgerVerificationRecord
{
    public long Id { get; set; }
    public DateTime VerifiedAt { get; set; }         // UTC
    public bool Succeeded { get; set; }              // true = ledger intact, false = TAMPER DETECTED
    public string TriggerType { get; set; }          // "Scheduled" | "OnDemand"
    public string? DigestSource { get; set; }        // where the trusted digest came from
    public string? FailureDetail { get; set; }       // populated on verification failure
    public int DurationMs { get; set; }
}

// ============================================================
// DEAD-LETTER — events that could not be written/correlated after retries.
// Nothing is ever dropped silently; failures land here for inspection/replay.
// ============================================================
public class DeadLetterEvent
{
    public long Id { get; set; }
    public DateTime CapturedAt { get; set; }         // UTC
    public int MonitoredServerId { get; set; }
    public string RawPayloadJson { get; set; }       // captured event as JSON — PSEUDONYMIZED before insert (SubjectId, never raw username/SID); see 10.9
    public string FailureReason { get; set; }        // exception/category
    public int AttemptCount { get; set; }
    public string Status { get; set; }               // "Pending" | "Replayed" | "Discarded"
    public DateTime? ResolvedAt { get; set; }
}

// ============================================================
// RECONCILIATION SCAN — periodic share enumeration to catch dropped
// FileSystemWatcher events and downtime gaps (see Component 3b).
// ============================================================
public class ReconciliationScanRecord
{
    public long Id { get; set; }
    public int MonitoredServerId { get; set; }
    public int MonitoredShareId { get; set; }
    public DateTime StartedAt { get; set; }
    public DateTime? CompletedAt { get; set; }
    public string ScanType { get; set; }             // "Startup" | "Scheduled" | "GapFill"
    public int FilesScanned { get; set; }
    public int DiscrepanciesFound { get; set; }      // events synthesized to fill gaps
    public string Status { get; set; }               // "Running" | "Completed" | "Failed"
    public string? Error { get; set; }
}

// ============================================================
// AUDIT-CONFIG HEALTH — result of verifying NTFS SACL / audit policy
// on each monitored share so misconfiguration is visible, not silent.
// ============================================================
public class AuditConfigCheckRecord
{
    public long Id { get; set; }
    public int MonitoredShareId { get; set; }
    public DateTime CheckedAt { get; set; }
    public bool AuditPolicyOk { get; set; }          // "Audit object access" enabled
    public bool SaclPresent { get; set; }            // share root + sampled subfolders have SACLs
    public bool Reachable { get; set; }
    public bool? FileShareAuditPolicyOk { get; set; } // NULL = not applicable (hosting server isn't flagged via EnableFileShareAuditing); true/false = checked because it IS flagged
    public string? Detail { get; set; }              // what's missing, if anything
}

// ============================================================
// GDPR — data subject access requests (DSAR) and erasure requests.
// Every privacy action is itself auditable.
// ============================================================
public class DataSubjectRequest
{
    public long Id { get; set; }
    public string RequestType { get; set; }          // "Access" | "Erasure" | "Rectification" | "Restriction" | "Objection"
    public long? SubjectId { get; set; }             // resolved DataSubject (nullable until matched)
    public string RequestedFor { get; set; }         // username/identifier as supplied
    public string RequestedByAdmin { get; set; }     // who logged the request
    public DateTime RequestedAt { get; set; }
    public string Status { get; set; }               // "Open" | "InProgress" | "Fulfilled" | "Rejected"
    public string? RejectionReason { get; set; }     // e.g. legal hold / legal obligation exemption
    public DateTime? FulfilledAt { get; set; }
    public string? ArtifactPath { get; set; }        // export package location for Access requests
    public DateTime DueAt { get; set; }              // RequestedAt + statutory window (default 30 days)
}

// ============================================================
// RETENTION POLICY — configurable, enforced storage-limitation rules.
// ============================================================
public class RetentionPolicy
{
    public int Id { get; set; }
    public string Name { get; set; }
    public int RetentionDays { get; set; }           // after this, events are archived + subject mapping eligible for shredding
    public bool ArchiveBeforePurge { get; set; }
    public bool Enabled { get; set; }
    public string? LegalBasis { get; set; }          // documented basis for the retention period
    public DateTime UpdatedAt { get; set; }
    public string UpdatedByAdmin { get; set; }
}
```

Notes:
- Do NOT track Read actions by default — read auditing on NTFS is extremely noisy. Make it an opt-in config flag `EnableReadAuditing` (default `false`) per share.
- `Action` should be a string column, not an enum, for forward-compatibility. Values include `PermissionChange` (NTFS ACL change, event 4670) and `Move` (file moved between monitored shares).
- `MonitoredShare` is the central entity for multi-share support. All CRUD on shares goes through the REST API. Every share belongs to exactly one `MonitoredServer`.
- `MonitoredServer` represents a single watcher instance running on a single file server. A watcher only monitors shares whose `MonitoredServerId` matches its own registered identity.
- **Critical design rule for tamper-evidence**: `FileAuditEvent` is an append-only ledger table (INSERT only). ML scoring therefore cannot write back to it. All ML outputs go into the separate `FileAuditEventScore` table, joined 1:1 on `FileAuditEventId`. Queries that need both fact + score use a LEFT JOIN. Never add mutable columns to `FileAuditEvent`.
- **GDPR cornerstone**: the ledger never stores a raw username. `FileAuditEvent.SubjectId` is a pseudonym pointing at `DataSubject`, which is the single erasable home of the real identity. This is what makes the system simultaneously tamper-evident AND compliant with the right to erasure (Component 10).
- `EventKey` is a deterministic hash over the canonical event fields (Component 3b.9); a UNIQUE constraint on it makes inserts idempotent so retries and reconciliation never create duplicates.

### DTOs

```csharp
public class FileAuditEventDto
{
    public long Id { get; set; }
    public string FilePath { get; set; }
    public string Action { get; set; }
    public string UserName { get; set; }            // resolved from DataSubject at query time (access-audited); "[erased]" if the subject was crypto-shredded, "UNKNOWN" if unattributed
    public DateTime Timestamp { get; set; }
    public string? OldFilePath { get; set; }
    public string ShareName { get; set; }           // from MonitoredShare.DisplayName
    public int ServerId { get; set; }               // MonitoredServer.Id
    public string ServerName { get; set; }          // from MonitoredServer.DisplayName
    public double? AnomalyScore { get; set; }       // from FileAuditEventScore (LEFT JOIN)
    public string? RiskLevel { get; set; }
    public bool? IsSuspicious { get; set; }
    public string? ClientIpAddress { get; set; }    // from Audit File Share enrichment (Component 3b.4); null if unavailable
}

public class AuditFilterDto
{
    public string? UserName { get; set; }
    public string? Action { get; set; }
    public string? FilePathContains { get; set; }
    public int? ShareId { get; set; }
    public int? ServerId { get; set; }              // filter by originating server
    public DateTime? From { get; set; }
    public DateTime? To { get; set; }
    public string? RiskLevel { get; set; }
    public bool? SuspiciousOnly { get; set; }
    public int Page { get; set; } = 1;
    public int PageSize { get; set; } = 50;
}

public class MonitoredServerDto
{
    public int Id { get; set; }
    public string MachineName { get; set; }
    public string DisplayName { get; set; }
    public bool IsEnabled { get; set; }
    public string HealthStatus { get; set; }        // "Online" | "Offline" | "Disabled"
    public DateTime RegisteredAt { get; set; }
    public DateTime? LastHeartbeatAt { get; set; }
    public string? WatcherVersion { get; set; }
    public string? IpAddress { get; set; }
    public DateTime? LastScrubAt { get; set; }
    public int ShareCount { get; set; }             // shares assigned to this server
    public int EnabledShareCount { get; set; }
    public long EventsToday { get; set; }           // events from this server today
    public bool EnableFileShareAuditing { get; set; } // whether this server is flagged for the optional client-IP enrichment
}

public class UpdateServerDto
{
    public string? DisplayName { get; set; }
    public bool? IsEnabled { get; set; }
}

public class ServerHeartbeatDto                     // posted by watcher → backend
{
    public string MachineName { get; set; }
    public string InstanceId { get; set; }
    public string WatcherVersion { get; set; }
    public string IpAddress { get; set; }
    public int ActiveWatcherCount { get; set; }     // FileSystemWatchers currently running
    public DateTime? LastScrubAt { get; set; }
}

public class LedgerVerificationDto
{
    public bool Succeeded { get; set; }
    public DateTime VerifiedAt { get; set; }
    public string? FailureDetail { get; set; }
    public string? DigestSource { get; set; }
    public int DurationMs { get; set; }
}

public class MonitoredShareDto
{
    public int Id { get; set; }
    public int ServerId { get; set; }               // owning server
    public string ServerName { get; set; }
    public string UncPath { get; set; }
    public string DisplayName { get; set; }
    public bool IsEnabled { get; set; }
    public bool IncludeSubdirectories { get; set; }
    public string FileFilter { get; set; }
    public DateTime CreatedAt { get; set; }
    public DateTime? LastEventAt { get; set; }
    public long TotalEvents { get; set; }           // computed from count
    public string? ExcludePatterns { get; set; }
}

public class CreateShareDto
{
    public int ServerId { get; set; }               // REQUIRED — which server hosts this share
    public string UncPath { get; set; }
    public string DisplayName { get; set; }
    public bool IncludeSubdirectories { get; set; } = true;
    public string FileFilter { get; set; } = "*.*";
    public string? ExcludePatterns { get; set; }
}

public class UpdateShareDto
{
    public string? DisplayName { get; set; }
    public bool? IsEnabled { get; set; }
    public bool? IncludeSubdirectories { get; set; }
    public string? FileFilter { get; set; }
    public string? ExcludePatterns { get; set; }
}

public class ScrubStatusDto
{
    public DateTime? LastScrubAt { get; set; }
    public int LastEventsScrubbed { get; set; }
    public int ScrubIntervalMinutes { get; set; }
    public bool IsScrubRunning { get; set; }
}

public class MlInsightDto
{
    public int SuspiciousEventsToday { get; set; }
    public int HighRiskEventsToday { get; set; }
    public List<string> TopAnomalousUsers { get; set; }
    public List<string> TopAnomalousFiles { get; set; }
    public string? ActiveModelVersion { get; set; }
    public DateTime? ModelLastTrained { get; set; }
}

// --- DTOs for ML Intelligence Summary page and Swift Charts ---

public class MlSummaryDto
{
    public OverviewCounters Counters { get; set; }
    public List<HourlyEventVolumeDto> EventVolumeTimeline { get; set; }       // last 24h, per hour
    public List<RiskDistributionDto> RiskDistribution { get; set; }            // per risk level
    public List<ActionBreakdownDto> ActionBreakdown { get; set; }              // per action type
    public List<UserRiskProfileDto> TopRiskyUsers { get; set; }                // top 10
    public List<ShareActivityDto> ShareActivity { get; set; }                  // per share
    public List<AnomalyTimelineDto> AnomalyTimeline { get; set; }             // anomaly scores over time
    public List<FileTypeRiskDto> FileTypeRisk { get; set; }                    // risk by file extension
    public List<HourOfDayHeatmapDto> HourOfDayHeatmap { get; set; }           // 7 days × 24 hours
    public ModelHealthDto ModelHealth { get; set; }
}

public class OverviewCounters
{
    public int TotalEventsToday { get; set; }
    public int TotalEventsThisWeek { get; set; }
    public int SuspiciousToday { get; set; }
    public int CriticalToday { get; set; }
    public int HighRiskToday { get; set; }
    public int UniqueUsersToday { get; set; }
    public int ActiveShareCount { get; set; }
    public double AverageAnomalyScore { get; set; }
    public int EventsScrubbed24h { get; set; }
    public double PercentChangeFromYesterday { get; set; }         // +/- % event volume vs yesterday
}

public class HourlyEventVolumeDto
{
    public DateTime Hour { get; set; }                              // UTC, truncated to hour
    public int TotalEvents { get; set; }
    public int SuspiciousEvents { get; set; }
    public int? ForecastedEvents { get; set; }                     // ML forecast (null if no model)
    public double? AverageAnomalyScore { get; set; }
}

public class RiskDistributionDto
{
    public string RiskLevel { get; set; }                          // "Low"|"Medium"|"High"|"Critical"
    public int Count { get; set; }
    public double Percentage { get; set; }
}

public class ActionBreakdownDto
{
    public string Action { get; set; }                             // "Create"|"Update"|"Delete"|"Rename"
    public int Count { get; set; }
    public int SuspiciousCount { get; set; }
}

public class UserRiskProfileDto
{
    public string UserName { get; set; }
    public int TotalEvents { get; set; }
    public int SuspiciousEvents { get; set; }
    public double AverageAnomalyScore { get; set; }
    public double DeviationFromBaseline { get; set; }              // % above normal activity
    public string HighestRiskLevel { get; set; }
    public DateTime LastActivity { get; set; }
    public List<string> UnusualShares { get; set; }                // shares outside normal pattern
}

public class ShareActivityDto
{
    public int ShareId { get; set; }
    public string ShareName { get; set; }
    public int EventsToday { get; set; }
    public int SuspiciousToday { get; set; }
    public double AverageAnomalyScore { get; set; }
    public string TopUser { get; set; }                            // most active user on this share today
}

public class AnomalyTimelineDto
{
    public DateTime Timestamp { get; set; }                        // 15-minute buckets
    public double AverageScore { get; set; }
    public double MaxScore { get; set; }
    public int EventCount { get; set; }
    public double Threshold { get; set; }                          // configured anomaly threshold
}

public class FileTypeRiskDto
{
    public string Extension { get; set; }                          // ".docx", ".sql", ".bak", etc.
    public int TotalEvents { get; set; }
    public int HighRiskEvents { get; set; }
    public double AverageRiskScore { get; set; }
}

public class HourOfDayHeatmapDto
{
    public int DayOfWeek { get; set; }                             // 0=Sunday .. 6=Saturday
    public int Hour { get; set; }                                  // 0–23
    public int EventCount { get; set; }
    public double AverageAnomalyScore { get; set; }
}

public class ModelHealthDto
{
    public string AnomalyModelStatus { get; set; }                 // "Active"|"Training"|"Stale"|"NoModel"
    public DateTime? AnomalyModelTrainedAt { get; set; }
    public double? AnomalyModelAccuracy { get; set; }
    public int? AnomalyModelTrainingEvents { get; set; }
    public string RiskModelStatus { get; set; }
    public DateTime? RiskModelTrainedAt { get; set; }
    public double? RiskModelAccuracy { get; set; }
    public int? RiskModelTrainingEvents { get; set; }
    public DateTime? NextScheduledRetrain { get; set; }
}
```

### DbContext

```csharp
public class AuditDbContext : DbContext
{
    public DbSet<FileAuditEvent> FileAuditEvents { get; set; }
    public DbSet<FileAuditEventScore> FileAuditEventScores { get; set; }
    public DbSet<MonitoredServer> MonitoredServers { get; set; }
    public DbSet<MonitoredShare> MonitoredShares { get; set; }
    public DbSet<EventLogScrubRecord> EventLogScrubRecords { get; set; }
    public DbSet<MlModelMetadata> MlModelMetadata { get; set; }
    public DbSet<LedgerVerificationRecord> LedgerVerificationRecords { get; set; }

    // Configure in OnModelCreating:
    //
    // FileAuditEvents  — APPEND-ONLY LEDGER TABLE (see ToLedger config note below):
    //   - FilePath: nvarchar(1000), required
    //   - Action: nvarchar(20), required
    //   - UserName: nvarchar(256), required
    //   - Timestamp: datetime2(3), required
    //   - OldFilePath: nvarchar(1000), nullable
    //   - MachineName: nvarchar(256), required
    //   - MonitoredShareId: int, required, FK
    //   - MonitoredServerId: int, required, FK
    //   NO ML columns on this table — they live in FileAuditEventScores.
    //   Indexes:
    //     IX_Timestamp (Timestamp DESC)
    //     IX_UserName_Timestamp (UserName, Timestamp DESC)
    //     IX_Action_Timestamp (Action, Timestamp DESC)
    //     IX_ShareId_Timestamp (MonitoredShareId, Timestamp DESC)
    //     IX_ServerId_Timestamp (MonitoredServerId, Timestamp DESC)
    //
    // FileAuditEventScores — regular (or updatable-ledger) table, 1:1 with FileAuditEvents:
    //   - FileAuditEventId: bigint, PK + FK
    //   - AnomalyScore: float, nullable
    //   - RiskLevel: nvarchar(20), nullable
    //   - IsSuspicious: bit, nullable
    //   - ScoredAt: datetime2, nullable
    //   - ModelVersion: nvarchar(50), nullable
    //   Indexes:
    //     IX_RiskLevel (RiskLevel) WHERE RiskLevel IS NOT NULL
    //     IX_IsSuspicious (IsSuspicious) WHERE IsSuspicious = 1
    //
    // MonitoredServers:
    //   - MachineName: nvarchar(256), required, unique
    //   - InstanceId: nvarchar(64), required, unique
    //   - DisplayName: nvarchar(200), required
    //   - IsEnabled: bit, default true
    //   - RegisteredAt: datetime2, default SYSUTCDATETIME()
    //   - LastHeartbeatAt: datetime2, nullable
    //   - WatcherVersion / IpAddress: nvarchar, nullable
    //   - LastScrubAt: datetime2, nullable
    //
    // MonitoredShares:
    //   - MonitoredServerId: int, required, FK
    //   - UncPath: nvarchar(500), required; unique per (MonitoredServerId, UncPath)
    //   - DisplayName: nvarchar(200), required
    //   - IsEnabled: bit, default true
    //   - IncludeSubdirectories: bit, default true
    //   - FileFilter: nvarchar(100), default "*.*"
    //   - ExcludePatterns: nvarchar(2000), nullable
    //   - CreatedAt: datetime2, default SYSUTCDATETIME()
    //   - LastEventAt: datetime2, nullable
    //
    // LEDGER CONFIGURATION (EF Core 8 supports ledger via model configuration):
    //   In OnModelCreating, configure FileAuditEvents as an append-only ledger table:
    //     modelBuilder.Entity<FileAuditEvent>().ToTable(
    //         "FileAuditEvents",
    //         b => b.IsLedger(appendOnly: true));
    //   This creates the ledger table with its system-generated ledger view and
    //   transaction/sequence metadata columns. INSERTs are allowed; UPDATE and
    //   DELETE are rejected by SQL Server. If the installed EF Core provider does
    //   not expose IsLedger for append-only mode, create the table via the raw SQL
    //   in init-database.sql instead and map the entity to it (exclude shadow
    //   ledger columns from the model). The SQL script is the source of truth for
    //   ledger DDL; EF migrations must not attempt to ALTER the ledger table.
    //
    //   The whole database should also be created AS LEDGER = ON so that the
    //   database-level ledger and automatic digest generation are enabled.
}
```

---

## Component 1b: Tamper-Evidence and Database Auditing

This is what makes the audit trail trustworthy. Two independent SQL Server features are combined: **Ledger** (proves data was not altered) and **SQL Server Audit** (records who touched the audit database). Both are configured in `init-database.sql` and verified by a background service.

### SQL Server Ledger (tamper-evidence)

The database is created with `LEDGER = ON`, and `FileAuditEvents` is an **append-only ledger table**. How this delivers tamper-evidence:

- Every inserted row is cryptographically hashed. Row hashes are combined into a Merkle tree per transaction, and transactions are chained into a blockchain-like structure stored in the database ledger.
- Append-only tables **reject UPDATE and DELETE at the engine level** — not via a trigger or permission that an admin could disable, but as an intrinsic property of the table type. The only legal operation is INSERT.
- SQL Server periodically generates a **database digest** (the root hash of the ledger). Verification recomputes the hashes from the actual data and compares them to the trusted digests. Any change causes verification to fail — **provided the digest itself is independent of whoever made the change**. An admin who can alter the data but not the stored digests is caught; an admin who controls both is not, because they can regenerate a matching digest after tampering. Whether that independence holds in this deployment is a custody question, not a cryptography question — see Component 10.11.

### Digest storage (the trust anchor)

A digest is only meaningful if it is stored somewhere the DBA cannot rewrite — that is the general principle, and it is why the design specifies a WORM target rather than a second table in the same database. Support these options via configuration (pick one at deploy time):

**This deployment is on-premises; the cloud options are out of scope.** Use:
1. **On-prem WORM file share (required)** — a share on write-once/immutable storage (NAS/SAN with immutability enabled, or a hardened dedicated host), configured via `ALTER DATABASE ... SET LEDGER_DIGEST_STORAGE_ENDPOINT`, or by a scheduled job calling `sys.sp_generate_database_ledger_digest` and writing the JSON digest there. **Custody should be independent of the SQL/docker host admins** wherever the organization can support it — that independence is what turns the digest into a trust anchor rather than another thing a privileged admin can rewrite. **In this deployment that independence does not hold**: the same individuals administer both, as an accepted, documented risk — see Component 10.11 and `ENVIRONMENT.md`. The mechanical WORM property (immutable once written) still holds and is still worth having; what's absent is a second party.
2. **Fallback** — a separate, access-restricted SQL instance under different administrative control, if no WORM storage exists. Weaker, but still separates custody where custody separation is actually achievable.

The digest source actually used is recorded in each `LedgerVerificationRecord.DigestSource`.

### Verification service

A `BackgroundService` in the WebApp (`LedgerVerificationService`):
- Runs `sys.sp_verify_database_ledger` (or `sys.sp_verify_database_ledger_from_digest_storage` when using automatic digest storage) on a configurable schedule (default: every 6 hours).
- Records the result in `LedgerVerificationRecords` (success/failure, duration, digest source, failure detail).
- On **failure (tamper detected)**: immediately raise a high-severity alert — push `LedgerTamperAlert` over SignalR to all connected admins, write a critical Serilog event, and optionally send email/APNs. This is the single most important alert in the system.
- Exposes on-demand verification via REST (`POST /api/ledger/verify`).

### SQL Server Audit (who-touched-the-audit-data)

Beyond proving data wasn't changed, the system records **who accessed it**. Configure a SQL Server Audit + Database Audit Specification that logs:
- All `SELECT`, `INSERT`, `UPDATE`, `DELETE`, `EXECUTE` against the audit schema (writes other than the watcher's INSERTs are red flags).
- All `ALTER`, `DROP`, schema changes, and permission changes (`DATABASE_PERMISSION_CHANGE_GROUP`, `SCHEMA_OBJECT_CHANGE_GROUP`).
- Login/logout success and failure (`SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP`, `FAILED_DATABASE_AUTHENTICATION_GROUP`).

Write the SQL audit to the **Windows Security log or a write-once file target on a separate volume** — deliberately NOT into the same database it audits, so an application-level SQL injection or a compromised service account can't silently edit its own audit trail. As with digest custody (Component 10.11), this separates the audit trail from the *database engine*; it does not create independence from an administrator who controls the underlying host, which in this deployment is an accepted risk rather than a claimed control. Set `ON_FAILURE = SHUTDOWN` for the strictest posture (configurable; default `FAIL_OPERATION` so a full audit log doesn't take the database offline unexpectedly — document the tradeoff).

### Defense-in-depth hardening (also in deployment guide)

- **Least privilege**: the watcher service account gets INSERT on `FileAuditEvents` + `FileAuditEventScores` and EXECUTE on the ingestion proc — nothing more. It cannot DELETE or ALTER. The web app account gets SELECT + EXECUTE on read procs, INSERT/UPDATE only on operational tables (servers, shares, scrub/verification records), never on the ledger fact table.
- **`sysadmin` is not used for routine operation**: the watcher and web app connect as `role_watcher`/`role_webapp`, never `sysadmin`, so day-to-day operation and any application-layer compromise cannot reach schema or ledger-adjacent privileges. This is operational hygiene, not an insider-threat control — in this deployment the individuals who *can* invoke `sysadmin` are the same individuals with digest custody (Component 10.11), so it does not constitute separation of duties in the security sense.
- **TDE** (Transparent Data Encryption) enabled to protect data at rest.
- **Backups**: ledger metadata is included in normal backups; verify restored copies with the same digests to prove backup integrity.

### Retention vs. append-only (important tradeoff — implement as specified)

Append-only ledger tables cannot be row-deleted, so the original 90-day purge cannot run against `FileAuditEvents`. Resolve as follows:

- **`FileAuditEvents` (ledger)** is retained for the full compliance window and is **not** row-purged. Retention is handled by **archival**: a scheduled job verifies the ledger, exports rows older than the retention window plus the covering digests to immutable cold storage, and only then (if storage pressure requires it) the table is rebuilt — never silently trimmed. Default behavior ships with archival **disabled** and full retention on, so nothing is ever removed unless an admin opts in.
- **`FileAuditEventScores` (regular table)** may be purged on the original schedule, since scores are derived data, not the audit fact. The nightly `usp_PurgeOldScores` job purges only scores (and any operational records), never the ledger fact table.

### Configuration

```jsonc
{
  "LedgerSettings": {
    "EnableLedger": true,
    "VerificationIntervalHours": 6,
    "DigestStorageMode": "OnPremWorm",     // on-prem only (cloud modes removed)
    "DigestStorageTarget": "\\\\WORM01.ap-architekten.local\\LedgerDigests",  // on-prem WORM; lab.local overrides to \\\\LABWORM\\LedgerDigests
    "AlertOnVerificationFailure": true
  },
  "SqlAuditSettings": {
    "EnableSqlAudit": true,
    "AuditTarget": "SecurityLog",            // SecurityLog | File
    "AuditFilePath": "D:\\SqlAudit\\",       // used when AuditTarget = File (separate volume)
    "OnFailure": "FailOperation"             // FailOperation | Shutdown
  }
}
```

---

## Component 2: ML.NET Library (`SmbFileAuditMonitor.ML`)

### ML use cases to implement

#### 1. Anomaly detection — unusual file activity patterns

Detect users or time windows with abnormal file activity. Trains on historical event patterns (events per user per hour, file types accessed, time-of-day distribution) and flags deviations.

Use case examples:
- A user who normally touches 20 files/day suddenly accesses 2,000 files in an hour (possible data exfiltration)
- File activity on a share at 3 AM when historical baseline shows zero weekend/night activity
- A user accessing a share they have never touched before
- Burst of delete operations in a short window (possible ransomware or disgruntled employee)

ML.NET algorithm: `SsaChangePointDetector` or `SsaSpikeDetector` for time-series anomaly detection. For per-user profiling, use `RandomizedPcaTrainer` on feature vectors of user behavior.

#### 2. Risk classification — score each event low/medium/high/critical

A multiclass classifier that assigns a risk level to each incoming event based on features like:
- Time of day (business hours vs off-hours)
- Day of week (weekday vs weekend)
- Action type (delete/rename = higher base risk)
- File extension (sensitive types: .pst, .bak, .sql, .key, .pfx, .xlsx = higher risk)
- User's historical frequency on this share
- File path depth (deeply nested paths may indicate sensitive data)
- Whether the file is in a known sensitive directory (configurable)

ML.NET algorithm: `SdcaMaximumEntropyMulticlassTrainer` or `LightGbmMulticlassTrainer`.

Initial training data: Generate synthetic labeled data from rules-based heuristics until enough real data accumulates. Retrain periodically (configurable, default weekly).

#### 3. Predictive alerts — forecast unusual activity before it escalates

Use rolling time-series forecasting (`SsaForecastingEstimator`) on per-share event volume to predict expected event counts for the next N hours. If actual count exceeds predicted by a configurable threshold (e.g., 3x), generate an alert pushed via SignalR.

#### 4. User behavior profiling — detect compromised accounts

Build per-user behavioral profiles from features:
- Typical active hours
- Typical shares accessed
- Typical file extensions
- Typical event rate
- Typical action distribution (% create vs update vs delete)

When a user deviates significantly from their profile (anomaly score > threshold), flag the event. Use `RandomizedPcaTrainer` for unsupervised outlier detection on user feature vectors.

#### 5. File type / sensitive data classification

Classify file paths by sensitivity tier based on extension, directory name keywords, and naming patterns. This is a binary or multiclass text classifier trained on file path strings.

ML.NET algorithm: `SdcaLogisticRegressionBinaryTrainer` on featurized file paths.

### ML architecture

```csharp
public interface IAnomalyDetector
{
    Task<double> ScoreEventAsync(FileAuditEvent evt);       // returns 0.0–1.0
    Task<bool> IsAnomalousAsync(FileAuditEvent evt);        // score > threshold
}

public interface IRiskClassifier
{
    Task<string> ClassifyRiskAsync(FileAuditEvent evt);     // "Low"|"Medium"|"High"|"Critical"
}

public interface IUserProfiler
{
    Task<UserProfile> GetProfileAsync(string userName);
    Task UpdateProfileAsync(string userName);
    Task<double> DeviationScoreAsync(FileAuditEvent evt);
}

public interface IMlModelTrainer
{
    Task TrainAnomalyModelAsync(CancellationToken ct);
    Task TrainRiskClassifierAsync(CancellationToken ct);
    Task TrainUserProfilesAsync(CancellationToken ct);
    Task<MlModelMetadata> GetActiveModelInfoAsync(string modelName);
}
```

### ML pipeline integration

- **Real-time scoring**: After each event is written to the append-only `FileAuditEvents` ledger table, the Watcher Service calls `IAnomalyDetector.ScoreEventAsync` and `IRiskClassifier.ClassifyRiskAsync`, then **inserts a row into `FileAuditEventScores`** (1:1 by `FileAuditEventId`) with `AnomalyScore`, `RiskLevel`, `IsSuspicious`, `ScoredAt`, and `ModelVersion`. It must NOT attempt to update `FileAuditEvents` — that table is append-only and the engine will reject the write. If a score needs revising after a model retrain, upsert the `FileAuditEventScores` row (that table is mutable, or an updatable-ledger table if score history is also required).
- **Batch training**: A background hosted service in the WebApp (or Watcher) retrains models on a configurable schedule (default: weekly Sunday 4 AM). Stores trained model .zip files in a `models/` directory. Records metadata in `MlModelMetadata` table.
- **On-demand retrain**: Admin can trigger retraining via REST API endpoint.
- **Model hot-reload**: After retraining, the new model is loaded without restarting the service using ML.NET's `PredictionEnginePool` or `mlContext.Model.Load`.

### ML configuration

```jsonc
{
  "MlSettings": {
    "AnomalyScoreThreshold": 0.75,
    "RiskModelPath": "models/risk_classifier.zip",
    "AnomalyModelPath": "models/anomaly_detector.zip",
    "UserProfileModelPath": "models/user_profiles.zip",
    "RetrainingScheduleCron": "0 4 * * 0",
    "MinTrainingEvents": 10000,
    "SensitiveExtensions": [".pst", ".bak", ".sql", ".key", ".pfx", ".kdbx", ".pem", ".p12"],
    "SensitiveDirectoryKeywords": ["confidential", "hr", "payroll", "legal", "executive", "finance"],
    "EnableRealTimeScoring": true
  }
}
```

### NuGet packages for ML

- `Microsoft.ML` (core)
- `Microsoft.ML.TimeSeries` (anomaly detection, forecasting)
- `Microsoft.Extensions.ML` (PredictionEnginePool integration with DI)

---

## Component 3: Watcher Service (`SmbFileAuditMonitor.WatcherService`)

### Configuration (appsettings.json)

```jsonc
{
  "ConnectionStrings": {
    "AuditDb": "Server=SQLSERVER;Database=FileAuditDb;Integrated Security=true;TrustServerCertificate=true;"
  },
  "ServerIdentity": {
    "DisplayName": "File Server 01 (HQ)",
    "InstanceId": "AUTO_GENERATED_ON_FIRST_RUN",
    "HeartbeatIntervalSeconds": 30
  },
  "WatcherSettings": {
    "EnableReadAuditing": false,
    "BatchSize": 50,
    "BatchFlushIntervalMs": 2000,
    "WebAppNotifyUrl": "https://auditapp.lab.local/api/notify",   // Development; Production overrides to ap-architekten.local
    "NotifyApiKey": "CHANGE_ME_TO_A_STRONG_KEY"
  },
  "EventLogScrubSettings": {
    "EnableAutoScrub": true,
    "ScrubIntervalMinutes": 10,
    "ScrubBatchSize": 500,
    "RetainRecentMinutes": 5,
    "EventIdsToScrub": [4663, 4660, 4656, 5140, 5145]
  },
  "MlSettings": {
    "EnableRealTimeScoring": true,
    "AnomalyScoreThreshold": 0.75,
    "RiskModelPath": "models/risk_classifier.zip",
    "AnomalyModelPath": "models/anomaly_detector.zip"
  }
}
```

Notes on `ServerIdentity`:
- `InstanceId` is generated as a GUID on first run and persisted (written back to a local state file, e.g. `instance.id` next to the executable). It uniquely identifies this watcher install even if the machine is renamed.
- On startup the watcher self-registers (or updates) its `MonitoredServer` row keyed by `InstanceId`, recording `MachineName` (from `Environment.MachineName`), `WatcherVersion`, and `IpAddress`.
- `HeartbeatIntervalSeconds` controls how often the watcher updates `LastHeartbeatAt` (directly via SQL or via the heartbeat notify endpoint). The backend derives health: Online if the last heartbeat is within 2× this interval, else Offline.

### Architecture

0. **Self-registration and heartbeat** — on startup the watcher reads/creates its `InstanceId`, then upserts its `MonitoredServer` row (keyed by `InstanceId`) and obtains its `MonitoredServerId`. A `BackgroundService` then posts a heartbeat every `HeartbeatIntervalSeconds`, updating `LastHeartbeatAt`, `WatcherVersion`, `IpAddress`, and active watcher count. If the server's `IsEnabled` is false in the database, the watcher logs this, tears down all FileSystemWatchers, and idles (continuing to heartbeat) until re-enabled.

1. **Dynamic share management (scoped to this server)** — load all `MonitoredShare` records where `IsEnabled = true` **AND `MonitoredServerId` = this watcher's server id**. A watcher only ever monitors shares assigned to its own server; it never touches another server's shares. Create one `FileSystemWatcher` per matching share. Poll the database every 30 seconds for changes to this server's shares (added, enabled/disabled, deleted) and reconcile watchers. Expose `RefreshWatchers()` triggered via the notify endpoint for immediate reload.

2. **FileSystemWatcher layer** — one watcher per enabled share on this server. Captures Created, Changed, Deleted, Renamed events. Tags each event with `MonitoredShareId` and this watcher's `MonitoredServerId`.

3. **Event Log correlation layer** — `EventLogWatcher` on **this server's local** Security log filtered on Event IDs 4663, 4660, 4656. This is the reason a watcher must run on each file server: the Security Event Log containing the acting username is local and cannot be read remotely at scale. Extract `SubjectUserName` + `SubjectDomainName` → `DOMAIN\user`, `ObjectName` → file path, `AccessMask` → CRUD action. Correlate with FileSystemWatcher events by path + time window (±2 seconds). If no match found, persist with `UserName = "UNKNOWN"`.

4. **Buffered writer** — `Channel<FileAuditEvent>` producer/consumer queue. Consumer reads batches and bulk **inserts** into the append-only `FileAuditEvents` ledger table via EF Core. Inserts only — never updates.

5. **ML scoring** — after batch insert, if `EnableRealTimeScoring` is true, score each event through `IAnomalyDetector` and `IRiskClassifier`, then **insert** corresponding rows into `FileAuditEventScores` (never update the ledger fact table).

6. **Web app notification** — POST new events (with server id) to web app's notify endpoint so SignalR can push to browsers and iPad clients.

7. **Event Log scrubber** — scrubs only **this server's local** Security log; see dedicated section below.

**Concurrency note (multi-server safety):** Because every watcher writes only its own server's events, tagged with its own `MonitoredServerId`, there is no cross-server contention on the fact table beyond normal concurrent INSERTs, which the append-only ledger handles natively. Two watchers must never be configured against the same share on the same paths; the unique constraint on `(MonitoredServerId, UncPath)` plus per-server scoping prevents duplicate monitoring.

### Event Log scrubber

The Windows Security Event Log fills up with audit entries generated by NTFS and share auditing (4663, 4660, 4656 from File System auditing; optionally 5140, 5145 from File Share auditing). Once these events have been successfully ingested into the SQL database — or, for 5140/5145, once they've aged past the retention buffer regardless of a match — they are redundant in the event log and should be removed to keep the log clean and performant.

#### Scrub logic

```
1. Query THIS SERVER's local Security Event Log for entries matching configured EventIdsToScrub
2. For each entry:
   a. Extract file path and timestamp from the event (4663/4660/4656), or client/share/account for 5140/5145
   b. Check if a corresponding record exists in FileAuditEvents
      (match on FilePath + Timestamp within ±2 seconds AND MonitoredServerId = this server;
       for 5140/5145 with no FilePath match — e.g. events for a share outside MonitoredShares,
       or a bare share-connect with no per-file detail — fall through to rule 2c on age alone)
   c. If matched AND older than RetainRecentMinutes → mark for scrub.
      If NOT matched (5140/5145 only) but older than RetainRecentMinutes → mark for scrub anyway:
      these are enrichment-only, so unlike 4663/4660/4656 they are never load-bearing for the
      primary audit trail, and holding them hostage to a match would let exactly the events with
      no monitored share re-accumulate indefinitely — the opposite of the point of scrubbing them.
   d. 4663/4660/4656 with no match → leave in event log (it may not have been ingested yet)
3. Delete matched entries from the local event log using EventLog API
4. Record scrub results in EventLogScrubRecords (tagged with this MonitoredServerId)
5. Update MonitoredServer.LastScrubAt for this server
```

Each watcher scrubs only its own machine's Security log. Scrub records and `LastScrubAt` are per-server, so the UI can show scrub status for each file server independently.

#### Scheduled scrub

A `BackgroundService` runs on a timer based on `ScrubIntervalMinutes` (default: **10 minutes**). Each run:
- Processes events in batches of `ScrubBatchSize` (default: 500) to avoid locking the event log for too long
- Skips events newer than `RetainRecentMinutes` (default: 5 minutes) to give the ingestion pipeline time to process them
- Logs start/end, events examined, events scrubbed, duration
- Records a `EventLogScrubRecord` row

**Additionally triggered immediately after a reconciliation catch-up completes** (3b.6), not just on the timer. A downtime gap means events accumulated unscrubbed for however long the watcher was down; waiting for the next scheduled tick on top of that needlessly extends the raw-identity exposure window in the OS log for exactly the events that were already delayed the most. The reconciliation service calls the scrubber directly on completion, in addition to (not instead of) the regular schedule.

10 minutes is a policy choice, not a correctness floor — the 5-minute `RetainRecentMinutes` buffer is what protects against scrubbing something mid-correlation, and that buffer is unrelated to the scrub interval. The interval can be lowered further with no architectural cost; the only tradeoff is more frequent small delete batches against the log, which is negligible at this system's target volumes.

#### On-demand scrub

The web app exposes a REST endpoint and SignalR method for admins to trigger a scrub immediately:
```
POST /api/eventlog/scrub          → scrub all online servers
POST /api/eventlog/scrub/{serverId} → scrub one specific server
```
Because each watcher owns its own local event log, an on-demand scrub must reach the right watcher. Implement the request dispatch via a shared SQL `ScrubRequests` table: the web app inserts a row (`MonitoredServerId`, `RequestedAt`, `Status='Pending'`, `TriggerType='OnDemand'`); each watcher polls every 10 seconds for pending rows matching its own `MonitoredServerId`, performs the scrub, and marks the row `Completed`. This avoids requiring each watcher to expose an inbound HTTP listener and works cleanly across many servers. (If watchers do expose an HTTP control endpoint, the web app may call it directly instead.) Results are tagged `TriggerType = "OnDemand"` and the originating server id in the scrub record.

#### Configuration

| Setting | Type | Default | Description |
|---------|------|---------|-------------|
| `EnableAutoScrub` | bool | true | Enable scheduled automatic scrubbing |
| `ScrubIntervalMinutes` | int | 10 | Minutes between scheduled scrub runs (also triggered on reconciliation catch-up) |
| `ScrubBatchSize` | int | 500 | Events to process per scrub batch |
| `RetainRecentMinutes` | int | 5 | Don't scrub events newer than this (ingestion buffer) |
| `EventIdsToScrub` | int[] | [4663,4660,4656,5140,5145] | Which Security Event IDs to target. 5140/5145 only relevant if Audit File Share is enabled |

#### Requirements for scrubbing

- The watcher service account must have **write/clear access** to the Security Event Log. Add the service account to the local "Event Log Readers" group AND grant "Manage auditing and security log" user right via Group Policy.
- **"Event Log Readers" on each file server is scoped to the watcher service account only** — not IT staff generally, not a broader admin group. This is a deliberate minimization: while the Security log holds an event's raw username (pre-correlation), only the automated service account can read it, not a human browsing the log casually.
- **This scoping does not, and cannot, close the trust-boundary gap in Component 10.11.** Domain Admins have inherent read/clear access to the Security log on every domain-joined machine via local Administrators / `SeSecurityPrivilege`, independent of "Event Log Readers" group membership — restricting that group narrows exposure to everyone *else*, not to the two administrators already covered by 10.11's acceptance. Do not let this control be mistaken for closing that gap; it addresses a different population (routine human access) than 10.11 does (privileged administrative access).
- Important: Scrubbing the Security Event Log removes entries permanently. Document this clearly. Admins must understand that the SQL database becomes the authoritative audit trail after scrubbing.
- Never scrub events that are NOT in the database. The match-check is mandatory.

### Resilience

- Wrap each watcher in try/catch. On error, log, dispose, wait 5 seconds, re-create. Each restart is recorded and surfaced on the Servers page.
- `FileSystemWatcher.InternalBufferSize = 65536` (64 KB); on `FileSystemWatcher.Error` (overflow) trigger a targeted subtree re-scan to recover missed changes (see Component 3b.7).
- On startup, verify SQL connectivity with exponential backoff (1s, 2s, 4s, max 30s) and verify clock skew against SQL (3b.11).
- **No event loss:** events are written to a durable local spool before the SQL flush is confirmed and only removed after a committed transaction; on restart the spool is drained first (see Component 3b.8). Idempotent ingestion (3b.9) makes the pipeline effectively exactly-once. The legacy "buffer 10,000 in memory" approach is replaced by the spool.
- The full correlation, attribution, gap-handling, and overflow-recovery behavior is specified in Component 3b and is mandatory.

### Install as Windows Service

Use `UseWindowsService()`. Provide `install-service.ps1` script.

---

## Component 3b: Data collection engine (correlation core)

This is the most correctness-critical part of the system: turning two unreliable, mismatched event streams into one accurate, attributed audit record. Everything downstream (ML, reporting, the ledger) is only as trustworthy as this engine. Implement it exactly as specified — the naive "match by path within 2 seconds" approach is not sufficient.

### 3b.1 Path model and normalization

A share is stored as a UNC (`\\FS01\Finance`) but the watcher runs locally and monitors a **local** path (`D:\Shares\Finance`); the Security Event Log reports yet another form in `ObjectName`. All three must be reconciled to one canonical key before correlation.

- Extend `MonitoredShare` with a `LocalPath` field (e.g. `D:\Shares\Finance`) in addition to `UncPath`. The watcher resolves the share's local path at registration by querying the local Server service (`NetShareGetInfo` via P/Invoke, or `Get-SmbShare`), and stores the mapping. If a share's `LocalPath` cannot be resolved on the server that owns it, mark the share `Unresolved` and surface an error on the Servers page — do not silently monitor the wrong path.
- Define `CanonicalPath(raw)`:
  1. Resolve to a full local path (expand `\\?\`, device prefixes, 8.3 short names via `GetLongPathName`).
  2. Normalize Unicode to NFC.
  3. Lowercase using the invariant culture for comparison only (store the original-cased path for display).
  4. Trim trailing separators; collapse duplicate separators.
- Support **long paths** (>260 chars): set `<longPathAware>` in the app manifest, enable the `LongPathsEnabled` registry awareness, and use `\\?\`-prefixed APIs. Never truncate a path silently; the `FilePath` column is `nvarchar(1000)` and paths exceeding it are stored truncated **with a flag** `PathTruncated = true` and the full hash retained.
- Correlation matches on `CanonicalPath`, not raw strings.

### 3b.2 AccessMask → action decode

4663/4656 events carry an `AccessMask` bitmask. The engine maps bits to a CRUD action using this table (evaluate in priority order; a single event can carry several bits):

| Condition (bits set in AccessMask) | Action |
|---|---|
| `DELETE` (0x10000) present, or event is 4660 | `Delete` |
| `WriteData`/`AddFile` (0x2) or `AppendData`/`AddSubdirectory` (0x4) on a handle that did **not** previously exist | `Create` |
| `WriteData` (0x2), `AppendData` (0x4), or `WriteAttributes` (0x100) on an existing object | `Update` |
| `WriteAttributes` (0x100) only, no data write | `Update` (metadata) — optionally suppressed via config |
| `ReadData` (0x1) / `ReadAttributes` (0x80) only | `Read` (only emitted when `EnableReadAuditing = true`) |
| Rename detected via paired FSW `Renamed` event | `Rename` (carries `OldFilePath`) |

Encode this as a well-tested pure function `MapAction(uint accessMask, bool objectExistedBefore, bool isDeleteEvent)` with unit tests covering each row and common combined masks. The literal bit constants live in a documented `AccessMaskFlags` enum.

### 3b.3 Create-vs-Update disambiguation and debounce

A single user "save" commonly produces one `Created` plus several `Changed` events from `FileSystemWatcher`, and Office apps produce write-to-temp-then-rename storms. Without debouncing, one logical action becomes many rows and creates are misread as updates.

- Maintain a short-lived **coalescing window** per `CanonicalPath` (default 750 ms, configurable `CoalesceWindowMs`). Events for the same path within the window collapse into a single logical event whose action is the **highest-intent** action seen (Delete > Create > Rename > Update > Read) and whose timestamp is the first event in the window.
- Track recent path existence in an in-memory LRU (`RecentPaths`, default 50k entries) so `objectExistedBefore` can be answered without a disk stat on the hot path; fall back to `File.Exists` only on a miss.
- Recognize the **temp-rename save pattern** (Office/AutoCAD/etc.): `Create tmpA` → `Write tmpA` → `Delete original` → `Rename tmpA → original`. Collapse this whole sequence into a single `Update` (or `Create` if the original never existed) on the final path, using configurable filename heuristics (`~$*`, `*.tmp`, `*.partial`, GUID-named temps).
- Drop self-noise: events whose final filename matches `ExcludePatterns` are discarded after coalescing, not before (so a temp file participating in a rename is still tracked through the sequence).

### 3b.4 Correlation algorithm (FSW ⇄ Security log)

`FileSystemWatcher` provides path + action fast but no user; the Security log provides the user but lags and may arrive out of order. Correlate as follows:

1. Both producers write into a single time-ordered in-memory structure keyed by `CanonicalPath`, holding two queues per key: `fswEvents` and `secEvents`, each entry timestamped.
2. A correlator runs on a tick (default 250 ms). For each path key it greedily pairs the oldest unmatched FSW event with the oldest unmatched Security event whose timestamp is within `±CorrelationWindowMs` (default 2000 ms) **and** whose decoded action is compatible (a Security `Delete` pairs with an FSW `Deleted`, etc.).
3. On a successful pair, **resolve the Security event's `DOMAIN\user` (and SID) to a `SubjectId`** by upserting the `DataSubject` row (Component 10), then emit a fully-attributed `FileAuditEvent` carrying `SubjectId` (the pseudonym — never the raw username), action, timestamps, share, server. The raw username is written only to `DataSubject`, never to the ledger.
4. **Unmatched handling (no silent loss):**
   - An FSW event with no Security match after `CorrelationGraceMs` (default 8000 ms) is emitted attributed to the reserved system `DataSubject` "UNKNOWN" with `AttributionState = "NoSubject"`.
   - A Security event with no FSW match after the grace period is still emitted with `AttributionState = "NoFsEvent"` (it proves access even if FSW dropped the notification).
   - Every fallback increments a metric and is logged.
5. **Collision handling:** if two Security events from different users match the same FSW event within the window, emit the event attributed to the **earliest** subject and raise a `CorrelationAmbiguous` warning event carrying both candidate users; never guess silently.
6. The `AttributionState` (`Matched` | `NoSubject` | `NoFsEvent` | `Ambiguous`) and `CorrelationConfidence` (0–1) fields on `FileAuditEvent` record how each row was derived, so downstream consumers and auditors can see its provenance.
7. **Optional enrichment — `Audit File Share` (events 5140/5145), gated per-server by `MonitoredServer.EnableFileShareAuditing`.** This is selective by design, not blanket: enabling `Audit File Share` at the OS level (GPO_AUDIT_CONFIGURATION.md, Phase 1b) audits *every* share on that server with no per-share SACL to scope it, and the subcategory is high-volume — so a server only gets flagged when the extra client-IP detail is judged worth the log growth (e.g. it hosts sensitive shares, or has a risk history). A watcher **only queries for 5140/5145 at all if its own server is flagged**; on unflagged servers it doesn't look for them, so there's nothing to correlate and nothing extra retained, honoring the admin's choice not to collect it there. On a flagged server, events for shares outside `MonitoredShares` (e.g. `C$`, `ADMIN$` — File Share auditing can't exclude these) still won't match anything and fall to the age-based cleanup in the scrubber. When a 5145 event *does* match an already-correlated `FileAuditEvent` on path + timestamp + subject (same window as step 2), its `ClientAddress` is written to `FileAuditEvent.ClientIpAddress` as pure enrichment — it never creates a new `AttributionState`, never blocks emission, and a missing match simply leaves the field null.

### 3b.5 SACL / audit-policy verification (startup + periodic)

Username attribution only works if NTFS auditing (SACLs) is actually configured on every monitored folder. A missing SACL yields silent `UNKNOWN` attribution — unacceptable for an audit tool.

- On startup and every `SaclCheckIntervalMinutes` (default 60), for each enabled share the watcher verifies: (a) the system audit policy "Audit File System" is enabled for Success (`auditpol /get`), and (b) the folder's SACL contains an audit ACE for the required access on the appropriate principal (`Everyone`/`Authenticated Users`), inherited to children.
- If verification fails, the share is flagged `AuditingNotConfigured`, a high-severity alert is raised (SignalR + log + optional email), and the Servers/Shares pages show a clear red warning. Optionally (config `AutoRepairSacl = false` by default) the service can apply the correct SACL itself when granted the privilege.
- **If the hosting server has `EnableFileShareAuditing = true`** (it's flagged for the optional client-IP enrichment), the same check run *additionally* verifies `auditpol /get /subcategory:"File Share"` is enabled and records the result in `FileShareAuditPolicyOk`. A flagged server where the OS policy isn't actually on is exactly the silent-no-op this exists to catch — flagging it in the app without running Phase 1b's `auditpol` command produces no enrichment and no warning otherwise. This drift raises the same class of alert as a missing SACL, not a separate one. Servers that aren't flagged are never checked for this — the field stays null, not false, so "not applicable" is never confused with "checked and failing."
- Record each check in the `AuditConfigCheckRecord` table (share, timestamp, result, detail) for compliance evidence.

### 3b.6 Gap handling: baseline scan and downtime reconciliation

The collector only sees live events; anything during downtime is invisible — a hole in an audit trail. Close it:

- **Baseline snapshot:** when a share is first enabled, optionally (`EnableBaselineScan = true`) enumerate the tree and record a baseline manifest (path, size, last-write time, hash for small files) so later diffs can detect changes that occurred while unmonitored.
- **Downtime reconciliation:** the watcher persists a `LastSeenSequence`/heartbeat watermark. On startup after any gap, it (a) reads the Security Event Log **backwards** from the last watermark to replay any audit events recorded while the service was down (the OS keeps logging even when the watcher is off, until the log rolls), and (b) optionally re-scans the tree and diffs against the last baseline, emitting reconstructed events with `Source = "Reconciliation"` and `AttributionState` derived from whatever the log still holds. Reconciliation events are clearly marked and never overwrite live rows.
- A visible "coverage" indicator per share shows the last continuous-monitoring watermark, so auditors know exactly which time ranges are fully covered vs reconstructed.

### 3b.7 FileSystemWatcher overflow and Event Log rollover

Both sources drop data under load. Detect and recover rather than losing events:

- Handle `FileSystemWatcher.Error` (buffer overflow `ERROR_NOTIFY_ENUM_DIR`): on overflow, log a `WatcherOverflow` metric/event, then trigger a **targeted re-scan** of the affected subtree and diff against the in-memory recent state to recover missed changes. Raise `InternalBufferSize` to 64 KB and additionally cap watched scope per watcher.
- For the **Security log rolling over** faster than it's read on busy servers: subscribe with `EventLogWatcher` (push, not poll), recommend a large Security log (sizing guidance: ≥ 512 MB or per-volume estimate in the deployment guide), and detect dropped sequence numbers — on a detected gap, raise `SecurityLogGap` and fall back to FSW-only attribution (`NoSubject`) for the affected window rather than dropping events.
- Bound all in-memory queues; under sustained overload apply backpressure to the `Channel<T>` (bounded, `BoundedChannelFullMode.Wait`) and spill to a local durable queue (3b.8) instead of growing unbounded.

### 3b.8 Durable local buffering (no loss when SQL is down)

In-memory buffering loses data if the process crashes or SQL is down too long.

- Replace the "buffer up to 10,000 in memory" rule with a **durable local spool**: a lightweight embedded queue on local disk (e.g. a single-file SQLite WAL queue or LiteDB) that every event is written to before the SQL flush is confirmed. The SQL writer drains the spool in batches and only deletes spooled rows after a committed SQL transaction.
- On startup the writer first drains any spool left by a previous run. This makes the pipeline **at-least-once** end to end; the dedup key (3b.9) makes it effectively exactly-once.
- The spool has a configurable cap and an alert at high-water mark; if it fills (SQL down for a very long time) the watcher alerts loudly and pauses, rather than discarding audit data.

### 3b.9 Idempotency and exactly-once

At-least-once delivery plus retries means duplicates are possible. Make inserts idempotent:

- Compute a deterministic `EventKey` per logical event = hash(server + canonicalPath + action + timestampBucket(±coalesce) + subject). Store it; the SQL ingestion path uses it to dedupe (a filtered unique index on `EventKey`, or a `MERGE`/`INSERT … WHERE NOT EXISTS`). Because the fact table is append-only ledger, dedup happens **before** the ledger insert (in a staging step), so the ledger only ever receives unique, final rows.

### 3b.10 Cross-share moves and permission changes

- **Moves between two monitored shares** appear as a Delete on share A and a Create on share B. Detect the pair (same filename + size + close timestamps across shares) and additionally emit a synthetic `Move` event linking both, so the trail reads correctly. Keep the underlying Delete/Create too (they are real on each share).
- **Permission/ACL changes** (Security event **4670**) are frequently required by auditors. Add `4670` to the watched event IDs and a `PermissionChange` action capturing old/new ACL summary and the principal changed. Surface these distinctly in the UI (they are not CRUD but are audit-relevant).

### 3b.11 Time integrity

The ±window and event ordering depend on synchronized clocks.

- Require NTP on every watcher and the SQL host (document in deployment). On startup the watcher checks clock skew against the SQL server (`SELECT SYSUTCDATETIME()`); if skew exceeds `MaxClockSkewMs` (default 2000), it raises a warning and widens its correlation window defensively.
- Store all timestamps as UTC `datetime2(3)`; capture both the **event time** (from the source) and the **ingest time** (server clock at write) so latency and ordering anomalies are auditable. The UI renders local time with explicit timezone; handle DST by always computing from UTC.

### 3b.12 New/extended config for the engine

```jsonc
{
  "CollectionEngine": {
    "CoalesceWindowMs": 750,
    "CorrelationWindowMs": 2000,
    "CorrelationGraceMs": 8000,
    "RecentPathCacheSize": 50000,
    "SaclCheckIntervalMinutes": 60,
    "AutoRepairSacl": false,
    "EnableBaselineScan": true,
    "EnableDowntimeReconciliation": true,
    "MaxClockSkewMs": 2000,
    "WatchPermissionChanges": true,
    "Spool": {
      "Path": "C:\\ProgramData\\SmbFileAuditMonitor\\spool.db",
      "MaxSizeMB": 2048,
      "HighWaterMarkPct": 80
    }
  }
}
```

### 3b.13 Interfaces (testable units)

```csharp
public interface IPathNormalizer { string Canonical(string raw); bool TryResolveLocalPath(string uncPath, out string localPath); }
public interface IActionDecoder { FileAction Map(uint accessMask, bool existedBefore, bool isDeleteEvent); }
public interface IEventCoalescer { IEnumerable<LogicalFsEvent> Push(RawFsEvent e); }   // emits on window close
public interface ICorrelator { void AddFsEvent(LogicalFsEvent e); void AddSecurityEvent(SecurityAuditEvent e); IEnumerable<FileAuditEvent> Drain(); }
public interface ISaclVerifier { Task<SaclCheckResult> VerifyAsync(MonitoredShare share, CancellationToken ct); }
public interface IReconciliationScanner { Task<int> ReconcileAsync(MonitoredShare share, DateTime fromUtc, CancellationToken ct); }
public interface IDurableSpool { Task EnqueueAsync(FileAuditEvent e); Task<IReadOnlyList<FileAuditEvent>> DequeueBatchAsync(int max); Task CommitAsync(IEnumerable<long> ids); long Depth { get; } }
public interface IEventDeduplicator { string ComputeKey(FileAuditEvent e); }
```

Each must have unit tests; the correlator and coalescer in particular need table-driven tests for the tricky sequences (temp-rename, collisions, out-of-order arrival, overflow recovery).

---

## Component 4: Web Application (`SmbFileAuditMonitor.WebApp`)

### Authentication and authorization

- **Windows Authentication** using Negotiate (Kerberos/NTLM):
  ```csharp
  builder.Services.AddAuthentication(NegotiateDefaults.AuthenticationScheme)
      .AddNegotiate();
  ```

- **Authorization policy**:
  ```csharp
  builder.Services.AddAuthorization(options =>
  {
      options.AddPolicy("AdAdminsOnly", policy =>
          policy.RequireRole(config["Authorization:AdminGroup"]));
      options.FallbackPolicy = options.GetPolicy("AdAdminsOnly");
  });
  ```

- **API key auth for iPad app**: Since the iPad app cannot use Windows Negotiate auth, implement a secondary auth scheme. The iPad app authenticates by sending AD credentials (username + password) to a token endpoint. The server validates against AD via LDAP, checks group membership, and issues a short-lived JWT. The JWT is sent as `Authorization: Bearer <token>` on all subsequent API and SignalR calls.

  ```csharp
  // POST /api/auth/login
  // Body: { "username": "DOMAIN\\user", "password": "..." }
  // Validates against AD via System.DirectoryServices.Protocols (LDAP)
  // Checks user is member of AdminGroup
  // Returns: { "token": "eyJ...", "expiresAt": "...", "displayName": "..." }
  ```

  Configure JWT:
  ```jsonc
  {
    "Jwt": {
      "Secret": "CHANGE_ME_TO_64_CHAR_RANDOM_STRING",
      "Issuer": "SmbFileAuditMonitor",
      "ExpirationMinutes": 480
    }
  }
  ```

  Register both auth schemes and let them coexist:
  ```csharp
  builder.Services.AddAuthentication()
      .AddNegotiate()
      .AddJwtBearer(options => { /* configure */ });

  // Policy accepts either scheme
  options.AddPolicy("AdAdminsOnly", policy =>
      policy.RequireRole(config["Authorization:AdminGroup"])
            .AddAuthenticationSchemes(NegotiateDefaults.AuthenticationScheme, JwtBearerDefaults.AuthenticationScheme));
  ```

### Configuration (appsettings.json)

```jsonc
{
  "ConnectionStrings": {
    "AuditDb": "Server=SQLSERVER;Database=FileAuditDb;Integrated Security=true;TrustServerCertificate=true;"
  },
  "Authorization": {
    "AdminGroup": "FileAuditAdmins"        // NO domain prefix — resolved against the current domain at runtime (Component 0.2)
  },
  "Jwt": {
    "Secret": "CHANGE_ME",
    "Issuer": "SmbFileAuditMonitor",
    "ExpirationMinutes": 480
  },
  "ActiveDirectory": {
    "DomainName": "lab.local",           // Development; Production overrides to ap-architekten.local. Bind by DOMAIN, not DC hostname — DC locator finds a live controller.
    "UseDcLocator": true                  // never pin to a single DC
  },
  "RetentionDays": 1095,
  "AllowedNotifyIPs": ["10.0.0.0/8"],
  "NotifyApiKey": "CHANGE_ME_TO_A_STRONG_KEY"
}
```

### SignalR hub

```csharp
[Authorize(Policy = "AdAdminsOnly")]
public class AuditHub : Hub
{
    // Server → client methods:
    // "ReceiveAuditEvent"    → FileAuditEventDto (single event)
    // "ReceiveAuditBatch"    → FileAuditEventDto[] (batch)
    // "ReceiveAlert"         → MlAlertDto (ML-generated anomaly alert)
    // "SharesUpdated"        → MonitoredShareDto[] (share list changed)
    // "ServersUpdated"       → MonitoredServerDto[] (server list / health changed)
    // "ServerHealthChanged"  → MonitoredServerDto (single server went online/offline)
    // "ScrubCompleted"       → ScrubStatusDto (event log scrub finished, includes serverId)
    // "LedgerTamperAlert"    → LedgerVerificationDto (CRITICAL: ledger verification failed)
    // "LedgerVerified"       → LedgerVerificationDto (routine verification succeeded)
    //
    // Client → server methods:
    // "SubscribeToShare"     → int shareId (filter events to specific share)
    // "UnsubscribeFromShare" → int shareId
    // "SubscribeToServer"    → int serverId (filter events to specific server)
    // "UnsubscribeFromServer"→ int serverId
    // "SubscribeToAll"       → (receive all events)
}
```

Map at `/hubs/audit`.

### REST API endpoints (all require AdAdminsOnly)

#### Events
```
GET  /api/events?userName=&action=&filePathContains=&shareId=&serverId=&from=&to=&riskLevel=&suspiciousOnly=&page=1&pageSize=50
     → Paged list of FileAuditEventDto (joins FileAuditEventScores for ML fields)

GET  /api/events/{id}
     → Single FileAuditEventDto with full detail

GET  /api/events/stats?shareId=&serverId=
     → { totalToday, byAction: {}, topUsers: [], suspiciousCount, highRiskCount }

GET  /api/events/export?userName=&action=&from=&to=&shareId=&serverId=
     → CSV download (max 10,000 rows)
```

#### Monitored servers (watcher instances)
```
GET    /api/servers
       → MonitoredServerDto[] (all registered servers with health + counts)

GET    /api/servers/{id}
       → MonitoredServerDto

PUT    /api/servers/{id}
       → Body: UpdateServerDto → rename or enable/disable a whole server
       → Disabling pushes ServersUpdated; the target watcher tears down its watchers

DELETE /api/servers/{id}
       → Removes a decommissioned server registration (only allowed if offline).
         Historical events from that server remain in the immutable ledger.

POST   /api/servers/heartbeat
       → Body: ServerHeartbeatDto → called by watchers (secured by NotifyApiKey, not AD).
         Upserts the MonitoredServer row and refreshes LastHeartbeatAt.
```

Server health is derived: `Online` if `LastHeartbeatAt` is within 2× the heartbeat interval, `Disabled` if `IsEnabled = false`, otherwise `Offline`. A background service flips servers to Offline and pushes `ServerHealthChanged` when heartbeats stop.

#### Ledger (tamper-evidence)
```
GET  /api/ledger/status
     → { lastVerifiedAt, lastResult, digestSource, nextScheduledVerification }

POST /api/ledger/verify
     → Triggers on-demand ledger verification, returns 202; pushes
       LedgerVerified or LedgerTamperAlert via SignalR when complete

GET  /api/ledger/history?page=1&pageSize=20
     → Paged list of LedgerVerificationRecord
```

#### Monitored shares
```
GET    /api/shares?serverId=
       → MonitoredShareDto[] (optionally filtered to one server, with event counts)

GET    /api/shares/{id}
       → MonitoredShareDto

POST   /api/shares
       → Body: CreateShareDto (must include ServerId) → creates share, triggers watcher refresh
       → Returns: MonitoredShareDto

PUT    /api/shares/{id}
       → Body: UpdateShareDto → updates share config, triggers watcher refresh
       → Returns: MonitoredShareDto

DELETE /api/shares/{id}
       → Soft-deletes (sets IsEnabled = false) or hard-deletes based on query param ?hard=true
       → Triggers watcher refresh

POST   /api/shares/{id}/test
       → Tests connectivity to the UNC path, returns { reachable: bool, error?: string }
```

When a share is created, updated, or deleted, push `SharesUpdated` via SignalR so all connected clients (web + iPad) refresh their share lists.

#### Event log scrubbing
```
GET  /api/eventlog/scrub/status
     → ScrubStatusDto (last scrub time, events scrubbed, interval, running state)

POST /api/eventlog/scrub
     → Triggers on-demand scrub, returns 202 Accepted
     → Pushes ScrubCompleted via SignalR when done

GET  /api/eventlog/scrub/history?page=1&pageSize=20
     → Paged list of EventLogScrubRecord

PUT  /api/eventlog/scrub/settings
     → Body: { scrubIntervalMinutes: int, enableAutoScrub: bool, retainRecentMinutes: int }
     → Updates scrub configuration (persisted in a Settings table or appsettings override)
```

#### ML
```
GET  /api/ml/insights?shareId=
     → MlInsightDto (lightweight, for dashboard widget)

GET  /api/ml/summary?shareId=&hours=24
     → MlSummaryDto (full intelligence summary with all chart data)
     → hours param controls timeline depth (default 24, max 168 = 7 days)

GET  /api/ml/volume-timeline?shareId=&hours=24
     → HourlyEventVolumeDto[] (event volume with forecast overlay)

GET  /api/ml/anomaly-timeline?shareId=&hours=24
     → AnomalyTimelineDto[] (15-minute anomaly score buckets)

GET  /api/ml/risk-distribution?shareId=&from=&to=
     → RiskDistributionDto[]

GET  /api/ml/user-risk-profiles?top=10&shareId=
     → UserRiskProfileDto[] (ranked by average anomaly score desc)

GET  /api/ml/share-activity
     → ShareActivityDto[] (per-share summary)

GET  /api/ml/file-type-risk?shareId=&top=15
     → FileTypeRiskDto[] (risk breakdown by file extension)

GET  /api/ml/heatmap?shareId=&weeks=1
     → HourOfDayHeatmapDto[] (day-of-week × hour-of-day matrix)

GET  /api/ml/model-health
     → ModelHealthDto (status of all ML models)

POST /api/ml/retrain
     → Triggers on-demand model retraining, returns 202 Accepted

GET  /api/ml/models
     → MlModelMetadata[] (all models with status)

GET  /api/ml/alerts?from=&to=&page=1&pageSize=20
     → Paged ML-generated alerts
```

#### Auth (for iPad app)
```
POST /api/auth/login
     → Body: { username, password }   (rate-limited; lockout-guarded — Component 9.5)
     → Returns: { token, expiresAt, displayName }

POST /api/auth/refresh
     → Header: Authorization: Bearer <token>
     → Returns: { token, expiresAt }   (fails if AD group membership revoked or token revoked)
```

#### Privacy / data subject rights (GDPR — Component 10; all admin-gated and app-audited)
```
GET  /api/privacy/subjects?query=          → search DataSubject by username/display (audited)
GET  /api/privacy/subjects/{id}            → subject summary (event count, first/last seen, hold/erasure state)
POST /api/privacy/requests                 → Body: { type: Access|Erasure|Rectification|Restriction|Objection, requestedFor }
                                             → creates a DataSubjectRequest with statutory DueAt; returns 202 + id
GET  /api/privacy/requests?status=&page=   → list/track requests
GET  /api/privacy/requests/{id}            → request detail + status
GET  /api/privacy/requests/{id}/export     → DSAR export package (JSON + PDF) for Access requests
POST /api/privacy/requests/{id}/fulfil     → execute (erasure → crypto-shred; restriction → flag); records result
POST /api/privacy/subjects/{id}/legal-hold → { hold: true|false, reason }   (blocks/permits erasure; audited)
GET  /api/privacy/retention                → list RetentionPolicy
PUT  /api/privacy/retention/{id}           → update window/basis/archive flag (audited)
```

#### Operations (resilience & self-auditing — Components 7, 8)
```
GET  /api/ops/dead-letters?status=&page=   → DeadLetterEvent list
POST /api/ops/dead-letters/{id}/replay     → re-enter ingestion (idempotent); audited
POST /api/ops/dead-letters/{id}/discard    → audited discard with reason
GET  /api/ops/reconciliation?shareId=      → ReconciliationScanRecord history + per-share coverage watermark
POST /api/ops/reconciliation/{shareId}     → trigger a reconciliation scan (202)
GET  /api/ops/audit-config?shareId=        → latest AuditConfigCheckRecord (SACL/policy health) per share
GET  /api/ops/app-audit?from=&to&page=     → AppAuditLog (who did what on the platform)
GET  /health/live                          → liveness (no auth)
GET  /health/ready                         → readiness: SQL, migrations, digest store, recent ledger verify (no auth)
```

### Web UI (Razor Pages + vanilla JS)

Single-page layout with sidebar navigation:

#### Sidebar
- Dashboard (default)
- Monitored servers (watcher instances + health)
- Monitored shares (manage shares)
- ML intelligence summary (full analytics page)
- Event log management (scrub controls)
- Security & integrity (ledger verification + SQL audit + app audit log)
- Privacy (GDPR — data subject requests, retention, legal holds; Component 10.8)
- Operations (dead-letter queue, reconciliation coverage, SACL/audit-config health; Components 7–8)
- Settings

A persistent **ledger integrity badge** sits in the top header on every page: green shield = last verification passed, red shield (pulsing) = tamper detected. Clicking it opens the Security & integrity page.

#### Dashboard page
- **Connection status indicator** (green/yellow/red dot)
- **Server selector dropdown** — filter all data by file server (or "All servers")
- **Share selector dropdown** — filter all data by share (or "All shares"); when a server is selected, the share list narrows to that server's shares
- **Stats bar** — events today, breakdown by action (color counters), suspicious count (amber), high-risk count (red)
- **Filter bar** — file path search (debounced 300ms), action dropdown, username input, date range, risk level dropdown, "suspicious only" toggle, apply/clear buttons, export CSV button
- **Live event table** (styled per the console design system in Component 4b — pill badges, mono data, risk-colored row edge):
  - Columns: Timestamp (mono, local), Action (badge), File path (mono), User (mono), Server (mono), Share (mono), Risk (badge), Anomaly score (mono, tabular)
  - Action and risk badge colors follow the canonical mapping in Component 4b (Create→accent, Update→sky, Delete→red, Rename→amber; risk Low→slate, Medium→amber, High/Critical→red with Critical pulsing)
  - Each row's 3px left edge encodes its risk level; since suspicious events are always High/Critical, the red edge surfaces them (no separate suspicious border)
  - New rows flash in at the top (`.is-new`, ~1.8s fade from accent tint); click a row to select it and populate the key/value detail panel
  - Auto-scroll when at top; "X new events" banner when scrolled down
  - Pagination for historical data

#### Monitored servers page
- Card or table per registered watcher/server: DisplayName, MachineName, health badge (Online=green / Offline=red / Disabled=gray), last heartbeat (relative time), watcher version, IP address, share count, events today, last scrub time, and an **"Enable File Share Auditing"** toggle (client-IP enrichment, off by default — see GPO_AUDIT_CONFIGURATION.md Phase 1b for the matching OS-level step)
- Live health updates via `ServerHealthChanged` / `ServersUpdated` SignalR messages
- Enable/disable toggle per server (disabling stops that server's monitoring)
- Rename action
- Remove action (only enabled when a server is Offline; explains historical events remain in the ledger)
- Offline servers surface a warning banner at the top of the dashboard ("Server FILESRV02 has not reported in 4 minutes — file activity on its shares is not being captured")

#### Monitored shares page
- **Grouped by server**: shares are listed under collapsible server headers, so it is clear which file server hosts each share
- Table per share: DisplayName, UNC Path, Owning server, Enabled toggle, Event count, Last event time
- "Add share" button → modal form: **server selector (required)**, UNC path, display name, include subdirectories toggle, file filter, exclude patterns. The server dropdown lists registered, enabled servers; a share cannot be created without choosing the server that hosts it.
- "Test connection" button per share
- Edit/delete actions per share
- Inline enable/disable toggle that takes effect immediately

#### Security & integrity page
- **Ledger verification panel**: current status (last verified time, pass/fail, digest source), next scheduled verification, full-width "Verify ledger now" button. On success show a green confirmation; on failure show a prominent red tamper alert with the failure detail and timestamp.
- **Verification history table**: timestamp, result, trigger type, digest source, duration
- **SQL Server Audit status**: target (Security log / file), on-failure mode, confirmation that the audit specification is enabled
- Explanatory text: what append-only ledger guarantees, where digests are stored, and why this means the audit trail cannot be silently altered

#### ML intelligence summary page

This is the primary intelligence dashboard. It consumes `/api/ml/summary` and renders all ML-derived insights in a dense, scannable layout. Use Chart.js (loaded from CDN) for all web charts. Auto-refresh data every 60 seconds. All charts respond to the global server and share selectors (filter by server, by share, or show all).

**Row 1 — Overview counter cards** (horizontal row of 6 cards):
- Total events today (with ±% change from yesterday, green=down red=up)
- Suspicious events today (amber background)
- Critical risk events today (red background, pulsing if > 0)
- High risk events today (orange background)
- Unique active users today
- Active monitored shares

**Row 2 — Event volume timeline** (full-width area chart):
- X-axis: hours (last 24h by default, toggle to 48h/7d)
- Y-axis: event count
- Two overlaid series: actual events (solid blue fill) and ML forecast (dashed gray line)
- Suspicious events overlaid as orange dots/markers
- Anomaly threshold drawn as a horizontal reference line
- Tooltip on hover showing exact counts per hour
- Use Chart.js `type: 'line'` with `fill: true` for the area

**Row 3 — Two charts side by side**:

Left: **Risk distribution** (donut chart):
- Segments: Low (gray), Medium (amber), High (red), Critical (dark red)
- Center text: total events
- Legend below with counts and percentages
- Use Chart.js `type: 'doughnut'`

Right: **Action breakdown** (horizontal bar chart):
- Bars: Create, Update, Delete, Rename
- Each bar split into normal (action color) and suspicious (amber overlay)
- Use Chart.js `type: 'bar'` with `indexAxis: 'y'` and stacked datasets

**Row 4 — Two panels side by side**:

Left: **Top risky users** (sortable table):
- Columns: User, Events today, Suspicious count, Avg anomaly score (progress bar 0–1), Deviation from baseline (%), Highest risk level (badge)
- Sorted by anomaly score descending by default
- Click username → filter main dashboard to that user
- Top 10, with "View all" link

Right: **Anomaly score timeline** (line chart):
- X-axis: time (15-minute buckets, last 24h)
- Y-axis: anomaly score (0–1)
- Two series: average score (blue line), max score (light blue area fill)
- Threshold line (red dashed horizontal)
- Points above threshold highlighted with red dots
- Use Chart.js `type: 'line'`

**Row 5 — Two panels side by side**:

Left: **File type risk analysis** (horizontal bar chart):
- Bars per file extension (top 15 by event count)
- Bar color intensity maps to average risk score (gray→amber→red gradient via per-bar background colors)
- Show high-risk event count as label at bar end
- Use Chart.js `type: 'bar'` with `indexAxis: 'y'`

Right: **Activity heatmap** (day × hour grid):
- 7 rows (Mon–Sun) × 24 columns (00–23)
- Cell color intensity = event count (white→blue gradient)
- Cell border highlight (red) if average anomaly score > threshold
- Tooltip shows exact event count and avg anomaly score
- Implement as an HTML `<table>` with inline background-color styles (Chart.js doesn't natively support heatmaps) or use Chart.js matrix plugin from CDN

**Row 6 — Share activity comparison** (grouped bar chart, full width):
- One group per share
- Two bars per group: total events today (blue), suspicious events today (amber)
- Share name on X-axis
- Use Chart.js `type: 'bar'`

**Row 7 — Model health panel** (card layout):
- Card per model (Anomaly Detection, Risk Classification)
- Each card shows: status badge (Active=green, Training=blue, Stale=amber, NoModel=gray), last trained date, training event count, accuracy metric, next scheduled retrain
- "Retrain all models now" button (posts to `/api/ml/retrain`, shows spinner, disables until complete)

**Row 8 — Recent ML alerts** (compact table):
- Last 10 alerts with timestamp, severity, description, affected user, affected file
- "View all alerts" link → paginated alert list

All charts must use the same color palette consistently: blue for normal activity, amber/orange for suspicious, red for high-risk/critical, gray for low-risk/baseline. Use CSS variables where possible for dark mode compatibility.

#### Event log management page
- **Per-server scrub status grid**: one row per file server showing last scrub time, events scrubbed last run, and a per-server "Scrub now" button
- Global "Scrub all servers now" button
- Scrub interval configuration (number input + save) and auto-scrub enable/disable toggle (applies as the default pushed to all watchers)
- Confirmation dialog on any scrub action ("This will permanently remove matched audit entries from the Windows Security Event Log on the selected server(s). The SQL database — which is tamper-evident via ledger — remains the authoritative audit trail. Continue?")
- Scrub history table (date, server, events processed, events scrubbed, duration, trigger type), filterable by server

### SignalR client (JavaScript)

```javascript
const connection = new signalR.HubConnectionBuilder()
    .withUrl("/hubs/audit")
    .withAutomaticReconnect([0, 2000, 5000, 10000, 30000])
    .build();

connection.on("ReceiveAuditEvent", (event) => { /* prepend to table, apply filters */ });
connection.on("ReceiveAuditBatch", (events) => { /* prepend batch */ });
connection.on("ReceiveAlert", (alert) => { /* show toast notification */ });
connection.on("SharesUpdated", (shares) => { /* refresh share dropdown and shares page */ });
connection.on("ScrubCompleted", (status) => { /* update scrub status display */ });

connection.onreconnecting(() => { /* yellow indicator */ });
connection.onreconnected(() => { /* green indicator, re-fetch missed events */ });
connection.onclose(() => { /* red indicator */ });

connection.start();
```

---

## Component 4b: Console design system (canonical web UI theme)

This section is the authoritative visual specification for the web UI. Where any earlier per-page note lists specific colors, it defers to the mappings here. Implement these tokens and components once in `wwwroot/css/theme.css` and reuse across every page. The aesthetic is a **dark-first operator console**: a single steady teal carries all chrome and controls; four reserved severity colors (red, amber, sky, slate) encode meaning only — never decoration. Data is set in monospace for scanning and alignment; chrome is a humanist sans.

### Theming model

- **Dark is the default.** A light theme is available via a toggle in the header. The chosen theme persists in `localStorage` under the key `sfam-theme` (values `dark` | `light`).
- **No flash of wrong theme.** A tiny inline script in the `<head>` (before any stylesheet) reads `localStorage` and sets `document.documentElement.dataset.theme` synchronously:
  ```html
  <script>
    (function () {
      try { var t = localStorage.getItem('sfam-theme');
        document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
      } catch (e) { document.documentElement.setAttribute('data-theme', 'dark'); }
    })();
  </script>
  ```
- All colors are CSS custom properties defined under `:root` (dark) and `[data-theme="light"]`. Components reference variables only — never hard-coded hex — so both themes work from one rule set.
- Honor `@media (prefers-reduced-motion: reduce)` — disable the LIVE pulse, row flash, sparkline, and refresh-progress animations.

### Design tokens

Define exactly these custom properties. Dark values under `:root`, light values under `[data-theme="light"]`.

| Token | Role | Dark | Light |
|-------|------|------|-------|
| `--bg` | app background | `#0a0f14` | `#eef2f4` |
| `--surface` | panels, header | `#0f1820` | `#ffffff` |
| `--surface-2` | insets, hover, stat cards | `#14202a` | `#f4f8f9` |
| `--elev` | elevated surface | `#172734` | `#ffffff` |
| `--border` | default 1px borders | `#21323d` | `#d6dee3` |
| `--border-soft` | row dividers | `#1a2832` | `#e7eef1` |
| `--text` | primary text / data | `#e2ecf2` | `#16222b` |
| `--muted` | secondary text, labels | `#8198a6` | `#566671` |
| `--faint` | tertiary hints | `#5d7180` | `#8696a0` |
| `--accent` | teal — chrome, Create, links | `#2dd4bf` | `#0f766e` |
| `--accent-ink` | text on accent fill | `#06231f` | `#ffffff` |
| `--accent-soft` | accent tint (badges, active nav) | `#123734` | `#dcefec` |
| `--err` | Critical / High risk, Delete | `#f87171` | `#d11a2a` |
| `--warn` | Medium risk, Rename | `#f5b94a` | `#a8650a` |
| `--info` | sky — Update | `#4cb7e8` | `#0b6ea8` |
| `--debug` | slate — Low risk | `#8092a0` | `#5a6b75` |
| `--err-bg` | Critical/High/Delete tint | `#2a1417` | `#fbeaec` |
| `--warn-bg` | Medium/Rename tint | `#2a2010` | `#f8efdd` |
| `--info-bg` | Update tint | `#0e2533` | `#e3f0f8` |
| `--debug-bg` | Low tint | `#1a2530` | `#eef2f4` |

Typography tokens:
- `--mono`: `ui-monospace, "SF Mono", SFMono-Regular, "JetBrains Mono", "Cascadia Code", Menlo, Consolas, monospace`
- `--sans`: `ui-sans-serif, system-ui, -apple-system, "Segoe UI", Roboto, Helvetica, Arial, sans-serif`

### Typography rules

- **Chrome (nav, headings, buttons, labels) uses `--sans`. All data uses `--mono`** — timestamps, file paths, usernames, server/share names, scores, IDs, ledger hashes.
- Any column of numbers uses `font-variant-numeric: tabular-nums` so digits align.
- Display heading ~30px/680 weight, -0.025em tracking; section heading 16px/650; body 14px/400.
- Mono micro-labels (stat keys, panel headers, nav section headers) are 10.5px, uppercase, letter-spacing ~0.12em, color `--muted`/`--faint`.

### Canonical color semantics (do not deviate)

Two independent encodings — keep them visually distinct so a row reads at a glance:

**Action badge color** (the operation):
- Create → `--accent` text on `--accent-soft`
- Update → `--info` text on `--info-bg`
- Delete → `--err` text on `--err-bg`
- Rename → `--warn` text on `--warn-bg`

**Risk** (the ML risk level) is encoded twice on each log row — as a badge and as the row's left edge:
- Low → `--debug` (badge on `--debug-bg`; row left edge `--debug`)
- Medium → `--warn` (badge on `--warn-bg`; row left edge `--warn`)
- High → `--err` (badge on `--err-bg`; row left edge `--err`)
- Critical → `--err`, with the badge's status dot pulsing; row left edge `--err`

Because suspicious events are always High or Critical, the red left edge already surfaces them — there is no separate "suspicious" border color. The anomaly score cell is tinted to match the risk (`--err` for High/Critical, `--warn` for Medium, `--muted` for Low).

### Components

Build these as reusable classes in `theme.css`:

- **Severity/action badge** — pill (`border-radius: 999px`), `--mono` 11px/600, a 6px status dot + label, foreground = the semantic color, background = its matching `*-bg` tint. The Critical dot animates with a soft `--err` ring pulse.
- **Stat card** — `--surface-2` fill, 1px `--border`, a 3px colored left edge encoding the metric (Events today → `--accent`; Suspicious → `--warn`; High risk → `--err`; Servers online → `--info`), a mono uppercase key, and a large tabular-nums value (~25px/680).
- **Log row** — 3px transparent left border that takes the risk color; hover fills `--surface-2`; a `.is-new` class plays a ~1.8s flash from `--accent-soft` to transparent when an event streams in; clicking a row selects it (fills `--surface-2`) and populates the detail panel. Newest rows insert at the top; cap the rendered set (e.g. ~50) and trim the oldest.
- **Detail panel (key/value)** — `--surface-2` inset, responsive `auto-fit` grid of mono key/value pairs for the selected event: event id, timestamp, user, action, full UNC path, server, share, risk level, anomaly score, and **ledger transaction id** (surfacing the tamper-evident record).
- **LIVE indicator** — mono uppercase `LIVE` in `--accent` with a 9px pulsing dot; reflects SignalR connection state (steady when connected, and per the reconnect handlers a degraded color when reconnecting/closed).
- **Ledger integrity badge** — the header shield from the spec, rendered here as an `--accent`/`--accent-soft` pill ("LEDGER OK") when verification passes; switches to an `--err` treatment on a tamper alert.
- **Refresh progress** — a 2px `--border-soft` track with an `--accent` fill that animates 0→100% over the refresh cadence (paused state stops the animation; ties to the Pause control).
- **Arrivals sparkline** — a thin row of `--accent` bars; bars for High/Critical arrivals render in `--err`. One bar pushes on each incoming event; the oldest is dropped.
- **Header** — sticky, `--surface` at ~86% with `backdrop-filter: blur(8px)`, holding the logo + title, the LIVE indicator, the ledger badge, the signed-in user chip, and the theme toggle (sun/moon).
- **Controls** — search field (icon inset, `--accent` focus ring over `--accent-soft`), select menus, a switch-style "suspicious only" toggle, and a Pause/Resume button that halts both the live feed and the refresh-progress animation.

### Notes for implementers

- This theme governs every web page (dashboard, servers, shares, ML intelligence summary, event log, security & integrity). Chart.js charts on the ML page must pull their series colors from these same tokens (read the CSS variables at runtime) so light/dark and the action/risk semantics stay consistent.
- A complete, self-contained reference implementation of this theme (the dashboard rendered with these exact tokens and components, including the working light/dark toggle and the streaming feed) is delivered alongside the spec as `audit-console-themed.html` and mirrored in `docs/design-system.md`. Treat it as the visual source of truth for the web UI.

### Complete `wwwroot/css/theme.css` (paste directly)

Create `wwwroot/css/theme.css` with exactly this content. Every page references it; nothing here is illustrative — it is the file.

```css
:root{
  --bg:#0a0f14; --surface:#0f1820; --surface-2:#14202a; --elev:#172734;
  --border:#21323d; --border-soft:#1a2832;
  --text:#e2ecf2; --muted:#8198a6; --faint:#5d7180;
  --accent:#2dd4bf; --accent-ink:#06231f; --accent-soft:#123734;
  --err:#f87171; --warn:#f5b94a; --info:#4cb7e8; --debug:#8092a0;
  --err-bg:#2a1417; --warn-bg:#2a2010; --info-bg:#0e2533; --debug-bg:#1a2530;
  --mono:ui-monospace,"SF Mono",SFMono-Regular,"JetBrains Mono","Cascadia Code",Menlo,Consolas,monospace;
  --sans:ui-sans-serif,system-ui,-apple-system,"Segoe UI",Roboto,Helvetica,Arial,sans-serif;
  --shadow:0 1px 0 rgba(255,255,255,.02),0 10px 30px rgba(0,0,0,.4);
}
[data-theme="light"]{
  --bg:#eef2f4; --surface:#ffffff; --surface-2:#f4f8f9; --elev:#ffffff;
  --border:#d6dee3; --border-soft:#e7eef1;
  --text:#16222b; --muted:#566671; --faint:#8696a0;
  --accent:#0f766e; --accent-ink:#ffffff; --accent-soft:#dcefec;
  --err:#d11a2a; --warn:#a8650a; --info:#0b6ea8; --debug:#5a6b75;
  --err-bg:#fbeaec; --warn-bg:#f8efdd; --info-bg:#e3f0f8; --debug-bg:#eef2f4;
  --shadow:0 1px 2px rgba(16,24,32,.06),0 10px 30px rgba(16,24,32,.07);
}
*{box-sizing:border-box}
html,body{margin:0}
body{background:var(--bg);color:var(--text);font-family:var(--sans);font-size:14px;line-height:1.5;-webkit-font-smoothing:antialiased}

/* header */
header.bar{position:sticky;top:0;z-index:6;display:flex;align-items:center;gap:16px;
  padding:12px 20px;background:color-mix(in srgb,var(--surface) 86%,transparent);
  backdrop-filter:blur(8px);border-bottom:1px solid var(--border)}
.brand{display:flex;align-items:center;gap:11px;min-width:0}
.logo{width:30px;height:30px;border-radius:8px;background:var(--accent-soft);color:var(--accent);
  display:flex;align-items:center;justify-content:center;flex:none}
.logo svg{width:17px;height:17px}
header h1{margin:0;font-size:15px;font-weight:650;letter-spacing:-.01em}
header .sub{font-family:var(--mono);font-size:11px;color:var(--faint)}
.live{display:inline-flex;align-items:center;gap:8px;font-family:var(--mono);font-size:11px;
  letter-spacing:.14em;color:var(--accent);font-weight:600}
.live .dot{width:9px;height:9px;border-radius:50%;background:var(--accent);animation:pulse 2.4s ease-out infinite}
@keyframes pulse{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--accent) 55%,transparent)}
  70%{box-shadow:0 0 0 7px transparent}100%{box-shadow:0 0 0 0 transparent}}
.spacer{flex:1}
.pill{display:inline-flex;align-items:center;gap:7px;height:30px;padding:0 11px;border-radius:8px;
  font-family:var(--mono);font-size:11px;letter-spacing:.08em;border:1px solid var(--border)}
.pill.ok{color:var(--accent);background:var(--accent-soft);border-color:transparent}
.pill.alert{color:var(--err);background:var(--err-bg);border-color:transparent}
.pill svg{width:14px;height:14px}
.user{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted)}
.avatar{width:26px;height:26px;border-radius:50%;background:var(--surface-2);border:1px solid var(--border);
  display:inline-flex;align-items:center;justify-content:center;font-family:var(--mono);font-size:10px;color:var(--text)}
.ctrl{display:inline-flex;align-items:center;gap:7px;height:34px;padding:0 12px;background:var(--surface-2);
  border:1px solid var(--border);border-radius:8px;color:var(--text);font:inherit;font-size:13px;cursor:pointer}
.ctrl:hover{border-color:var(--accent)}
.ctrl:focus-visible{outline:2px solid var(--accent);outline-offset:1px}
.ctrl.icon-only{padding:0;width:34px;justify-content:center}
.ctrl .ico{width:15px;height:15px;color:var(--muted)}

/* app shell */
.shell{display:flex;align-items:stretch;min-height:calc(100vh - 55px)}
nav.side{width:212px;flex:none;border-right:1px solid var(--border);padding:14px 12px;
  position:sticky;top:55px;align-self:flex-start;height:calc(100vh - 55px)}
.nav-sec{font-family:var(--mono);font-size:10px;letter-spacing:.14em;text-transform:uppercase;
  color:var(--faint);margin:6px 8px 8px}
.nav-item{display:flex;align-items:center;gap:10px;padding:8px 10px;border-radius:8px;color:var(--muted);
  font-size:13px;cursor:pointer;margin-bottom:2px;text-decoration:none}
.nav-item svg{width:16px;height:16px;flex:none}
.nav-item:hover{background:var(--surface-2);color:var(--text)}
.nav-item.active{background:var(--accent-soft);color:var(--accent);font-weight:600}
main.main{flex:1;min-width:0;padding:20px 24px 80px}
.inner{max-width:1180px;margin:0 auto}

.page-head{display:flex;align-items:center;gap:12px;flex-wrap:wrap;margin-bottom:18px}
.page-head h2{margin:0;font-size:20px;font-weight:650;letter-spacing:-.02em}
.ph-spacer{flex:1}
select.ctrl{appearance:none;padding-right:28px;background-image:
  linear-gradient(45deg,transparent 50%,var(--muted) 50%),linear-gradient(135deg,var(--muted) 50%,transparent 50%);
  background-position:calc(100% - 15px) 15px,calc(100% - 10px) 15px;background-size:5px 5px,5px 5px;background-repeat:no-repeat}

/* stat cards */
.stats{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));gap:12px;margin-bottom:14px}
.stat{background:var(--surface-2);border:1px solid var(--border);border-radius:10px;
  padding:12px 14px;position:relative;overflow:hidden}
.stat .k{font-family:var(--mono);font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--muted)}
.stat .v{font-size:25px;font-weight:680;letter-spacing:-.02em;font-variant-numeric:tabular-nums;margin-top:2px}
.stat::before{content:"";position:absolute;left:0;top:0;bottom:0;width:3px;background:var(--faint)}
.stat.total::before{background:var(--accent)}
.stat.error::before{background:var(--err)} .stat.error .v{color:var(--err)}
.stat.warn::before{background:var(--warn)}  .stat.warn .v{color:var(--warn)}
.stat.info::before{background:var(--info)}  .stat.info .v{color:var(--info)}

/* badges — actions + risk share one pill style, color encodes meaning */
.badge{display:inline-flex;align-items:center;gap:6px;font-family:var(--mono);font-size:11px;font-weight:600;
  padding:3px 9px;border-radius:999px;white-space:nowrap}
.badge .bd{width:6px;height:6px;border-radius:50%}
.b-Create{color:var(--accent);background:var(--accent-soft)} .b-Create .bd{background:var(--accent)}
.b-Update{color:var(--info);background:var(--info-bg)} .b-Update .bd{background:var(--info)}
.b-Delete{color:var(--err);background:var(--err-bg)} .b-Delete .bd{background:var(--err)}
.b-Rename{color:var(--warn);background:var(--warn-bg)} .b-Rename .bd{background:var(--warn)}
.b-Low{color:var(--debug);background:var(--debug-bg)} .b-Low .bd{background:var(--debug)}
.b-Medium{color:var(--warn);background:var(--warn-bg)} .b-Medium .bd{background:var(--warn)}
.b-High{color:var(--err);background:var(--err-bg)} .b-High .bd{background:var(--err)}
.b-Critical{color:var(--err);background:var(--err-bg)} .b-Critical .bd{background:var(--err);animation:critdot 1.8s ease-out infinite}
@keyframes critdot{0%{box-shadow:0 0 0 0 color-mix(in srgb,var(--err) 60%,transparent)}
  70%{box-shadow:0 0 0 6px transparent}100%{box-shadow:0 0 0 0 transparent}}

.breakdown{display:flex;gap:8px;flex-wrap:wrap;margin-bottom:16px}
.breakdown .badge .n{color:var(--text);font-weight:600}

/* controls */
.controls{display:flex;align-items:center;gap:10px;flex-wrap:wrap;margin-bottom:14px}
.search{position:relative;flex:1;min-width:200px;max-width:420px}
.search input{width:100%;height:36px;padding:0 12px 0 36px;background:var(--bg);border:1px solid var(--border);
  border-radius:9px;color:var(--text);font:inherit;font-size:13.5px}
.search input:focus{outline:none;border-color:var(--accent);box-shadow:0 0 0 3px var(--accent-soft)}
.search input::placeholder{color:var(--faint)}
.search .si{position:absolute;left:11px;top:50%;transform:translateY(-50%);width:15px;height:15px;color:var(--faint)}
.toggle{display:inline-flex;align-items:center;gap:8px;font-size:12.5px;color:var(--muted);cursor:pointer;user-select:none}
.toggle input{position:absolute;opacity:0;width:0;height:0}
.toggle .tk{width:34px;height:19px;border-radius:999px;background:var(--surface-2);border:1px solid var(--border);
  position:relative;transition:background .15s,border-color .15s}
.toggle .tk::after{content:"";position:absolute;top:2px;left:2px;width:13px;height:13px;border-radius:50%;
  background:var(--faint);transition:transform .15s,background .15s}
.toggle input:checked + .tk{background:var(--accent-soft);border-color:transparent}
.toggle input:checked + .tk::after{transform:translateX(15px);background:var(--accent)}
.refresh{display:flex;flex-direction:column;gap:5px;min-width:120px}
.refresh .rl{font-family:var(--mono);font-size:9.5px;letter-spacing:.12em;text-transform:uppercase;color:var(--faint)}
.progress{height:2px;background:var(--border-soft);border-radius:2px;overflow:hidden}
.progress .fill{height:100%;width:0;background:var(--accent);opacity:.8;animation:refill 3.5s linear infinite}
.progress.paused .fill{animation-play-state:paused}
@keyframes refill{from{width:0}to{width:100%}}
.spark{display:flex;align-items:flex-end;gap:2px;height:30px}
.spark .b{width:4px;min-height:2px;background:var(--accent);opacity:.5;border-radius:1px}
.spark .b.hot{background:var(--err);opacity:.85}

.newbanner{display:inline-flex;align-items:center;gap:7px;font-family:var(--mono);font-size:11px;
  color:var(--accent);background:var(--accent-soft);border:none;border-radius:8px;padding:6px 11px;
  cursor:pointer;margin-bottom:10px;letter-spacing:.06em}
.newbanner svg{width:13px;height:13px}
.newbanner[hidden]{display:none}

/* table */
.panel{border:1px solid var(--border);border-radius:12px;background:var(--surface);overflow:hidden}
.panel .ph{padding:11px 16px;border-bottom:1px solid var(--border-soft);font-family:var(--mono);
  font-size:11px;letter-spacing:.1em;text-transform:uppercase;color:var(--muted)}
table{width:100%;border-collapse:collapse;font-size:13px;table-layout:fixed}
thead th{text-align:left;font-family:var(--mono);font-weight:600;font-size:10.5px;letter-spacing:.1em;
  text-transform:uppercase;color:var(--muted);background:var(--surface);border-bottom:1px solid var(--border);
  padding:10px 12px;white-space:nowrap}
tbody td{padding:9px 12px;border-bottom:1px solid var(--border-soft);vertical-align:middle;
  overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
tbody tr.row{border-left:3px solid transparent;cursor:pointer}
tbody tr.row:hover{background:var(--surface-2)}
tbody tr.row.sel{background:var(--surface-2)}
tr.row.lvl-Critical{border-left-color:var(--err)} tr.row.lvl-High{border-left-color:var(--err)}
tr.row.lvl-Medium{border-left-color:var(--warn)} tr.row.lvl-Low{border-left-color:var(--debug)}
tr.row.is-new{animation:flashrow 1.8s ease-out}
@keyframes flashrow{0%{background:var(--accent-soft)}100%{background:transparent}}
.c-time{font-family:var(--mono);color:var(--muted);font-variant-numeric:tabular-nums}
.c-path,.c-user{font-family:var(--mono);font-size:12.5px;color:var(--text)}
.c-srv,.c-share{font-family:var(--mono);font-size:12px;color:var(--muted)}
.score{font-family:var(--mono);text-align:right;font-variant-numeric:tabular-nums;color:var(--muted)}
.score.r-Medium{color:var(--warn)} .score.r-High{color:var(--err)} .score.r-Critical{color:var(--err)}
.tfoot{display:flex;align-items:center;justify-content:space-between;padding:11px 14px;
  border-top:1px solid var(--border-soft);font-family:var(--mono);font-size:11.5px;color:var(--faint)}

/* detail key/value panel */
.detail{margin-top:16px}
.detail .dh{font-family:var(--mono);font-size:10.5px;letter-spacing:.12em;text-transform:uppercase;
  color:var(--muted);margin-bottom:9px;display:flex;align-items:center;gap:9px}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(190px,1fr));gap:11px 24px;
  background:var(--surface-2);border:1px solid var(--border-soft);border-radius:10px;padding:15px 17px}
.kv .pk{font-family:var(--mono);font-size:10px;letter-spacing:.1em;text-transform:uppercase;color:var(--faint)}
.kv .pv{font-family:var(--mono);font-size:12.5px;color:var(--text);word-break:break-word;margin-top:2px}

@media (prefers-reduced-motion:reduce){*{animation:none!important}}
@media (max-width:900px){nav.side{display:none}.stats{grid-template-columns:repeat(2,1fr)}}
```

### Theme bootstrap + toggle (paste into `_Layout.cshtml` / `site.js`)

In `_Layout.cshtml`, before any stylesheet, place the no-flash bootstrap so the saved theme is applied before first paint:

```html
<script>
  (function () {
    try { var t = localStorage.getItem('sfam-theme');
      document.documentElement.setAttribute('data-theme', t === 'light' ? 'light' : 'dark');
    } catch (e) { document.documentElement.setAttribute('data-theme', 'dark'); }
  })();
</script>
```

The toggle handler (in `site.js`), wired to the header sun/moon button:

```javascript
(function () {
  var btn = document.getElementById('themeBtn');
  if (!btn) return;
  function theme() { return document.documentElement.getAttribute('data-theme') || 'dark'; }
  btn.addEventListener('click', function () {
    var next = theme() === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('sfam-theme', next); } catch (e) {}
  });
})();
```

The live-feed wiring (SignalR `ReceiveAuditEvent` → build a `tr.row.lvl-{Risk}`, prepend, add `.is-new`, trim, update counters, push a sparkline bar, populate the detail panel on row click) is demonstrated end-to-end in `audit-console-themed.html`; port that logic into `site.js`, replacing the demo `setInterval` with the hub callbacks already specified in the SignalR client section.

---

## Component 5: iPad App (`ios/SmbFileAuditMonitor`)

### Overview

A native SwiftUI iPad app that connects to the ASP.NET Core backend via REST API and SignalR, providing real-time file audit monitoring for AD administrators on the go. Optimized for iPad's larger screen with multi-column layouts.

### Tech stack

- Swift 5.9+, SwiftUI
- **Swift Charts** (Apple's native `Charts` framework) for all data visualizations
- Minimum deployment: iPadOS 17.0
- SignalR client: `SignalR-Client-Swift` package (Microsoft's official Swift SignalR client) via SPM
- Networking: `URLSession` with async/await
- Auth: JWT stored in Keychain via `Security` framework
- Local storage: SwiftData for caching recent events offline

### Visual parity with the web console

The iPad app mirrors the **color semantics** defined in Component 4b so the two clients read identically: actions map Create→teal/accent, Update→sky, Delete→red, Rename→amber; risk maps Low→slate, Medium→amber, High/Critical→red (Critical pulses). Define these as a small SwiftUI `Color` palette (asset catalog or a `Theme` enum) with both light and dark variants, and let it drive badges, Swift Charts series colors, and the risk-colored row accent. Light/dark follows the system appearance (`@Environment(\.colorScheme)`) rather than an in-app toggle; dark is the expected default for operator use. The exact hex values are the dark/light token pairs in the Component 4b table.

### Authentication flow

1. App launches → check Keychain for valid JWT
2. If no token or expired → show login screen:
   - Username field (pre-filled with last used; accepts UPN `user@lab.local` / `user@ap-architekten.local` **or** down-level `LAB\user` — never parse the domain, normalise to SID server-side per Component 0.2)
   - Password field (secure)
   - Server URL field (configurable, stored in UserDefaults)
   - "Sign in" button
3. POST to `/api/auth/login`, receive JWT
4. Store token in Keychain
5. On 401 responses, clear token and return to login
6. Background token refresh 30 minutes before expiry

### Screens

#### 1. Login screen
- Clean branded login form
- Server URL configuration
- Error display for auth failures
- "Remember me" toggle (stores username, never password)

#### 2. Live feed (main screen)
- **Mini sparkline strip** at the top: a compact `Chart` (height: 60) showing event volume for the last 4 hours as an `AreaMark` with suspicious events as orange `PointMark` overlays. Updates in real-time via SignalR. Tap to navigate to full ML insights.
- Full-width live event table/list
- Each row: timestamp, action icon+badge, file path (truncated with full path on tap), username, server name, share name, risk badge
- New events appear at top with subtle animation
- Pull-to-refresh for manual reload
- **Server filter bar** at top (horizontal scrolling pills for each file server + "All")
- Share filter bar (horizontal scrolling pills; narrows to the selected server's shares)
- Action filter (segmented control: All | Create | Update | Delete)
- Risk filter (segmented control: All | Suspicious | High Risk)
- Tap row → slide-over detail panel showing originating server

#### 3. Servers (file server health)
- List of registered watcher instances with live health badges (Online=green, Offline=red, Disabled=gray)
- Each row: display name, machine name, last heartbeat (relative), watcher version, share count, events today, last scrub time
- Live updates via `ServerHealthChanged` / `ServersUpdated`
- Swipe to enable/disable a server
- A red banner appears at the top of the app if any server is Offline
- Tap server → detail with its shares and recent activity

#### 4. Shares management
- Grouped by server (section header per file server)
- List of monitored shares with status indicators (green=enabled, gray=disabled)
- Swipe to disable/enable
- "+" button to add new share (sheet with form fields, **including a required server picker**)
- Tap share → edit sheet
- Pull-to-refresh

#### 5. ML insights (Swift Charts dashboard)

This screen consumes `/api/ml/summary` and renders all intelligence data using Apple's native Swift Charts framework (`import Charts`). Use `ScrollView` with `LazyVGrid` for the card/chart layout. All charts animate on data load using `.chartYScale` and `.chartXScale` animations. Respect dynamic type and dark mode.

**Overview counters strip** (horizontal `ScrollView` of `GroupBox` cards):
- Total events today with trend arrow (↑/↓ vs yesterday)
- Suspicious events (amber tint)
- Critical events (red tint, `symbolEffect(.pulse)` if > 0)
- Unique users today
- Implement as a reusable `CounterCard` view

**Event volume timeline** (full-width `Chart`):
```swift
Chart {
    ForEach(hourlyData) { item in
        AreaMark(
            x: .value("Hour", item.hour),
            y: .value("Events", item.totalEvents)
        )
        .foregroundStyle(.blue.opacity(0.3))
        .interpolationMethod(.catmullRom)

        LineMark(
            x: .value("Hour", item.hour),
            y: .value("Events", item.totalEvents)
        )
        .foregroundStyle(.blue)
        .interpolationMethod(.catmullRom)
    }

    // ML forecast overlay
    ForEach(hourlyData.filter { $0.forecastedEvents != nil }) { item in
        LineMark(
            x: .value("Hour", item.hour),
            y: .value("Forecast", item.forecastedEvents!)
        )
        .foregroundStyle(.gray)
        .lineStyle(StrokeStyle(dash: [5, 3]))
    }

    // Suspicious events as points
    ForEach(hourlyData.filter { $0.suspiciousEvents > 0 }) { item in
        PointMark(
            x: .value("Hour", item.hour),
            y: .value("Suspicious", item.suspiciousEvents)
        )
        .foregroundStyle(.orange)
        .symbolSize(40)
    }

    // Anomaly threshold reference line
    RuleMark(y: .value("Threshold", anomalyThreshold))
        .foregroundStyle(.red.opacity(0.5))
        .lineStyle(StrokeStyle(dash: [8, 4]))
        .annotation(position: .top, alignment: .trailing) {
            Text("Threshold").font(.caption2).foregroundStyle(.red)
        }
}
.chartXAxis { AxisMarks(values: .stride(by: .hour, count: 3)) }
.frame(height: 220)
```
- Segmented picker above chart to toggle 24h / 48h / 7d range
- Chart selection (tap to show tooltip via `.chartOverlay`)

**Risk distribution** (donut using `SectorMark`):
```swift
Chart(riskData) { item in
    SectorMark(
        angle: .value("Count", item.count),
        innerRadius: .ratio(0.6),
        angularInset: 1.5
    )
    .foregroundStyle(by: .value("Risk", item.riskLevel))
    .cornerRadius(4)
}
.chartForegroundStyleScale([
    "Low": .gray, "Medium": .orange, "High": .red, "Critical": Color(.systemRed)
])
```
- Center overlay text showing total count
- Legend below chart

**Action breakdown** (horizontal bar chart):
```swift
Chart(actionData) { item in
    BarMark(
        x: .value("Count", item.count),
        y: .value("Action", item.action)
    )
    .foregroundStyle(by: .value("Action", item.action))

    BarMark(
        x: .value("Suspicious", item.suspiciousCount),
        y: .value("Action", item.action)
    )
    .foregroundStyle(.orange.opacity(0.7))
}
.chartForegroundStyleScale([
    "Create": .green, "Update": .blue, "Delete": .red, "Rename": .orange
])
```

**Top risky users** (bar chart + list hybrid):
```swift
Chart(topUsers.prefix(10)) { user in
    BarMark(
        x: .value("Score", user.averageAnomalyScore),
        y: .value("User", user.userName)
    )
    .foregroundStyle(
        user.averageAnomalyScore > 0.75 ? .red :
        user.averageAnomalyScore > 0.5 ? .orange : .blue
    )
    .annotation(position: .trailing) {
        Text(String(format: "%.2f", user.averageAnomalyScore))
            .font(.caption2).foregroundStyle(.secondary)
    }
}
.chartXScale(domain: 0...1)
.frame(height: CGFloat(min(topUsers.count, 10)) * 36)
```
- Tap user bar → navigate to filtered live feed for that user

**Anomaly score timeline** (line chart with threshold):
```swift
Chart {
    ForEach(anomalyTimeline) { bucket in
        AreaMark(
            x: .value("Time", bucket.timestamp),
            yStart: .value("Avg", bucket.averageScore),
            yEnd: .value("Max", bucket.maxScore)
        )
        .foregroundStyle(.blue.opacity(0.15))

        LineMark(
            x: .value("Time", bucket.timestamp),
            y: .value("Avg", bucket.averageScore)
        )
        .foregroundStyle(.blue)
        .interpolationMethod(.catmullRom)

        // Red dots for spikes above threshold
        if bucket.maxScore > bucket.threshold {
            PointMark(
                x: .value("Time", bucket.timestamp),
                y: .value("Max", bucket.maxScore)
            )
            .foregroundStyle(.red)
            .symbolSize(30)
        }
    }

    RuleMark(y: .value("Threshold", anomalyThreshold))
        .foregroundStyle(.red.opacity(0.4))
        .lineStyle(StrokeStyle(dash: [6, 3]))
}
.chartYScale(domain: 0...1)
.frame(height: 200)
```

**File type risk** (horizontal bar chart):
```swift
Chart(fileTypeData.prefix(10)) { item in
    BarMark(
        x: .value("Events", item.totalEvents),
        y: .value("Extension", item.extension)
    )
    .foregroundStyle(
        item.averageRiskScore > 0.7 ? .red :
        item.averageRiskScore > 0.4 ? .orange : .blue.opacity(0.6)
    )
}
```

**Activity heatmap** (custom grid — Swift Charts does not have a native heatmap mark, so implement as a `LazyVGrid` of colored `RoundedRectangle` views):
```swift
LazyVGrid(columns: Array(repeating: GridItem(.fixed(28), spacing: 2), count: 24), spacing: 2) {
    ForEach(heatmapData) { cell in
        RoundedRectangle(cornerRadius: 3)
            .fill(heatColor(for: cell.eventCount))
            .frame(height: 28)
            .overlay(
                cell.averageAnomalyScore > threshold ?
                    RoundedRectangle(cornerRadius: 3).stroke(.red, lineWidth: 1.5) : nil
            )
    }
}
// Row labels (Mon–Sun) on leading edge, column headers (0–23) on top
```

**Share activity comparison** (grouped bar chart):
```swift
Chart(shareData) { share in
    BarMark(
        x: .value("Share", share.shareName),
        y: .value("Total", share.eventsToday)
    )
    .foregroundStyle(.blue)
    .position(by: .value("Type", "Total"))

    BarMark(
        x: .value("Share", share.shareName),
        y: .value("Suspicious", share.suspiciousToday)
    )
    .foregroundStyle(.orange)
    .position(by: .value("Type", "Suspicious"))
}
```

**Model health cards** (at bottom):
- Two `GroupBox` cards (Anomaly model, Risk model)
- Each shows: status badge (circle fill color), trained date, accuracy, training count, next retrain
- "Retrain now" button (async, shows `ProgressView` during request)

All charts should use `.chartScrollableAxes(.horizontal)` where the time range can exceed the visible area. Use `.sensoryFeedback(.impact, trigger:)` on interactive chart selections. Animate chart data transitions with `.animation(.easeInOut, value: chartData)`.

#### 6. Event log / scrub status
- **Per-server** scrub status (last scrub time + result for each file server)
- "Scrub now" per server and "Scrub all" buttons, each with a confirmation alert
- Scrub history list (filterable by server)
- Scrub interval display (read-only, configure on web)

#### 7. Security & integrity
- Ledger verification status card (last verified, pass/fail, digest source, next scheduled)
- "Verify ledger now" button (async, `ProgressView` while running)
- Verification history list
- A **critical full-screen alert** is presented immediately if a `LedgerTamperAlert` arrives over SignalR, regardless of which screen is active

#### 8. Settings
- Server URL
- Notification preferences
- Sign out

### iPad-specific layout

- Use `NavigationSplitView` for sidebar + detail layout on iPad
- Sidebar: Live Feed, Servers, Shares, ML Insights (Charts), Event Log, Security & Integrity, Settings
- A small ledger-integrity shield icon in the sidebar header (green/red) mirrors the web app badge
- Support multitasking (Split View, Slide Over)
- Support Stage Manager

### Real-time connection

```swift
import SignalRClient

class AuditSignalRService: ObservableObject {
    private var connection: HubConnection?
    @Published var connectionState: ConnectionState = .disconnected
    @Published var latestEvents: [FileAuditEventDto] = []

    func connect(serverUrl: String, token: String) {
        connection = HubConnectionBuilder(url: URL(string: "\(serverUrl)/hubs/audit")!)
            .withHttpConnectionOptions { options in
                options.accessTokenProvider = { token }
            }
            .withAutoReconnect()
            .build()

        connection?.on(method: "ReceiveAuditEvent", callback: { (event: FileAuditEventDto) in
            DispatchQueue.main.async { self.latestEvents.insert(event, at: 0) }
        })

        connection?.on(method: "ReceiveAlert", callback: { (alert: MlAlertDto) in
            // Show local notification
        })

        connection?.start()
    }
}
```

### Push notifications (optional enhancement)

If the app is in background, critical ML alerts (risk = "Critical") can be delivered via APNs. The backend sends push notifications via a configured APNs provider. Store device tokens via:
```
POST /api/devices/register
Body: { deviceToken, platform: "ios" }
```

### Offline support

- Cache the last 200 events locally using SwiftData
- Show cached data immediately on launch while fetching fresh data
- Show "Offline" banner when SignalR is disconnected
- Queue share management actions (add/enable/disable) and sync when reconnected

---

## Component 6: Database (`sql/init-database.sql`)

Generate a complete SQL script (targeting SQL Server 2022+) that:

1. **Creates the database `FileAuditDb` with `LEDGER = ON`** so the database ledger and automatic digest generation are active:
   ```sql
   CREATE DATABASE FileAuditDb
     WITH LEDGER = ON;
   ```
2. **Creates `FileAuditEvents` as an APPEND-ONLY LEDGER TABLE** — this is the tamper-evident core:
   ```sql
   CREATE TABLE dbo.FileAuditEvents
   (
       Id                bigint IDENTITY(1,1) NOT NULL,
       FilePath          nvarchar(1000) NOT NULL,
       Action            nvarchar(20)   NOT NULL,
       UserName          nvarchar(256)  NOT NULL,
       Timestamp         datetime2(3)   NOT NULL CONSTRAINT DF_FAE_Ts DEFAULT SYSUTCDATETIME(),
       OldFilePath       nvarchar(1000) NULL,
       MachineName       nvarchar(256)  NOT NULL,
       MonitoredShareId  int            NOT NULL,
       MonitoredServerId int            NOT NULL,
       CONSTRAINT PK_FileAuditEvents PRIMARY KEY CLUSTERED (Id),
       CONSTRAINT FK_FAE_Share  FOREIGN KEY (MonitoredShareId)  REFERENCES dbo.MonitoredShares(Id),
       CONSTRAINT FK_FAE_Server FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id)
   )
   WITH (
       LEDGER = ON (APPEND_ONLY = ON)
   );
   ```
   The engine rejects UPDATE/DELETE on this table. The system generates the ledger view (`dbo.FileAuditEvents_Ledger`) automatically. EF migrations must never ALTER this table — this script is the source of truth.
3. Creates `FileAuditEventScores` as a regular table (1:1 with FileAuditEvents) — optionally an **updatable** ledger table (`LEDGER = ON`) if score-change history must also be tamper-evident. Holds AnomalyScore, RiskLevel, IsSuspicious, ScoredAt, ModelVersion. PK = FileAuditEventId (also FK).
3a. Creates `DataSubjects` — the only table holding raw identity. Columns per the model; UNIQUE on `SubjectKey`; index on `Sid`. Seeds the reserved system subjects `UNKNOWN` and `SYSTEM`. This is a regular (mutable) table so identity can be crypto-shredded on erasure.
3b. Adds `FileAuditEvents.SubjectId` (FK → `DataSubjects`), `AttributionState`, `CorrelationConfidence`, and `EventKey` (with a UNIQUE constraint enforced in a pre-ledger staging step, since unique indexes interact with ledger DDL — dedupe before the ledger insert). `FileAuditEvents` carries no username column.
4. Creates `MonitoredServers`, `MonitoredShares` (incl. `LocalPath`, `Unresolved` flag), `EventLogScrubRecords`, `MlModelMetadata`, `LedgerVerificationRecords`, and `ScrubRequests` (the on-demand scrub dispatch table: Id, MonitoredServerId, RequestedAt, Status, TriggerType, CompletedAt).
4a. Creates the resilience/observability tables: `DeadLetterEvents`, `ReconciliationScanRecords`, `AuditConfigCheckRecords`, and `AppAuditLog` (append-only application audit of every privileged/privacy action — consider making this an append-only ledger table too).
4b. Creates the GDPR tables: `DataSubjectRequests` (DSAR/erasure tracking with statutory `DueAt`) and `RetentionPolicies` (enforced retention windows with documented legal basis).
5. Creates all indexes (see DbContext notes), including the per-server `IX_ServerId_Timestamp`.
6. Seeds nothing live by default — no enabled shares. (Servers self-register on watcher startup.)
7. Creates `usp_PurgeOldScores` — deletes rows from `FileAuditEventScores` (and operational records) older than `@RetentionDays` in batches of 10,000. **Does NOT delete from the ledger fact table.**
8. Creates `usp_ArchiveLedgerEvents` (opt-in, disabled by default) — verifies the ledger, exports rows older than the retention window plus covering digests to a target, and only then optionally rebuilds. Heavily commented with the caveat that the append-only ledger is normally retained in full.
9. Creates `usp_GetEventStats`, `usp_GetUserActivityProfile`, `usp_GetServerHealth` — read procs for dashboard, ML features, and server health (joining `FileAuditEventScores` via LEFT JOIN for ML fields).
10. **Configures SQL Server Audit + Database Audit Specification**:
    ```sql
    -- Server audit writing to the Windows Security log (or a write-once file target
    -- on a SEPARATE volume — never inside FileAuditDb itself):
    CREATE SERVER AUDIT FileAuditDb_Audit
      TO SECURITY_LOG
      WITH (ON_FAILURE = FAIL_OPERATION);   -- or SHUTDOWN for strictest posture
    ALTER SERVER AUDIT FileAuditDb_Audit WITH (STATE = ON);

    CREATE DATABASE AUDIT SPECIFICATION FileAuditDb_AuditSpec
      FOR SERVER AUDIT FileAuditDb_Audit
      ADD (SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::dbo BY public),
      ADD (SCHEMA_OBJECT_CHANGE_GROUP),
      ADD (DATABASE_PERMISSION_CHANGE_GROUP),
      ADD (DATABASE_PRINCIPAL_CHANGE_GROUP),
      ADD (FAILED_DATABASE_AUTHENTICATION_GROUP),
      ADD (SUCCESSFUL_DATABASE_AUTHENTICATION_GROUP)
      WITH (STATE = ON);
    ```
11. **Configures automatic ledger digest storage** to the **on-prem WORM** target via `ALTER DATABASE ... SET LEDGER_DIGEST_STORAGE_ENDPOINT` (with a `sys.sp_generate_database_ledger_digest` scheduled-job alternative). Cloud digest targets are out of scope.
12. Creates least-privilege roles and grants:
    - `role_watcher`: INSERT on `FileAuditEvents` + `FileAuditEventScores`, EXECUTE on ingestion/heartbeat procs, INSERT/UPDATE on `MonitoredServers` (own row), SELECT on `MonitoredShares`. No DELETE, no ALTER.
    - `role_webapp`: SELECT + EXECUTE on read procs; INSERT/UPDATE on operational tables (servers, shares, scrub/verification records); EXECUTE on `usp_PurgeOldScores`. Never INSERT/UPDATE/DELETE on the ledger fact table.
13. Enables **TDE** (Transparent Data Encryption) — commented setup for the cert/DEK.
14. Comments with SQL Agent job instructions: nightly `usp_PurgeOldScores` at 02:00, and a periodic `usp_ArchiveLedgerEvents` only if archival is enabled.

---

## Component 7: Error handling, resilience & graceful degradation

The system must never lose an audit event silently and must degrade gracefully under every failure. The watcher-side durability (durable spool, dead-letter, idempotency, overflow recovery) is specified in Component 3b; this component covers the cross-cutting strategy and the web/API/realtime/DB tiers.

### 7.1 Principles
- **No silent loss.** Every failure path ends in either a successful retry, a durable spool entry, or a `DeadLetterEvent` — never a swallowed exception.
- **Fail visible, not loud-then-forgotten.** Surface failures as health-check state, metrics, and (for severe cases) alerts; log with structured context.
- **Idempotent everywhere.** Retries are safe because of the `EventKey` dedup (3b.9) and idempotent API handlers.
- **Bulkheads.** A failure in one share/server/component is isolated and cannot take the rest down.

### 7.2 Watcher service
- Per-watcher try/catch with supervised restart (dispose → backoff 1s/2s/4s/…/30s → re-create); a watcher in a crash loop is marked `Faulted` on the Servers page rather than restarting forever invisibly.
- The `Channel<T>` is **bounded** (`BoundedChannelFullMode.Wait`); sustained overload applies backpressure and spills to the durable spool (3b.8).
- **Graceful shutdown**: on `SIGTERM`/service stop, stop accepting new FSW events, drain the channel and spool to SQL with a deadline, persist the coverage watermark, then exit. Never drop in-flight events on shutdown.
- A supervisory `IHostedService` watches queue depth, spool depth, correlation hit-rate, and last-flush time; threshold breaches raise alerts.

### 7.3 SQL / EF Core
- Enable connection resiliency: `EnableRetryOnFailure` (max 6, exponential) for transient faults; all writes inside explicit transactions; the ledger insert path uses the staging+dedup step (3b.9) so a retried batch can't double-insert.
- On prolonged SQL outage the writer keeps draining from the durable spool and the watcher keeps capturing — capture and persistence are decoupled.
- Wrap external calls (web notify, LDAP, digest storage) in **Polly** policies: retry with jitter + circuit breaker + timeout; an open circuit degrades gracefully (e.g. notify failures fall back to SQL polling, already specified).

### 7.4 Web API
- **Global exception middleware** returns RFC 7807 `ProblemDetails` (type/title/status/detail/traceId); never leak stack traces to clients. 5xx responses include the `traceId` for support correlation.
- **Model validation** on every endpoint (FluentValidation or data annotations) → 400 with a field-level error list. Reject unknown/oversized payloads.
- Idempotent mutations: share/server/scrub/privacy actions accept an `Idempotency-Key` header and de-dupe.
- Timeouts and cancellation tokens on all I/O; long operations (export, retrain, reconciliation) are async jobs returning 202 + a status endpoint, never a blocking request.
- Concurrency: optimistic concurrency (`rowversion`) on mutable operational tables; conflicting writes return 409.

### 7.5 SignalR (real-time)
- Client auto-reconnect with backoff (already specified). On **reconnect, replay the gap**: the client sends the `Id` of the last event it received; the hub returns everything newer via REST so no event is missed during a disconnect (cursor-based catch-up).
- Server-to-client sends are best-effort and never block ingestion; the database remains the source of truth, so a dropped push is always recoverable by query.
- Backplane for multi-instance web (Component 11) so reconnects can land on any node.

### 7.6 iPad
- All network calls return typed results with explicit error states (offline, auth-expired, server-error, validation). The UI shows a non-blocking error surface and a retry affordance — never a dead screen.
- Offline queue for share/server actions with conflict resolution on reconnect; cached events shown immediately with an "offline / last updated" banner.

### 7.7 Dead-letter handling & replay
- Anything un-writable after the spool+retry budget becomes a `DeadLetterEvent` (raw payload + reason). The Security & integrity page lists dead-letters with a **Replay** action (re-enters the ingestion path; idempotent) and a Discard action (audited). A non-empty dead-letter queue raises a warning.

---

## Component 8: Observability, health & self-auditing

"Auditing the works" means the system audits **itself** and is fully observable, so an operator can prove it was running correctly and a security team can review who did what to the audit platform.

### 8.1 Structured logging
- Serilog across all services with structured properties (`ServerId`, `ShareId`, `SubjectId`, `Action`, `EventKey`, `TraceId`). Console + rolling file + optional centralized sink. Configurable levels per namespace. **Never log raw usernames at Info or below** — log `SubjectId`; raw identity only at a dedicated audit sink with restricted access (data-minimization, Component 10).

### 8.2 Metrics
- Expose Prometheus/OpenTelemetry metrics: events captured/sec, correlation hit-rate, `% NoSubject`, coalesced ratio, channel depth, spool depth, SQL write latency, batch size, dead-letter count, ledger-verify pass/fail, SignalR connections, API latency/error rate, scrub counts, reconciliation discrepancies. These drive the Servers/health UI and external monitoring.

### 8.3 Distributed tracing
- OpenTelemetry traces spanning capture → correlation → spool → SQL insert → notify → SignalR, with `TraceId` surfaced in `ProblemDetails` and logs for end-to-end debugging.

### 8.4 Health checks
- ASP.NET Core health checks at `/health/live` (process up) and `/health/ready` (SQL reachable, migrations applied, digest storage reachable, ledger last-verify recent). Each watcher reports component health via heartbeat: watchers running, spool depth, last flush, SACL status, clock skew. The Servers page renders these; external monitors can scrape them.

### 8.5 Application audit log (who touched the platform)
- Beyond the SQL Server Audit on the database (Component 1b), the **web app** records an application-level audit trail of every privileged action: login, share/server create/edit/delete, scrub trigger, ledger verify, retrain, retention-policy change, and every DSAR/erasure action — captured in an append-only `AppAuditLog` (who, what, when, from where, result). This is itself queryable on the Security & integrity page and is required evidence for both security and GDPR accountability.

---

## Component 9: Security hardening

### 9.1 Secrets management
- **No plaintext secrets in any `appsettings*.json`.** JWT signing key, `NotifyApiKey`, and any AD bind credential come from **Windows DPAPI (machine-scoped)** or Windows Credential Manager, surfaced via a custom .NET configuration provider. This deployment is on-prem — **there is no Key Vault**. Secrets are written at install time by `install-service.ps1` and are identical in mechanism (not value) across `lab.local` and `ap-architekten.local`, so no code differs. Document rotation; support key rollover (two valid JWT signing keys during rotation). SQL uses **Integrated Security**, so the connection string holds no password at all.
- Connection strings use Integrated Security (no SQL passwords) wherever possible.

### 9.2 Service-to-service auth
- The watcher→web notify/heartbeat endpoints use **per-server credentials** (a unique key issued at registration), not one shared static key, and are additionally constrained by IP allow-list. Prefer **mTLS** between watcher and web app where the environment supports it.

### 9.3 Authorization scoping
- Beyond the single `FileAuditAdmins` gate, support **scoped roles**: a global auditor role (all shares) and per-scope roles (e.g. an HR-shares auditor sees only HR shares). Map AD groups → scopes in config; every query is filtered by the caller's allowed shares/servers. Principle of least privilege for human users mirrors the least-privilege DB roles.
- This also serves GDPR data-minimization: not every admin should see every person's activity.

### 9.4 Token & session security
- Short-lived JWTs (≤ default 8h, configurable) with refresh; on AD group removal, the next refresh fails and access is revoked. Support a server-side **revocation list** for immediate kill (e.g. on offboarding). Validate audience/issuer/expiry strictly.

### 9.5 Login & API protection
- Rate-limit `/api/auth/login` and guard against AD account lockout (per-IP and per-account throttling with backoff); log failed attempts to the app audit log. Apply ASP.NET Core rate limiting to all endpoints. Enforce HTTPS/HSTS, secure headers (CSP, X-Content-Type-Options, etc.), and antiforgery on browser-authenticated POSTs.

### 9.6 Input & injection safety
- All DB access via EF Core / parameterized queries (no string-concatenated SQL). Validate and bound all filter inputs; cap page sizes and export row counts. Treat file paths and usernames from the wire as untrusted.

---

## Component 10: GDPR / DSGVO compliance & data subject rights

Usernames and file-activity tied to identifiable employees are **personal data**, and continuous monitoring of employees is high-risk processing under the GDPR/DSGVO. Compliance is a first-class requirement, not a bolt-on. The architecture is **privacy-by-design** (Art. 25): the tamper-evident ledger stores only pseudonyms, and identity lives in one erasable place.

### 10.1 Legal basis, DPIA & retention posture (must be documented before go-live)
- **Lawful basis**: employee monitoring is grounded in the controller's legitimate interests (Art. 6(1)(f)) and/or a legal obligation (Art. 6(1)(c), e.g. IT-security/retention duties), **not** consent (consent is not freely given in an employment relationship). The chosen basis and a balancing test must be documented.
- **Security-first retention is the design posture.** Per-user attribution of who accessed which file/folder is **deliberately retained** as a security audit trail; it is **not** auto-erased. This is the explicit purpose of the system (insider-threat detection and forensic attribution), and retaining it is the legitimate interest / legal-obligation basis above.
- **Erasure is exempt for the audit trail under Art. 17(3).** A data subject's Art. 17 erasure request does **not** compel removal of attribution from the audit log, because retention is necessary for the controller's overriding legitimate interest and legal obligations. Erasure requests are logged, assessed, and **refused for the audit-log scope with a documented Art. 17(3) basis** (see 10.5). Retention is the default; erasure of attribution is the exception, granted only when no overriding security interest applies and the limitation window has elapsed.
- **Retention window = 3 years**, keyed to the German statutory limitation period (§§ 195, 199 BGB: 3 years from the end of the year in which the claim arose and the controller gained knowledge). Attribution is retained for the full window so any claim that could be brought is supportable; once the window elapses for a record and no legal hold attaches, that record's attribution becomes **deletion-eligible** (10.4). The window is configurable per `RetentionPolicy` with the governing statute documented as the legal basis.
- **DPIA (Art. 35)** is mandatory for this kind of systematic monitoring and is a go-live gate. The DPIA **must explicitly document** the security-first retention decision, the Art. 17(3) erasure exemption, the 3-year window and its statutory basis, proportionality/minimization measures, and the security-scoped access model. Ship a DPIA template in `docs/privacy-guide.md`.
- **No works council at this firm**, so § 87 BetrVG co-determination does **not** apply. Co-determination is therefore replaced — not removed — by **transparency**: employees must receive an Art. 13 privacy notice covering what is collected, why, the basis, the 3-year retention, and their rights (10.6). If a works council is ever established, monitoring scope becomes a co-determination matter and the aggregate-only/exclusion config (10.3) is the lever.
- **ROPA (Art. 30)**: ship a Records-of-Processing template documenting purposes, categories, recipients, the 3-year retention and its basis, and safeguards.

### 10.2 Privacy-by-design data model (already in the schema)
- The ledger's `FileAuditEvent.SubjectId` is a **pseudonym**. The raw `DOMAIN\user`, display name, and SID exist only in `DataSubject`. This single indirection is what makes erasure possible without mutating the immutable ledger.
- **Pseudonym key**: `DataSubject.SubjectKey` is an HMAC of the AD SID using a key held in the secret store — so the mapping can't be trivially reversed from a database copy alone.

### 10.3 Data minimization (Art. 5(1)(c))
- Read auditing OFF by default (already). 
- **Path sanitization before insert**: file paths can themselves contain personal data (e.g. `\HR\Mustermann_Stefan\…`). A configurable redaction step replaces configured PII patterns/segments with tokens before the path is written to the ledger; the redaction map (if reversal is ever needed for a lawful purpose) is access-controlled and separate. Provide an `ExcludePaths` list to never monitor designated personal directories (home drives, works-council-excluded areas).
- **Aggregate-only mode**: a global switch that suppresses user-level attribution entirely (store only the system/aggregate), for deployments where a works-council agreement forbids individual tracking.
- **Client IP address** (optional, from `Audit File Share` enrichment, 3b.4 step 7) is personal data when tied to `SubjectId` and is covered by the **same** pseudonymization/retention/erasure-exemption reasoning as the rest of the record (10.1/10.4/10.5) — it is not a new data category requiring separate handling, but its presence should be reflected in the ROPA and ExcludePaths/aggregate-only mode apply to it identically.

### 10.4 Storage limitation & retention (Art. 5(1)(e)) — security-first
- Retention is **enforced and the default**. `RetentionPolicy` defines the window (default **1095 days / 3 years**, keyed to §§ 195/199 BGB) and the documented legal basis. Attribution is retained in full for the window; the system does **not** auto-shred subjects on a short timer.
- A scheduled **retention-expiry job** (the mirror image of the removed auto-shred, keyed on the limitation period instead of 90 days) runs nightly and marks a subject's attribution **deletion-eligible** only when **all** hold: (a) no `FileAuditEvent` referencing that subject falls within the 3-year window, (b) no `LegalHold` is set, and (c) no open `DataSubjectRequest` or investigation flag references the subject. Deletion-eligible ≠ deleted: shredding is a separate, audited step so expiry never silently destroys a forensic trail.
- This is the **opposite** of a short-retention/erase-by-default design and is intentional: the immutable ledger is retained per the documented basis, attribution is retained for the full statutory window for security/forensic purposes, and identifiers are removed **only after** the limitation clock has run and nothing holds them. Past that point, keeping attribution has no lawful basis, so the expiry job makes it shred-eligible.
- The `FileAuditEvents` ledger fact is never row-purged; only the **identity** in `DataSubject` is shredded on expiry, after which the ledger holds only non-identifying pseudonyms.

### 10.5 Data subject rights (Arts. 15–21)
Expose admin-operated workflows (all logged to the app audit log, all tracked as `DataSubjectRequest` with a statutory due date, default 30 days):
- **Access / DSAR (Art. 15)** — `POST /api/privacy/requests` (type `Access`) resolves the subject and produces an export package (machine-readable JSON + human-readable PDF) of all events attributed to them, with provenance. Endpoint `GET /api/privacy/requests/{id}/export`.
- **Rectification (Art. 16)** — correct an erroneous identity mapping (e.g. wrong display name) in `DataSubject`; the ledger facts are not altered (they're correct), only the identity record.
- **Erasure (Art. 17) — exempt for the audit trail.** `POST /api/privacy/requests` (type `Erasure`) logs the request and assesses it, but for the **audit-log scope it is refused** with a documented **Art. 17(3) basis** (retention necessary for the controller's overriding legitimate interest and legal obligations); the refusal and reason are recorded on the `DataSubjectRequest`. Crypto-shred (null `UserName`/`DisplayName`/`Sid`, set `ErasedAt`) is performed **only** when a subject is genuinely erasure-eligible — i.e. the retention-expiry job (10.4) has already marked them deletion-eligible (3-year window elapsed, no hold, no open request). The ledger and its hashes are never touched. Erasure is the exception; deliberate retention is the rule.
- **Restriction (Art. 18) / Objection (Art. 21)** — flag a subject as restricted: their data is **retained** (security purpose overrides) but excluded from ML profiling and routine dashboards; it remains visible to the `SecurityAuditor` scope for the documented legal/security purpose, enforced by query filters.
- **Legal hold** overrides the retention-expiry job for active investigations or legal claims (prevents a subject from becoming deletion-eligible) and is itself an audited action. Note the threat-model caveat: holds are reactive, so security-first retention (not hold) is what protects attribution against a subject who requests erasure before suspicious activity is noticed.

### 10.6 Transparency & access control
- Ship an employee-facing **privacy notice** template (what's collected, why, basis, retention, rights, contact) in `docs/privacy-guide.md`.
- Access to raw identity is least-privilege and **fully audited** (every resolution of a `SubjectId`→username for display is recorded in the app audit log). Scoped authorization (Component 9.3) limits which admins can see which subjects.

### 10.7 Data residency & transfers
- The entire system is **on-premises on the controller's own infrastructure** (on-prem AD, on-prem SQL, on-prem WORM digest store), so there is **no third-country transfer** and Chapter V does not engage. Document the physical location in the ROPA regardless. No personal data leaves the controller's infrastructure — by architecture, not by policy.

### 10.8 Privacy admin UI
- A **Privacy** page (admin-gated, audited) to: search a subject, view a DSAR preview, raise/track access/erasure/rectification/restriction requests with due dates, manage legal holds, view/edit retention policies, and toggle aggregate-only/redaction settings. Every action requires confirmation and is written to the app audit log.

### 10.9 Identity-sink containment (raw identity lives in ONE governed place)
Security-first retention only holds if attribution lives in `DataSubject` alone and is not smeared into ungoverned copies. Every place raw `DOMAIN\user`/SID can come to rest must be either eliminated or pseudonymized **before** it lands:
- **Serilog (all sinks below the audit boundary)**: the correlation step resolves raw `DOMAIN\user + SID → SubjectId` and is the prime leak point. Logging of raw username/SID below the audit sink is **prohibited**; log `SubjectId` only. Enforce with a Serilog enricher/destructuring policy that strips/forbids the identity fields, plus a unit test asserting no raw identity appears in log output. The 30-day rolling file logs are **not** reached by shredding, so they must never contain identity in the first place.
- **`DeadLetterEvents.RawPayloadJson`**: an event that dead-letters must have its payload **pseudonymized before insert** (SubjectId substituted, raw identity removed) — otherwise it is an ungoverned identity copy that shredding never reaches. Replay reconstructs from `SubjectId`. (Schema/handler change; see init-database.sql note.)
- **Durable spool (on-disk, per file server)**: spooled events are written **post-pseudonymization** (SubjectId, not raw username), so the on-disk queue never holds plaintext identity. Spool files are on an encrypted volume and drained/deleted after commit.
- **OS Security Event Log on file servers**: this transiently holds the raw acting user (it is the source). The scrubber removes correlated events on a **10-minute** schedule, plus immediately after any reconciliation catch-up (Component 3b.6/3b.7) — worst case, a single event's window is ~10 minutes; a multi-hour outage no longer compounds that, since catch-up scrubs immediately rather than waiting for the next tick. `Event Log Readers` on each file server is scoped to the watcher service account only, narrowing routine read access. **Domain Admins retain inherent access to this log regardless** — that population is the one already covered, and only covered by acceptance, in Component 10.11, not by this control.
- **SQL Server Audit & `AppAuditLog`**: confirm these capture **actions on** `DataSubject` (who shredded/looked up), not the **pre-image identity values**. The database audit spec must not be configured to capture statement text/old values that would write the just-shredded identity into the immutable WORM digest store — the one place it can never be removed. `AppAuditLog.ResourceId` stores `SubjectId`, never the username.
- **EF query logging**: parameter logging that would surface identity is disabled in production.
A **leak-sink test** in the GDPR compliance suite asserts that after a (post-expiry) shred, the raw identity is absent from logs, dead-letter payloads, and the spool — not just from `DataSubject`.

### 10.10 Security-scoped attribution access (`SecurityAuditor`)
- Reading attribution (resolving `SubjectId → DOMAIN\user`) is gated to a dedicated **`SecurityAuditor`** scoped role, distinct from general admins. Regular admins and dashboards see the **pseudonym only**; only `SecurityAuditor` members resolve identity.
- **Every** attribution resolution is written to `AppAuditLog` (who looked up which subject, when, from where) — non-optional, and itself queryable. This is the access-audit that makes deliberate retention defensible: identity is retained, but no one reads it unobserved.
- Maps to a matching DB-side least-privilege boundary; the scope is configured in `ScopedRoles` (Component 9.3 / appsettings).

---

### 10.11 Privileged-administrator trust boundary (residual risk, accepted)

Every tamper-evidence claim in this specification (Component 1b) is precise about *what* it detects: changes made by the application, a compromised service account, an external attacker who reaches the database without host-level access, or accidental modification. All of these are detected reliably — the ledger's append-only enforcement and cryptographic verification are not weakened by anything in this section.

What none of that protects against is **an individual who simultaneously controls the database/docker host and the digest-store custody** — such a person can alter ledger data and regenerate a matching digest, and verification will pass. This is not a defect in the mechanism; SQL Server's own ledger documentation states plainly that a machine administrator can bypass engine-level checks by editing data files directly. The digest's entire value depends on being held by someone else. Where that "someone else" doesn't exist, the guarantee stops at the administrator.

**In this deployment, it does not exist.** `lab.local` and `ap-architekten.local` each have their own Domain Admins group, with no contact or coordination between the two forests — which is good separation *between* environments. But **within** each environment, the same administrators who control the SQL/docker host also control the WORM digest share, the SQL Server Audit target, and the AD groups that gate `SecurityAuditor` access. There are, in practice, **two named individuals** who hold this combined access. That number is recorded, with names/roles, in `ENVIRONMENT.md` (§7) — an internal document, not this spec, since it identifies specific people.

**This acceptance attaches to the role, not the individual.** If either person is replaced, the acceptance transfers to their successor automatically — nothing is re-derived, nothing needs re-signing. `ENVIRONMENT.md` §7 is kept current as a record of *who currently holds this access*, not as a trigger for re-approving the arrangement each time it does.

**What this means concretely:**
- The system remains tamper-evident against everyone and everything **except** these two individuals (or a compromise of their credentials).
- The `SecurityAuditor` scope (10.10) and the "every attribution lookup is logged" guarantee are **application-layer** controls. Either of these two administrators can query `DataSubjects` directly in SQL, bypassing both the scope and the application audit log — and the SQL Server Audit that would record it writes to a target they also administer.
- Legal hold, retention-expiry, and the erasure-exemption logic (10.4/10.5) are enforced in application code and the database role grants; a `sysadmin`-level operator can bypass them directly against the tables.

**Why this is accepted rather than re-architected:** for an organization of this size, employing a genuinely independent second custodian is a real option — 10.11.1 below specs it out — but is disproportionate to insist on as a hard requirement today. Two named, accountable individuals with logged access is a materially different risk than an unbounded or high-turnover admin group, and is a common, defensible posture for a firm this size.

**What must not happen as a result of this section:** the tamper-evidence and access-scoping language elsewhere in this spec must not be read as an absolute guarantee. Anywhere this document says "cannot be altered without detection" or similar, the intended meaning is *by anyone other than the individuals documented in `ENVIRONMENT.md` §7* — and that qualification must carry into the DPIA (which requires it as a go-live gate, 10.1) and into `docs/security-guide.md` (outline item 9) so an auditor or the two administrators' successors are never surprised by it.

#### 10.11.1 Future hardening option: independent digest/audit custody (not adopted now — a possible implementation target)

This is **not scheduled and not required for go-live.** It is specified here so that if resources are allocated to it later — a second IT hire, a client or insurer requirement, an external audit finding — the work doesn't start from a blank page or re-litigate the analysis in 10.11. Implementing any option below is what upgrades the guarantee from *"tamper-evident against everyone except the two administrators"* to *"tamper-evident against the two administrators too."* Nothing else in this specification needs to change to adopt it — the WORM mechanism, the digest job, and the verification service are already built for an external target; only *who holds the credential* to that target changes.

**What "done" looks like, regardless of which option is chosen:** a written procedure naming the independent custodian, a tested end-to-end retrieval (someone other than the two administrators can produce a digest on request), and a periodic reconciliation (e.g. quarterly) confirming the custodian's copy still matches what verification expects. Without the tested retrieval, an unreachable or forgotten custodian is functionally the same as no custodian.

| Option | What it requires | Rough effort | Ongoing cost | Notes |
|---|---|---|---|---|
| **A. Third-party-held credential** — an external IT provider or the firm's Steuerberater holds the only credential to the existing WORM share (share itself unchanged) | A conversation and a credential handoff; update the access list on the existing share | Low — days, not weeks | Low; possibly a small retainer if the third party charges for availability | Fastest path to a real fix. Introduces a dependency on an outside party's own availability and security hygiene — worth a one-line risk note in the DPIA when adopted. |
| **B. External digest escrow** — the digest job additionally emails or uploads the JSON digest to an outside party on the existing schedule | Development: extend the existing digest job with a second sink. Operationally: an external recipient willing to receive and retain it | Low-to-moderate — a small code change plus an external arrangement | Low | Digests are hashes, not personal data, so this raises no GDPR transfer question. Weakest of the three (no immutability guarantee at the recipient, just an independent copy an attacker/insider would also need to suppress) but cheapest and fastest to stand up as an interim measure. |
| **C. Independent physical appliance** — a small NAS/appliance with WORM/retention-lock, **not** domain-joined, administered outside the two existing accounts (a third hire, or a rotating credential split between the two administrators such that neither alone can release the lock) | Procurement (modest hardware cost) + setup + a documented access procedure; if using a credential split, a genuine process for two-person release, not just two people who both happen to know one password | Moderate — likely 1–2 weeks including procurement lead time | Low (hardware amortized; no ongoing fee) | Strongest of the three — closes the gap without depending on an outside party. The credential-split variant only works if release genuinely requires both people acting together; a shared single password defeats the point and must be avoided. |
| **D. Third IT hire** | Organizational, not technical — hire or contract a second person with no other privileged access, who administers only digest custody | High — a hiring/budget decision, not a project | Ongoing (headcount or contract cost) | Only worth listing because it's the "textbook" answer; disproportionate for this firm's current size and is not expected to be the actual path taken. |

**Recommended starting point if this is ever picked up:** Option A or B, in that order — both are low-effort, reversible, and immediately close most of the gap; C is the eventual "proper" fix if the firm's risk profile changes (larger client base, cyber-insurance requirements, an external audit that specifically flags 10.11). D is listed for completeness rather than as a realistic next step.

**Trigger conditions worth revisiting this section for**, rather than a calendar-based review: the firm hires additional IT staff; a client contract or cyber-insurance policy requires independent audit-log custody; an external auditor or DPIA review flags it; or either of the two administrators raises it as a concern. Absent one of those, the current acceptance (10.11) stands.

---

## Component 11: Scale, performance & high availability

### 11.1 Data volume & partitioning
- At 100 events/sec a single server is ~8.6M rows/day; many servers and multi-year retention means billions of rows. **Partition `FileAuditEvents` by month** (partition function/scheme on `Timestamp`), align indexes, and use partition-switching for archival so old data is moved/dropped as whole partitions (consistent with the ledger archival in 1b — archive verifies, then switches).
- Ship a storage-sizing worksheet in the deployment guide (row size × rate × retention) and an index-maintenance job (rebuild/reorg + statistics).

### 11.2 Query performance
- All dashboard/ML queries are backed by the indexes in the schema and by read stored procedures; large reads are paged and bounded. Heavy ML aggregates run against pre-computed rollup tables refreshed on a schedule, not against the raw fact table on every page load. Provide an explicit archived-data query path so old partitions remain searchable for DSAR/investigations.

### 11.3 High availability
- **SQL Server**: deploy on an on-prem **Availability Group**; the connection string uses the AG listener with `MultiSubnetFailover=True`. Ledger and TDE are AG-compatible. (Azure SQL is out of scope — Component 0.)
- **Web app**: run ≥2 instances behind a load balancer; make it stateless and add a **SignalR Redis backplane** so real-time fans out across nodes and reconnects land anywhere. Health-check-driven rolling deploys.
- **Watchers** are inherently distributed (one per server) and independent; the central tier's HA is what matters.
- Document RTO/RPO; the durable spool (3b.8) provides a strong RPO for capture even during central-tier failover.

### 11.4 Load targets (acceptance)
- Sustained 100 events/sec/server with < 5s capture-to-visible latency; ML scoring < 50ms/event; verified via the load tests in Component 13.

---

## Component 12: UX, accessibility & UI resilience

A "smooth UI" is a hard requirement, on top of the console theme (Component 4b). Applies to the web app; the iPad app follows the same principles with native equivalents.

### 12.1 Loading & feedback
- Every async surface has an explicit **loading state** (skeleton rows for the table and cards, spinners for actions). No layout shift on load. Buttons show a busy state and disable to prevent double-submit.
- **Optimistic UI** for share/server toggles and similar, with rollback + toast on failure.
- Non-blocking **toast notifications** (success/info/warn/error) styled in the theme tokens; ML/ledger alerts use the same channel. Errors show the `traceId` for support.

### 12.2 Empty, error & offline states
- Purposeful empty states ("No events match these filters", "No servers registered yet — install a watcher to begin") with a next action — never a blank panel.
- A global error boundary: if a page's data load fails, show a themed error card with a Retry, not a broken page.
- A connection indicator reflects SignalR state (live / reconnecting / offline); when offline, the UI keeps showing last-known data with a clear banner and auto-recovers on reconnect (with gap replay, 7.5).

### 12.3 Large-data performance
- The live table **virtualizes** rows (render only what's visible) so it stays smooth at thousands of rows. Search is debounced (300ms) and runs server-side; filters update via querystring so views are shareable/bookmarkable. Pagination or infinite scroll for history.

### 12.4 Accessibility (WCAG 2.1 AA)
- Full keyboard navigation and visible focus rings (the theme defines them); logical tab order; skip-to-content.
- Semantic HTML and ARIA: the live feed is an ARIA live region (polite) so new events are announced without stealing focus; badges have text labels, not color alone (color + label + the row edge), satisfying "don't rely on color".
- Color-contrast AA in **both** themes (the token pairs are chosen for this; verify). Respect `prefers-reduced-motion` (already in the theme). Form fields have associated labels and inline error text.

### 12.5 Consistency & responsiveness
- One component library (theme.css) across all pages; consistent spacing, typography, and interaction patterns. Responsive down to tablet widths (the shell collapses the sidebar). Confirmation dialogs for destructive/consequential actions (scrub, erasure, share delete) with clear, specific wording.

---

## Component 13: Testing, QA & acceptance criteria

The system must ship with an automated test suite that gates the build. "Pass tests" is a delivery requirement.

### 13.1 Test projects (xUnit + FluentAssertions)
- `SmbFileAuditMonitor.Shared.Tests`, `*.ML.Tests`, `*.WatcherService.Tests`, `*.WebApp.Tests`, plus `*.IntegrationTests` and `*.LoadTests`.

### 13.2 Unit tests (the correctness core)
The Component 3b engine is the priority and must be exhaustively table-tested:
- `MapAction` — every AccessMask row and common combined masks.
- `IEventCoalescer` — single-save bursts, the Office temp-rename save pattern, exclude-pattern handling within a rename, create-vs-update boundaries.
- `ICorrelator` — in-window match, out-of-order arrival, late Security event, no-FSW / no-Security fallbacks, **collision (two users, one file)**, ambiguity flagging, grace-period expiry.
- `IPathNormalizer` — UNC↔local mapping, long paths (>260), Unicode NFC, 8.3 short names, trailing/duplicate separators.
- `IEventDeduplicator` — identical logical events produce identical keys; retries don't duplicate.
- Pseudonymization — `SubjectKey` HMAC is stable and non-reversible without the key; crypto-shred nulls all identity fields.

### 13.3 Integration tests (Testcontainers for SQL Server 2022)
- Ledger: inserts succeed; UPDATE/DELETE on the fact table are **rejected**; `sys.sp_verify_database_ledger` passes on clean data and **fails on tampering** (simulate an out-of-band change and assert the verify fails and an alert is raised).
- Idempotency: replaying a batch inserts no duplicates.
- Durable spool: kill mid-flush, restart, assert zero loss and zero duplicates.
- API: authz (non-admin and out-of-scope users are forbidden), validation (400s), problem-details shape, idempotency keys, rate limiting on login.
- Reconciliation: simulate downtime, assert gap events are reconstructed and clearly marked.

### 13.4 GDPR/DSGVO compliance tests (explicit, must pass)
- The ledger contains **no raw usernames** — assert `FileAuditEvent` has no identity column and that inserts never persist a username outside `DataSubject`.
- **Erasure is exempt for the audit scope (Art. 17(3))**: an `Erasure` request against an **in-window** subject is **refused**, the refusal + documented Art. 17(3) basis is recorded on the `DataSubjectRequest`, and the subject's username/SID **remain intact** (attribution is preserved). Assert the request is logged and identity is NOT nulled.
- **Post-expiry shred**: a subject whose newest event is **older than 3 years** with no legal hold and no open request is marked deletion-eligible by `usp_MarkExpiredSubjectsShredEligible`; after the shred step, username/SID are null, `ErasedAt` is set, DSAR returns no identity, **and the ledger still verifies**. Assert an in-window subject is NOT eligible.
- **Legal hold** prevents a subject from ever becoming deletion-eligible (even past 3 years); assert held subjects survive the expiry job.
- **DSAR export** returns exactly the events for the subject and nothing for others.
- **Retention**: attribution is retained for the full 3-year window; the expiry job marks a subject shred-eligible **only** when no in-window event references it, no hold, and no open request.
- **Path redaction**: configured PII patterns never reach the ledger.
- **Leak-sink containment (spec 10.9)**: after a post-expiry shred, assert the raw username/SID are absent from **Serilog output, `DeadLetterEvents.RawPayloadJson`, and the on-disk spool** — not just from `DataSubject`. Assert dead-letter payloads and spool entries carry `SubjectId`, never raw identity, at write time.
- **Access auditing**: every `SubjectId`→username resolution writes an app-audit entry.
- **SecurityAuditor scope**: a general admin (not in `SecurityAuditor`) sees the **pseudonym only** and cannot resolve identity; only a `SecurityAuditor` member resolves it, and the resolution is logged. An HR-scoped auditor cannot read other shares' subjects.

### 13.5 Load & soak tests
- Sustained 100 events/sec/server for a soak period: assert no loss, bounded memory, latency target, spool stays near-empty, correlation hit-rate above threshold. Burst test: overflow recovery reconstructs missed events.

### 13.6 UI & accessibility tests
- Playwright E2E for the core flows (login, live feed updates via a seeded event, add/disable share, trigger scrub, raise an erasure request, theme toggle persistence). Automated accessibility checks (axe) on each page for WCAG AA; keyboard-only navigation smoke test.

### 13.7 CI gate
- A CI pipeline on a **self-hosted/on-prem runner** (LAN access to a lab SQL instance; local Docker host for Testcontainers) builds, runs unit + integration (Testcontainers) + GDPR + a11y tests on every PR; the build **fails** if any of these fail or if coverage on the Component 3b engine drops below a set threshold. Load/soak run on a schedule.

---

## Component 14: Deployment and documentation

### `README.md`

1. Architecture overview (including multi-server topology and tamper-evident ledger)
2. Prerequisites (Windows Server OS, .NET 8 SDK/runtime, **on-prem SQL Server 2022+** (required for Ledger), **on-prem AD** — `lab.local` for dev, `ap-architekten.local` for prod — NTFS auditing, Xcode 15+ for the iPad app, and an **on-prem WORM digest store**). Include the dual-environment parity rules from Component 0.
3. Quick start
4. Configuration reference
5. Troubleshooting

### `docs/deployment-guide.md`

1. NTFS audit policy configuration (Group Policy + folder-level auditing) — **on each file server**
2. SQL Server 2022 setup: run `init-database.sql`, verify `LEDGER = ON`, confirm the append-only ledger table, configure least-privilege roles, enable TDE
3. **Ledger digest storage setup** — configuring the **on-prem write-once (WORM)** target, pointing the digest job at it, and verifying digests are actually being written (a silently-failing digest target voids the tamper-evidence guarantee). State plainly who administers the target and whether that is independent of the database host — for this deployment it is not, per Component 10.11, and the guide should say so rather than imply otherwise.
4. **SQL Server Audit setup** — confirming the server audit + database audit specification are active and writing to the Security log / separate write-once volume
5. **Multi-server watcher deployment** — install the Watcher Service on *each* file server:
   - Publish once, deploy to each server
   - Each install generates its own `InstanceId` on first run; set a distinct `ServerIdentity:DisplayName` per server
   - Each watcher self-registers and appears on the Servers page
   - Service account on each server needs: read on its local shares, read on its local Security Event Log (**Event Log Readers — scoped to this account only**, not general IT staff), "Manage auditing and security log" right (for scrubbing), and SQL `role_watcher` membership
   - Verify each server shows Online and begins producing events
6. Web App deployment to IIS (Windows Auth + JWT dual scheme), granted SQL `role_webapp`
7. AD group setup (`FileAuditAdmins`)
8. Event log scrubber permissions (Manage auditing and security log right) — per server
9. Ledger verification operations — scheduling, interpreting results, and the incident-response runbook if a tamper alert fires (isolate, preserve digests, compare against WORM store, restore from verified backup)
10. ML model initial training

### `docs/ipad-app-guide.md`

1. Building from source (Xcode, signing, provisioning)
2. Configuring server URL
3. Enterprise distribution options (MDM, TestFlight, Ad Hoc)
4. Authentication setup (LDAP connectivity requirements)

### `docs/ml-guide.md`

1. How ML models are trained and updated
2. Understanding anomaly scores and risk levels
3. Tuning thresholds
4. Manual retraining
5. Interpreting ML insights

### `docs/security-guide.md`

1. How tamper-evidence works (append-only ledger, Merkle tree, database digest)
2. Digest storage options and why a WORM/immutable target is required
3. Configuring and operating ledger verification (schedule + on-demand)
4. SQL Server Audit: what is captured and where it is written
5. Least-privilege role model (routine operation never uses `sysadmin`)
6. TDE and backup integrity verification
7. **Incident response runbook** for a tamper alert: isolate, preserve digests, compare against the WORM store, identify the divergent transaction via the ledger view, restore from a verified backup, and report
8. Retention vs. append-only: the archival process and why deletion is opt-in only
9. **Privileged-administrator trust boundary** (Component 10.11) — who currently holds this access, precisely what the ledger/audit does and does not protect against as a result, and the acceptance rationale. State it plainly rather than let the earlier tamper-evidence language imply a guarantee that doesn't hold end-to-end.

### `docs/privacy-guide.md` (GDPR/DSGVO — Component 10)

1. Lawful basis and the balancing test for employee monitoring (why legitimate interest/legal obligation, not consent)
2. **DPIA template** (Art. 35) — to be completed and signed off as a go-live gate. Must include the privileged-administrator trust-boundary statement (Component 10.11): who holds combined database-host and digest-custody access, and the explicit, proportionate acceptance of that residual risk for an organization of this size.
3. **ROPA template** (Art. 30) — purposes, categories, recipients, retention, safeguards
4. **Employee privacy-notice template** (transparency, Arts. 13–14)
5. No works council at this firm (§ 87 BetrVG inapplicable); Art. 13 transparency notice in its place, plus the aggregate-only / scoped-monitoring options should one ever be established
6. Pseudonymization & crypto-shredding explained; how erasure coexists with the immutable ledger
7. Data-subject-rights procedures (Access/DSAR, Rectification, Erasure, Restriction, Objection), legal hold, and statutory timelines
8. Data minimization settings (read-off, path redaction, excluded directories), retention configuration, and EU data-residency guidance

### `docs/operations-guide.md` (Components 7, 8, 11)

1. Health endpoints and what ready/live mean; the metrics catalog and suggested alert thresholds
2. Runbooks: dead-letter replay, triggering/reading reconciliation and coverage watermarks, responding to SACL/audit-config failures, clock-skew warnings
3. HA operations: SQL Availability Group + SignalR Redis backplane, rolling deploys, failover, RTO/RPO
4. Capacity & storage sizing worksheet, partition maintenance, index/statistics jobs
5. Backup/restore and disaster recovery (including ledger digest verification of restores)

### `docs/testing-guide.md` (Component 13)

1. The full test matrix and how to run each suite locally
2. Running the Testcontainers SQL 2022 integration tests (ledger reject/verify, idempotency, durable-spool crash recovery)
3. The explicit GDPR compliance test list and how it's enforced
4. Accessibility (axe/WCAG AA) and Playwright E2E flows
5. Load/soak procedure and pass thresholds
6. The CI gate and coverage floor on the correlation engine

### `docs/design-system.md`

1. The console aesthetic and theming model (dark default, light toggle, `sfam-theme` persistence, no-flash bootstrap)
2. The full design-token tables (dark + light) from Component 4b
3. Typography rules (sans for chrome, mono for data, tabular numerals)
4. Canonical action and risk color semantics, and the risk-colored row edge
5. Component recipes (badge, stat card, log row, detail panel, LIVE indicator, ledger badge, refresh progress, sparkline, header, controls)
6. Embeds/links the reference implementation `audit-console-themed.html` as the visual source of truth
7. How Chart.js series and the iPad SwiftUI palette read from the same tokens for cross-client parity

### `docs/configuration-guide.md`

Document every configuration key in Watcher (incl. `CollectionEngine`), Web App (incl. `LedgerSettings`, `SqlAuditSettings`, secret-store config, scoped-role mapping, rate limits, retention defaults), and iPad app.

### `appsettings.template.json`

Merged template with all configuration for both backend projects.

### `install-service.ps1`

PowerShell script to install the Watcher as a Windows Service.

---

## Non-functional requirements

1. **Performance** — each watcher handles sustained 100 events/second per server with < 5s capture-to-visible latency. ML scoring adds <50ms per event. The central database handles the combined concurrent INSERT load; `FileAuditEvents` is month-partitioned (Component 11).
2. **Reliability — no silent loss** — capture is decoupled from persistence via a durable on-disk spool; at-least-once + idempotency key ⇒ effectively exactly-once; failures land in a replayable dead-letter queue; FSW/Event-Log overflow triggers targeted re-scans; downtime gaps are reconciled and marked (Components 3b, 7). A watcher going offline is visibly surfaced (health badge + banner), never silent.
3. **Security** — web/API require AD admin group with **scoped** roles; iPad uses JWT validated via LDAP with short TTL + revocation; SQL uses Integrated Security + least-privilege roles; secrets come from a secret store (no plaintext config); watcher↔web uses per-server credentials (prefer mTLS) + IP allow-list; login is rate-limited/lockout-guarded; HTTPS/HSTS + secure headers (Component 9).
4. **Tamper-evidence** — append-only SQL Server ledger fact table; digests in immutable on-prem WORM storage; scheduled + on-demand verification; any failure raises the highest-severity alert. This detects tampering by the application, a compromised account, or anyone without both database-host and digest-custody access — reliably. It does **not** detect tampering by an individual who holds both, which in this deployment is an accepted residual risk held by a small, named set of administrators (Component 10.11), not a claimed guarantee. SQL Server Audit + an application `AppAuditLog` record all access to the audit data (Components 1b, 8.5).
5. **Privacy / GDPR-DSGVO** — personal data (usernames, paths) is minimized and pseudonymized in the ledger; per-user attribution is **deliberately retained for a 3-year statutory window** (BGB §§ 195/199) as a security audit trail, **exempt from erasure under Art. 17(3)**, then crypto-shredded post-expiry without breaking tamper-evidence; lawful basis and DPIA are documented; **no works council applies** (Art. 13 notice instead); raw-identity access is gated to a `SecurityAuditor` scope and every lookup is audited (Component 10).
6. **Observability** — structured logging (never raw usernames below the audit sink), metrics, distributed tracing, and `/health/live` + `/health/ready` (Component 8).
7. **Resilience & UX** — RFC 7807 errors, Polly + EF retry, SignalR reconnect with gap-replay, graceful shutdown; the UI has loading/empty/error/offline states, virtualized tables, optimistic updates, and **WCAG 2.1 AA** accessibility in both themes (Components 7, 12).
8. **Testability & CI gate** — testable interfaces throughout (`IPathNormalizer`, `IActionDecoder`, `IEventCoalescer`, `ICorrelator`, `ISaclVerifier`, `IReconciliationScanner`, `IDurableSpool`, `IEventDeduplicator`, `IServerRegistrar`, `ILedgerVerifier`, plus the ML and writer interfaces); unit + integration (Testcontainers) + explicit GDPR + accessibility tests must pass in CI with a coverage floor on the collection engine (Component 13).
9. **Scrub safety** — never scrub an event-log entry without a confirmed SQL match for that server; the RetainRecentMinutes buffer prevents races.
10. **Multi-server integrity** — every event is attributable to exactly one originating server; no two watchers monitor the same share; server identity persists across renames via `InstanceId`.
11. **High availability** — SQL Availability Group + stateless web tier behind a load balancer with a SignalR Redis backplane; documented RTO/RPO; the durable spool protects capture during central-tier failover (Component 11).

---

## NuGet packages

### Shared
- `Microsoft.EntityFrameworkCore.SqlServer`
- `Microsoft.EntityFrameworkCore.Design` (dev only)

### ML
- `Microsoft.ML`
- `Microsoft.ML.TimeSeries`
- `Microsoft.Extensions.ML`

### Watcher Service
- `Microsoft.Extensions.Hosting`
- `Microsoft.Extensions.Hosting.WindowsServices`
- `Microsoft.EntityFrameworkCore.SqlServer` (with `EnableRetryOnFailure`)
- `Polly` (retry / circuit breaker / timeout for external calls)
- `Microsoft.Data.Sqlite` or `LiteDB` (durable local spool — Component 3b.8)
- `Serilog.Extensions.Hosting`, `Serilog.Sinks.Console`, `Serilog.Sinks.File`
- `OpenTelemetry.Extensions.Hosting` + exporter (metrics/traces — Component 8)

### Web App
- `Microsoft.AspNetCore.Authentication.Negotiate`
- `Microsoft.AspNetCore.Authentication.JwtBearer`
- `Microsoft.AspNetCore.SignalR` + `Microsoft.AspNetCore.SignalR.StackExchangeRedis` (backplane — Component 11.3)
- `System.DirectoryServices.Protocols` (LDAP auth for iPad)
- `FluentValidation.AspNetCore` (request validation — Component 7.4)
- `Microsoft.AspNetCore.RateLimiting` (login/API limits — Component 9.5)
- Windows **DPAPI** secret provider (custom `IConfigurationProvider` over `ProtectedData`) — Component 9.1. **No Azure packages**; this is an on-prem deployment.
- `AspNetCore.HealthChecks.SqlServer` (health endpoints — Component 8.4)
- `Serilog.AspNetCore`, `OpenTelemetry.Extensions.Hosting`
- `QuestPDF` or similar for DSAR PDF export (Component 10.5)

### Tests (Component 13)
- `xunit`, `xunit.runner.visualstudio`, `FluentAssertions`, `Moq` (or `NSubstitute`)
- `Testcontainers.MsSql` (integration tests against real SQL Server 2022)
- `Microsoft.AspNetCore.Mvc.Testing` (API tests)
- `Microsoft.Playwright` + `Deque.AxeCore.Playwright` (E2E + accessibility)
- `NBomber` or `k6` harness (load/soak)

### iPad (Swift Package Manager)
- `SignalR-Client-Swift` (Microsoft)

---

## EF Core migrations

```bash
dotnet ef migrations add InitialCreate --project src/windows/SmbFileAuditMonitor.Shared --startup-project src/windows/SmbFileAuditMonitor.WebApp
dotnet ef database update --project src/windows/SmbFileAuditMonitor.Shared --startup-project src/windows/SmbFileAuditMonitor.WebApp
```

**Important:** For ledger and SQL-audit features, `init-database.sql` is the source of truth, not EF migrations. Create the database and the append-only ledger `FileAuditEvents` table via the script first, then either (a) point EF at the existing schema and exclude the ledger DDL from migrations, or (b) run migrations only for the non-ledger operational tables. EF migrations must never attempt to ALTER the append-only ledger table — the engine will reject it and it would break the digest chain.

---

## Build order

1. Shared library — models (incl. `DataSubject`, `MonitoredServer`, `FileAuditEventScore`, `DeadLetterEvent`, `ReconciliationScanRecord`, `AuditConfigCheckRecord`, `DataSubjectRequest`, `RetentionPolicy`, `LedgerVerificationRecord`), DTOs, DbContext, migrations
2. SQL script — `init-database.sql` (ledger database, append-only fact table with `SubjectId`, `DataSubjects`, operational + GDPR tables, partitioning, SQL audit, digest storage, least-privilege roles, TDE)
3. ML library — interfaces, training pipelines, prediction services (scores written to `FileAuditEventScores`)
4. **Data collection engine (Component 3b)** — path normalization + UNC↔local mapping, AccessMask decode, coalescer, correlator, subject resolution/pseudonymization, SACL verification, durable spool, idempotency, reconciliation. Build with its unit tests (Component 13.2) alongside — this is the correctness core and is test-gated.
5. Watcher Service — host the 3b engine: self-registration + heartbeat, per-server watchers, batched ledger INSERTs via spool, ML scoring, per-server scrubber, graceful shutdown, supervisory health (Components 7, 8)
6. Web App — secrets-from-store, dual auth + scoped roles + rate limiting (Component 9), global error handling/ProblemDetails (7.4), REST API (servers, shares, scrub, ML, ledger, **privacy/DSAR, ops, health**), SignalR hub with gap-replay, ledger verification service, observability/metrics/app-audit (Component 8)
7. Web UI — implement `wwwroot/css/theme.css` (Component 4b) first, then build pages on it with full UX/accessibility (Component 12): dashboard, servers/health, shares, ML summary, event log, security & integrity, **Privacy**, **Operations**, settings; header ledger badge + theme toggle
8. iPad App — login, live feed (server filter), servers/health, shares, ML insights (Swift Charts), event log scrub, security & integrity (tamper alert), offline/error states
9. **Test suite (Component 13)** — unit (engine), integration (Testcontainers: ledger reject/verify, idempotency, spool recovery), GDPR compliance tests, a11y/E2E, load/soak; wire the CI gate (`.github/workflows/ci.yml`)
10. Documentation — README + all guides (deployment, security, **privacy/DPIA/ROPA**, operations, testing, design-system, configuration)
11. PowerShell install script (parameterized for per-server deployment)

---

## Key decisions (do not deviate)

- .NET 8, C# 12
- **MS SQL Server 2022+** (required — Ledger tamper-evidence is a 2022 feature)
- **Multi-server**: one Watcher Service instance per file server (mandatory, because the Security Event Log is local); all instances write to one central database; events tagged by originating server; servers self-register and heartbeat
- **Tamper-evidence via SQL Server Ledger**: `FileAuditEvents` is an append-only ledger table; database created `LEDGER = ON`; digests stored in an immutable WORM location; scheduled + on-demand verification; tamper alerts are highest severity
- **Audit fact is immutable**: ML scores live in a separate `FileAuditEventScores` table (the ledger fact table is INSERT-only; never add mutable columns to it)
- **SQL Server Audit** specification records all access to the audit database, written outside that database
- **Least privilege + TDE**: dedicated roles for watcher vs web app; neither can delete/alter the ledger fact table; data encrypted at rest
- Windows Authentication (Negotiate) for web browsers
- JWT over LDAP validation for iPad app
- SignalR for real-time push to both web and iPad
- Vanilla JS on web frontend (Razor Pages, no SPA framework)
- **Dark-first console theme** (Component 4b) is the canonical web visual spec: one teal accent for chrome; four reserved severity colors (red/amber/sky/slate) that encode meaning only; monospace for all data, sans for chrome; light/dark via a header toggle persisted in `localStorage` (`sfam-theme`), dark default, with a no-flash bootstrap. All colors are CSS variables; one token set drives both themes. `audit-console-themed.html` is the reference implementation.
- **Color semantics are fixed and shared across web + iPad**: actions Create→teal, Update→sky, Delete→red, Rename→amber; risk Low→slate, Medium→amber, High/Critical→red (Critical pulses); each log row's left edge encodes its risk
- **Chart.js** (loaded from cdnjs CDN) for all web app charts — no D3, no Recharts, no other charting library; chart series read their colors from the theme tokens
- SwiftUI for iPad (no UIKit, no cross-platform)
- **Swift Charts** (Apple's native `Charts` framework, `import Charts`) for all iPad visualizations — no third-party charting libraries
- ML.NET for all ML functionality (no Python, no external ML services)
- Serilog for logging
- EF Core for data access (but `init-database.sql` is the source of truth for ledger/audit DDL)
- Channel<T> for internal buffering
- Worker Service pattern for the watcher
- Event log scrubbing only after confirmed database match, scoped per server
- Scrub interval configurable at runtime, on-demand scrub available to admins (per server or all)
- Retention purges only derived scores; the append-only ledger fact table is retained in full (archival is opt-in, never silent deletion)
- **GDPR/DSGVO, security-first retention**: the ledger stores only a pseudonym (`SubjectId`); the raw username lives solely in the `DataSubject` table and is **deliberately retained** for a **3-year statutory window** (BGB §§ 195/199) as a forensic audit trail. **Erasure of attribution is exempt under Art. 17(3)** (overriding legitimate interest / legal obligation) and refused for the audit scope with a documented basis; crypto-shred runs **only** after the retention-expiry job marks a subject deletion-eligible (window elapsed, no legal hold, no open request), leaving the ledger intact and verifiable. Lawful basis is legitimate-interest/legal-obligation (not consent); a DPIA documenting this posture is a go-live gate; **there is no works council**, so § 87 BetrVG does not apply and an Art. 13 privacy notice provides transparency instead. Raw identity is contained to `DataSubject` alone (logs, dead-letter payloads, and the on-disk spool are pseudonymized — spec 10.9); resolving identity is gated to a dedicated **`SecurityAuditor`** scope with every lookup audited; path PII is redacted; data and digests stay in the EU/EEA.
- **No silent data loss, ever**: capture is decoupled from persistence via a durable on-disk spool; the pipeline is at-least-once with an idempotency key making it effectively exactly-once; anything un-writable lands in a replayable dead-letter queue; FSW/Event-Log overflows trigger targeted re-scans; downtime gaps are reconciled and clearly marked.
- **Correctness-critical collection engine (Component 3b)** is implemented exactly as specified (AccessMask decode, coalescing, correlation with collision/ambiguity handling, path normalization) — never the naive "match by path within 2s".
- **The build is test-gated**: unit + integration (Testcontainers) + explicit GDPR-compliance + accessibility tests must pass in CI, with a coverage floor on the collection engine; ledger tamper tests assert UPDATE/DELETE are rejected and verification fails on out-of-band changes.
- **Resilience & smoothness are requirements, not polish**: RFC 7807 problem-details, Polly retry/circuit-breaker/timeout, EF retry-on-failure, SignalR reconnect with gap-replay, health checks; the UI has loading/empty/error/offline states, virtualized tables, optimistic updates, and WCAG 2.1 AA accessibility in both themes.
- **Secrets never live in `appsettings.json`** (Key Vault / DPAPI); watcher↔web uses per-server credentials (prefer mTLS) + IP allow-list; login is rate-limited and lockout-guarded.
- **High availability**: SQL Availability Group + stateless web tier behind a load balancer with a SignalR Redis backplane; `FileAuditEvents` is month-partitioned for scale.
