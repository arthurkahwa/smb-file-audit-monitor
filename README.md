# SMB File Audit Monitor

![Release](https://img.shields.io/badge/Release-1.0.0-blue) ![Status](https://img.shields.io/badge/Status-Lab%20validated-green) ![Production](https://img.shields.io/badge/Production-not%20yet%20deployed-lightgrey)

> Real-time Active Directory file auditing with ML-driven anomaly detection, a SignalR-powered web console, and a native iPad companion.

![.NET 10](https://img.shields.io/badge/.NET-10.0-512BD4?logo=dotnet&logoColor=white)
![C# 14](https://img.shields.io/badge/C%23-14-239120?logo=csharp&logoColor=white)
![Swift 5.9](https://img.shields.io/badge/Swift-5.9%2B-F05138?logo=swift&logoColor=white)
![SwiftUI](https://img.shields.io/badge/SwiftUI-iPadOS%2017%2B-007AFF?logo=apple&logoColor=white)
![SQL Server](https://img.shields.io/badge/SQL%20Server-2022-CC2927?logo=microsoftsqlserver&logoColor=white)
![ML.NET](https://img.shields.io/badge/ML.NET-Anomaly%20%7C%20Risk%20%7C%20Forecast-8A2BE2)
![Platform](https://img.shields.io/badge/Platform-Windows%20Server%20%7C%20iPadOS-2F2F2F)
![License](https://img.shields.io/badge/License-MIT-green)

---

## Overview

**SMB File Audit Monitor** is an enterprise-grade auditing platform for Active Directory SMB file shares. It continuously observes file activity on one or more monitored shares, correlates filesystem events with Windows Security Event Log entries to attribute every action to a specific AD user, and persists a complete CRUD audit trail into SQL Server.

An ML.NET layer scores each event in real time for anomaly likelihood and risk level, surfacing compromised accounts, potential data exfiltration, and ransomware-style burst activity before they escalate. Administrators consume the feed through a Windows-authenticated ASP.NET Core web console and a JWT-secured SwiftUI iPad app — both driven live by SignalR.

The Watcher service also scrubs already-ingested entries from the Windows Security Event Log on a scheduled cadence, keeping the log performant while the SQL database remains the authoritative audit trail.

**Who it is for:** Windows system administrators, security/compliance teams, and managed-service providers who need high-fidelity, attributable file auditing across AD-joined file servers without the noise and retention limits of raw Event Log tooling.

---

## Key Features

### File Monitoring
- Multi-share monitoring with dynamic, zero-downtime reconfiguration
- Create, Update, Delete, and Rename tracking (opt-in Read auditing)
- Per-share include/exclude patterns and subdirectory recursion
- UNC-path reachability tests before enabling a share

### User Attribution
- `FileSystemWatcher` events correlated with Security Event Log IDs 4663 / 4660 / 4656
- Time-window matching (±2s) yields `DOMAIN\user` attribution per event
- Originating machine name captured where available

### Machine Learning
- Time-series anomaly detection (SSA spike / change-point)
- Multiclass risk classifier (Low / Medium / High / Critical)
- Per-user behavioural profiling via Randomized PCA
- Volume forecasting with suspicious-spike alerts
- Sensitive file-type and path classification

### Real-Time Delivery
- SignalR hub broadcasts single events, batches, alerts, and share/scrub status
- Automatic reconnect with exponential backoff (web + iPad)
- Per-client share subscriptions for filtered feeds

### Web Console (ASP.NET Core)
- Windows Authentication (Negotiate / Kerberos)
- Live event table with action and risk colour coding
- Full ML intelligence dashboard (Chart.js)
- Share management CRUD and connectivity testing
- Event Log scrub controls and history

### iPad App (SwiftUI)
- JWT auth via LDAP-validated credentials
- `NavigationSplitView` layout for iPad, Stage Manager and Split View aware
- Swift Charts dashboard with sparklines, area, donut, bar, and heatmap visualisations
- SwiftData offline cache of recent events
- Optional APNs push for Critical alerts

### Operations
- Batched `Channel<T>` ingestion with in-memory failover (10k events) when SQL is unreachable
- Scheduled and on-demand Event Log scrubbing (match-guaranteed, never destructive)
- Serilog structured logging (console + file sinks)
- Windows Service deployment with `install-service.ps1`

---

## Tech Stack

| Category | Technology | Purpose |
|---|---|---|
| Backend runtime | .NET 10, C# 14 | Shared library, Watcher, Web App |
| Web framework | ASP.NET Core | REST API, Razor Pages, SignalR |
| ORM | Entity Framework Core | SQL Server access and migrations |
| Database | MS SQL Server 2022 (Ledger tables) | Authoritative audit store |
| Machine learning | ML.NET, ML.TimeSeries, Extensions.ML | Anomaly, risk, forecasting |
| Real-time transport | ASP.NET Core SignalR | Push events to web + iPad |
| Web auth | Negotiate (Kerberos/NTLM) | Browser SSO for admins |
| API auth | JWT + LDAP bind | iPad and service-to-service auth |
| Directory services | System.DirectoryServices.Protocols | AD credential + group validation |
| Event capture | FileSystemWatcher + EventLogWatcher | NTFS + Security log correlation |
| Buffering | `System.Threading.Channels` | Producer/consumer batch writer |
| Hosting | Windows Service (UseWindowsService) | Watcher process |
| Web charts | Chart.js (CDN) | Dashboard visualisations |
| iPad UI | SwiftUI, Swift Charts | Native iPad experience |
| iPad realtime | SignalR-Client-Swift | Hub subscription |
| iPad storage | SwiftData + Keychain | Offline cache + token storage |
| Logging | Serilog | Structured diagnostics |

---

## Architecture

The system is split into five cooperating components backed by a single SQL Server database. The **Watcher Service** is deployed to each file-server cluster node; the **Web App** runs on an IIS host and fans events out to browsers and iPads through SignalR.

```mermaid
graph TD
    subgraph FileServers["AD-joined File Servers"]
        SMB[SMB Shares]
        SEL[Security Event Log]
    end

    subgraph WatcherTier["Watcher Service - Windows Service"]
        FSW[FileSystemWatcher pool]
        ELW[EventLogWatcher]
        COR[Correlation Engine]
        CH[Channel buffer]
        MLS[ML Scoring]
        SCR[Event Log Scrubber]
    end

    subgraph WebTier["Web App - IIS / Kestrel"]
        API[REST API]
        HUB[SignalR Hub]
        UI[Razor Pages UI]
        TRN[ML Trainer hosted service]
    end

    DB[(SQL Server - FileAuditDb)]

    subgraph Clients["Administrator Clients"]
        BRW[Browser - Windows Auth]
        PAD[iPad App - JWT]
    end

    SMB --> FSW
    SEL --> ELW
    FSW --> COR
    ELW --> COR
    COR --> CH
    CH --> DB
    CH --> MLS
    MLS --> DB
    SCR -->|match on path + ts| DB
    SCR -->|delete matched| SEL

    WatcherTier -->|POST notify| API
    API --> DB
    TRN --> DB
    HUB --> BRW
    HUB --> PAD
    UI --> BRW
    API --> PAD
    API --> HUB
```

### Event Lifecycle

1. A file is created / modified / deleted on a monitored SMB share.
2. The Watcher's `FileSystemWatcher` raises an event; simultaneously the Security Event Log records 4663 / 4660 / 4656.
3. The correlation engine joins the two streams on path + timestamp (±2s) to produce an attributed `FileAuditEvent`.
4. The event is enqueued on a `Channel<FileAuditEvent>` and written to SQL in batches.
5. ML.NET scores the event (anomaly + risk) and updates the row.
6. The Watcher POSTs the persisted DTO to the Web App's notify endpoint; the hub fans it out to every connected admin.
7. On a schedule, the scrubber confirms each Event Log entry has a matching SQL row and removes the redundant log entry.

---

## Code Structure

### Planned Repository Layout

```
SmbFileAuditMonitor/
├── SmbFileAuditMonitor.sln
├── src/
│   ├── SmbFileAuditMonitor.Shared/         # Models, DTOs, EF Core DbContext
│   │   ├── Models/
│   │   │   ├── FileAuditEvent.cs
│   │   │   ├── MonitoredShare.cs
│   │   │   ├── EventLogScrubRecord.cs
│   │   │   └── MlModelMetadata.cs
│   │   ├── Dtos/
│   │   └── Data/AuditDbContext.cs
│   │
│   ├── SmbFileAuditMonitor.ML/             # ML.NET library
│   │   ├── Anomaly/AnomalyDetector.cs
│   │   ├── Risk/RiskClassifier.cs
│   │   ├── Profiling/UserProfiler.cs
│   │   ├── Forecast/VolumeForecaster.cs
│   │   └── Training/MlModelTrainer.cs
│   │
│   ├── SmbFileAuditMonitor.WatcherService/ # Windows Service
│   │   ├── Watching/ShareWatcherManager.cs
│   │   ├── Watching/EventLogCorrelator.cs
│   │   ├── Writing/BufferedEventWriter.cs
│   │   ├── Scrubbing/EventLogScrubber.cs
│   │   └── Notifications/WebAppNotifier.cs
│   │
│   └── SmbFileAuditMonitor.WebApp/         # ASP.NET Core
│       ├── Hubs/AuditHub.cs
│       ├── Controllers/ (Events, Shares, Ml, EventLog, Auth)
│       ├── Auth/ (LdapAuthenticator, JwtIssuer)
│       ├── Pages/ (Dashboard, Shares, MlInsights, EventLog)
│       └── wwwroot/js/
│
├── ios/
│   └── SmbFileAuditMonitor/                # SwiftUI iPad app
│       ├── App/SmbFileAuditMonitorApp.swift
│       ├── Models/
│       ├── Services/ (ApiClient, AuditSignalRService, KeychainStore)
│       ├── ViewModels/
│       └── Views/ (Login, LiveFeed, Shares, MlInsights, Settings)
│
├── sql/init-database.sql
├── docs/
├── appsettings.template.json
├── install-service.ps1
└── README.md
```

### Domain Model (Class Diagram)

```mermaid
classDiagram
    class FileAuditEvent {
        +long Id
        +string FilePath
        +string Action
        +string UserName
        +DateTime Timestamp
        +string OldFilePath
        +string MachineName
        +int MonitoredShareId
        +double AnomalyScore
        +string RiskLevel
        +bool IsSuspicious
    }

    class MonitoredShare {
        +int Id
        +string UncPath
        +string DisplayName
        +bool IsEnabled
        +bool IncludeSubdirectories
        +string FileFilter
        +string ExcludePatterns
        +DateTime CreatedAt
        +DateTime LastEventAt
    }

    class EventLogScrubRecord {
        +long Id
        +DateTime ScrubTimestamp
        +int EventsProcessed
        +int EventsScrubbed
        +string TriggerType
        +int DurationMs
    }

    class MlModelMetadata {
        +int Id
        +string ModelName
        +DateTime TrainedAt
        +int TrainingEventCount
        +double Accuracy
        +string ModelFilePath
        +bool IsActive
    }

    class IAnomalyDetector {
        <<interface>>
        +ScoreEventAsync(evt) double
        +IsAnomalousAsync(evt) bool
    }

    class IRiskClassifier {
        <<interface>>
        +ClassifyRiskAsync(evt) string
    }

    class IUserProfiler {
        <<interface>>
        +GetProfileAsync(user) UserProfile
        +DeviationScoreAsync(evt) double
    }

    class IMlModelTrainer {
        <<interface>>
        +TrainAnomalyModelAsync(ct)
        +TrainRiskClassifierAsync(ct)
        +TrainUserProfilesAsync(ct)
    }

    class ShareWatcherManager {
        +StartAsync()
        +RefreshWatchers()
        +StopAsync()
    }

    class EventLogScrubber {
        +RunScheduledAsync()
        +RunOnDemandAsync()
    }

    class AuditHub {
        +SubscribeToShare(id)
        +UnsubscribeFromShare(id)
        +SubscribeToAll()
    }

    MonitoredShare "1" --> "*" FileAuditEvent : contains
    ShareWatcherManager ..> MonitoredShare : reads
    ShareWatcherManager ..> FileAuditEvent : produces
    FileAuditEvent ..> IAnomalyDetector : scored by
    FileAuditEvent ..> IRiskClassifier : classified by
    IMlModelTrainer ..> MlModelMetadata : records
    EventLogScrubber ..> EventLogScrubRecord : writes
    AuditHub ..> FileAuditEvent : broadcasts
```

---

## Sequence Diagrams

### 1. Live Event Capture, Attribution, Scoring, and Fan-Out

```mermaid
sequenceDiagram
    actor User as AD User
    participant FS as SMB Share
    participant SEL as Security Event Log
    participant FSW as FileSystemWatcher
    participant ELW as EventLogWatcher
    participant COR as Correlator
    participant CH as Channel buffer
    participant ML as ML Scorer
    participant DB as SQL Server
    participant WEB as Web App notify
    participant HUB as SignalR Hub
    participant ADM as Browser / iPad

    User->>FS: Save / rename / delete file
    FS-->>FSW: Filesystem event
    FS-->>SEL: Security audit 4663/4660
    SEL-->>ELW: Event record
    FSW->>COR: path, action, machine
    ELW->>COR: path, timestamp, SubjectUserName
    COR->>COR: Match on path + ts within 2s
    COR->>CH: Enqueue FileAuditEvent
    CH->>DB: Batched insert (EF Core)
    CH->>ML: Score batch
    ML->>DB: Update AnomalyScore / RiskLevel / IsSuspicious
    CH->>WEB: POST /api/notify (API key)
    WEB->>HUB: Broadcast ReceiveAuditEvent
    HUB-->>ADM: Live event pushed
    Note over ADM: Row animates in, badges coloured by risk
```

### 2. iPad App Login and Live Subscription

```mermaid
sequenceDiagram
    actor Admin
    participant APP as iPad App
    participant API as Web API /api/auth/login
    participant LDAP as AD / LDAP
    participant HUB as SignalR Hub /hubs/audit

    Admin->>APP: Enter DOMAIN\user + password
    APP->>API: POST /api/auth/login
    API->>LDAP: Bind + check AdminGroup membership
    LDAP-->>API: Authenticated, groups
    API-->>APP: { token, expiresAt, displayName }
    APP->>APP: Store JWT in Keychain
    APP->>HUB: Connect with Bearer token
    HUB-->>APP: Connected
    APP->>HUB: SubscribeToAll
    loop Real-time
        HUB-->>APP: ReceiveAuditEvent
        APP->>APP: Prepend to list, cache in SwiftData
    end
    Note over APP: Offline banner shown if<br/>reconnect attempts exhausted
```

### 3. Scheduled Event Log Scrub

```mermaid
sequenceDiagram
    participant SCH as Scrub Scheduler
    participant SCR as EventLogScrubber
    participant SEL as Security Event Log
    participant DB as SQL Server
    participant HUB as SignalR Hub
    participant ADM as Admin clients

    SCH->>SCR: Interval tick (e.g. 60 min)
    SCR->>SEL: Query 4663/4660/4656
    loop Each candidate older than RetainRecentMinutes
        SCR->>DB: Match on FilePath + Timestamp +/- 2s
        alt Match found
            SCR->>SEL: Delete entry
        else No match
            SCR->>SCR: Skip, leave in log
        end
    end
    SCR->>DB: Insert EventLogScrubRecord
    SCR->>HUB: ScrubCompleted(ScrubStatusDto)
    HUB-->>ADM: Update scrub status panel
```

---

## Status / Roadmap

**Release 1.0.0** is feature-complete for the agreed scope and has been validated in a lab environment (Active Directory domain controller, file server and web host on Windows Server, SQL Server 2022 on Linux). It has **not yet been deployed to a production environment**. Some features from the original design differ from the code: the correlation engine does not use a naive path-and-time-window match, and the ledger stores only a pseudonymous subject id.

| Area | Scope | Status |
|---|---|---|
| Watcher Service | Correlation engine, durable spool, reconciliation, read detection via SACL | Released in 1.0.0 |
| Ledger database | SQL Server 2022 ledger tables, pseudonymisation, idempotent migrations | Released in 1.0.0 |
| Web App | Dual auth (Negotiate + JWT), REST API, SignalR, console pages | Released in 1.0.0 (dashboard defects tracked) |
| ML scoring | Anomaly and risk scoring, training, scheduling | Released in 1.0.0 |
| iPad App | JWT login, live feed, event log, offline cache | Released in 1.0.0 |
| Installer | Unattended install with gMSA accounts, smoke check, rollback, uninstall | Released in 1.0.0 |
| Tests | Unit, integration, E2E, load and soak tests | Released in 1.0.0 |
| Phase 2 | Verifiable ledger proofs, alerting, GDPR reports, self-service view, watcher failover | Planned |

### Test Results (lab, release 1.0.0)

- Build with warnings as errors: 0 warnings, 0 errors. Unit, integration and E2E suites plus 402 installer tests pass.
- Fresh unattended install, second run reports no change, smoke test and restart test without event loss.
- Throughput 20 events/s for 5 minutes and 100 events/s for 10 minutes: no lost events.
- Two-hour soak at 100 events/s (720,000 operations): no lost events, 11 duplicate ledger rows; known memory sawtooth of the watcher.

### Known Limitations

- Duplicate ledger rows can appear after a service restart or under long load; no events are lost.
- At 100 events/s the on-disk spool temporarily exceeds the 1,000-entry target.
- Parts of the web dashboard (ML figures, live feed, two menu entries) and authenticated E2E/API load tests are still open.
- Only a single file server has been tested; key sharing for further file servers is not automated yet.

### Non-Functional Targets

- Sustained throughput of **100 events/second** through the Watcher pipeline (verified for 2 hours in the lab, with the limitations above).
- ML real-time scoring adds **under 50 ms per event**.
- **Zero silent event loss**: in-memory failover for up to 10,000 events when SQL is unreachable.
- Event Log scrubbing is **match-guaranteed** — entries without a confirmed SQL match are never removed.

---

## License

Released under the **MIT License**.
