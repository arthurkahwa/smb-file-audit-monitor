-- ============================================================================
-- SMB FILE AUDIT MONITOR — init-database.sql
-- SQL Server 2022+ database initialization script
--
-- IMPLEMENTIERUNGSKOPIE (Issue #10): Quelle der Wahrheit für das DDL ist diese Datei,
-- nicht spec/.../database/init-database.sql. Abweichung zur Spec-Fassung: alle
-- Zeitstempel-Bezeichner „…At“ heißen „…On“ (Spalten, Indizes, Prozedurtext).
-- Bestehende Datenbanken im Spec-Stand: migrations/001-rename-at-to-on.sql.
--
-- CROSS-PLATFORM: this ONE script runs unmodified on BOTH:
--   Development: SQL Server 2022 in a Docker container on Ubuntu (Linux)
--   Production:  SQL Server 2022 native on Windows Server
--
-- It detects the host platform via sys.dm_os_host_info.host_platform and adapts the
-- only thing that genuinely differs: filesystem paths. DO NOT hand-edit this
-- script per environment -- that is exactly the drift the design prevents.
--
-- Portability contract (spec 0.6.1), enforced throughout:
--   * Server audit is TO FILE on both (Linux CANNOT do TO SECURITY_LOG)
--   * Collation set EXPLICITLY and identically (EventKey dedup depends on it)
--   * No xp_cmdshell / OLE / UNC access -- SQL never touches the filesystem for
--     application purposes; the .NET app does all file I/O
--   * No SQL Agent dependency -- all scheduled work is application-driven
--   * Automatic ledger digest upload is AZURE-ONLY, so BOTH environments use the
--     same external, app-driven digest mechanism
--
-- CRITICAL: This is the source of truth for ledger/audit DDL.
-- EF migrations must NEVER ALTER the append-only ledger table.
-- Run this script FIRST, before any EF migrations or application startup.
-- ============================================================================

-- Sitzungsoptionen vor allen Batches mit CREATE/ALTER (Issue #47): sqlcmd ohne -I arbeitet mit QUOTED_IDENTIFIER OFF.
-- Module speichern die Optionen beim Anlegen und scheitern sonst zur Laufzeit an gefilterten Indizes (Fehler 1934).
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

-- Step 0: Create the ledger-enabled database
-- (If it doesn't exist; adjust compatibility level / edition as needed)
IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE name = 'FileAuditDb')
BEGIN
    -- IMPORTANT: this is deliberately NOT a database-level ledger database.
    -- Database-level LEDGER = ON makes EVERY table an updatable ledger table with
    -- immutable history — including dbo.DataSubjects. That would preserve the
    -- pre-shred username forever in ledger history and DEFEAT the post-expiry
    -- crypto-shred entirely (spec 10.4/10.5). Only FileAuditEvents is a ledger
    -- table, declared APPEND_ONLY at the table level below.
    -- [LINUX] Collation set EXPLICITLY and identically in lab and production.
    -- EventKey uniqueness and canonical-path dedup depend on it: a case-SENSITIVE
    -- collation would treat \\FS01\Finance\a.xlsx and \\fs01\finance\a.xlsx as
    -- distinct keys and silently break deduplication (spec 0.7.7).
    CREATE DATABASE FileAuditDb
        CONTAINMENT = NONE
        COLLATE Latin1_General_CI_AS;

    ALTER DATABASE FileAuditDb SET COMPATIBILITY_LEVEL = 160; -- SQL Server 2022

    -- Required for ledger verification (sys.sp_verify_database_ledger).
    ALTER DATABASE FileAuditDb SET ALLOW_SNAPSHOT_ISOLATION ON;
END
GO
-- Eigener Batch: USE wird beim Kompilieren aufgelöst und schlägt sonst fehl (Msg 911),
-- solange die Datenbank im selben Batch erst angelegt wird.

USE FileAuditDb;
GO

-- ============================================================================
-- Platform detection — the ONLY thing that differs between dev and production
-- ============================================================================
-- SERVERPROPERTY('HostPlatform') existiert nicht (liefert NULL) – Plattform aus sys.dm_os_host_info lesen.
DECLARE @HostPlatform NVARCHAR(50) = (SELECT TOP (1) host_platform FROM sys.dm_os_host_info);
DECLARE @AuditPath    NVARCHAR(260);

IF @HostPlatform = N'Linux'
    SET @AuditPath = N'/var/opt/mssql/audit/';   -- MUST be a mounted volume in the container
ELSE
    SET @AuditPath = N'C:\SQLAudit\';           -- must exist and be writable by the SQL service account

PRINT 'Host platform : ' + @HostPlatform;
PRINT 'Audit path    : ' + @AuditPath;
PRINT 'Edition       : ' + CAST(SERVERPROPERTY('Edition') AS NVARCHAR(128));
PRINT 'Collation     : ' + CAST(DATABASEPROPERTYEX('FileAuditDb','Collation') AS NVARCHAR(128));
PRINT '';

-- Guard: production and lab MUST share collation, or EventKey dedup diverges.
IF CAST(DATABASEPROPERTYEX('FileAuditDb','Collation') AS NVARCHAR(128)) <> N'Latin1_General_CI_AS'
    PRINT '*** WARNING: collation is not Latin1_General_CI_AS - canonical-path dedup may diverge from the other environment ***';
GO

-- ============================================================================
-- Step 1: SETUP TDE (Transparent Data Encryption) — commented, enable if required
-- ============================================================================
/*
-- Create a Database Master Key (if not already present).
-- Das Passwort MUSS aus einem Secret-Store stammen (z. B. Azure Key Vault,
-- oder als sqlcmd-Variablen-Parameter bei der Produktion-Installation).
-- Nie hart kodieren!
IF NOT EXISTS (SELECT 1 FROM sys.databases WHERE name = 'FileAuditDb' AND is_master_key_encrypted_by_server = 1)
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = N'<YOUR-STRONG-DBMK-PASSWORD>';
END

-- Create a Certificate to protect the DEK
IF NOT EXISTS (SELECT 1 FROM sys.certificates WHERE name = 'FileAuditDbCert')
BEGIN
    CREATE CERTIFICATE FileAuditDbCert
        WITH SUBJECT = 'TDE Certificate for FileAuditDb';
END

-- Create a Database Encryption Key and enable TDE
IF NOT EXISTS (SELECT 1 FROM sys.dm_database_encryption_keys WHERE database_id = DB_ID('FileAuditDb'))
BEGIN
    CREATE DATABASE ENCRYPTION KEY
        WITH ALGORITHM = AES_256
        ENCRYPTION BY SERVER CERTIFICATE FileAuditDbCert;
    
    ALTER DATABASE FileAuditDb SET ENCRYPTION ON;
END
*/

-- ============================================================================
-- Step 2: Create core tables (non-ledger and ledger)
-- ============================================================================

-- DataSubject — MUTABLE table holding the ONLY place raw identity lives
-- GDPR: the ledger references only SubjectId; identity is here and can be crypto-shredded
IF OBJECT_ID('dbo.DataSubjects', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.DataSubjects
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        SubjectKey NVARCHAR(256) NOT NULL UNIQUE,          -- stable opaque token (HMAC of SID)
        UserName NVARCHAR(256) NULL,                       -- DOMAIN\sAMAccountName; NULLED on erasure
        DisplayName NVARCHAR(256) NULL,                    -- friendly name; NULLED on erasure
        Sid NVARCHAR(256) NULL,                            -- AD SID (stable); NULLED on erasure
        FirstSeen DATETIME2(3) NOT NULL,                   -- UTC
        LastSeen DATETIME2(3) NOT NULL,                    -- UTC
        LegalHold BIT NOT NULL DEFAULT 0,                  -- blocks erasure if 1
        ErasureRequestedOn DATETIME2(3) NULL,
        ErasedOn DATETIME2(3) NULL,                        -- set when crypto-shredded; identity is null
        CONSTRAINT [CK_DataSubjects_NotBothErasedAndHeld] CHECK ((ErasedOn IS NULL OR LegalHold = 0))
    );
    
    -- Seed reserved system subjects
    INSERT INTO dbo.DataSubjects (SubjectKey, UserName, DisplayName, FirstSeen, LastSeen)
    VALUES
        (N'UNKNOWN', N'UNKNOWN', N'[Unattributed Event]', SYSUTCDATETIME(), SYSUTCDATETIME()),
        (N'SYSTEM', N'SYSTEM', N'[System Account]', SYSUTCDATETIME(), SYSUTCDATETIME());
    
    CREATE NONCLUSTERED INDEX IX_DataSubjects_Sid ON dbo.DataSubjects(Sid);
    CREATE NONCLUSTERED INDEX IX_DataSubjects_LastSeen ON dbo.DataSubjects(LastSeen DESC);
    CREATE NONCLUSTERED INDEX IX_DataSubjects_ErasedOn ON dbo.DataSubjects(ErasedOn) 
        WHERE ErasedOn IS NOT NULL;
END

-- MonitoredServer — file servers running the Watcher Service
IF OBJECT_ID('dbo.MonitoredServers', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.MonitoredServers
    (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        MachineName NVARCHAR(256) NOT NULL UNIQUE,         -- hostname (can change; not the key)
        InstanceId UNIQUEIDENTIFIER NOT NULL UNIQUE,        -- generated at watcher startup (rename-proof)
        DisplayName NVARCHAR(256) NOT NULL,
        IsEnabled BIT NOT NULL DEFAULT 1,
        RegisteredOn DATETIME2(3) NOT NULL,
        LastHeartbeatOn DATETIME2(3) NULL,
        WatcherVersion NVARCHAR(50) NULL,
        IpAddress NVARCHAR(45) NULL,
        LastScrubOn DATETIME2(3) NULL,
        EnableFileShareAuditing BIT NOT NULL DEFAULT 0,    -- admin opt-in; "flagged" for optional 5140/5145 client-IP enrichment (spec 3b.4/GPO Phase 1b)
        DbPrincipal NVARCHAR(256) NULL,                    -- ORIGINAL_LOGIN() des Watchers (Issue #17); NULL = noch nicht gebunden
        ExpectedDbPrincipal NVARCHAR(256) NULL             -- vom Admin vorab hinterlegter Login; nur dieser darf die Zeile per Register binden
    );
    
    CREATE NONCLUSTERED INDEX IX_MonitoredServers_LastHeartbeatOn ON dbo.MonitoredServers(LastHeartbeatOn DESC)
        WHERE IsEnabled = 1;
END

-- MonitoredShare — SMB shares being audited
IF OBJECT_ID('dbo.MonitoredShares', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.MonitoredShares
    (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        MonitoredServerId INT NOT NULL,
        UncPath NVARCHAR(256) NOT NULL,                     -- \\FS01\Finance
        LocalPath NVARCHAR(256) NULL,                       -- D:\Shares\Finance (resolved at watcher registration)
        DisplayName NVARCHAR(256) NOT NULL,
        IsEnabled BIT NOT NULL DEFAULT 1,
        Unresolved BIT NOT NULL DEFAULT 0,                  -- 1 if LocalPath could not be resolved
        IncludeSubdirectories BIT NOT NULL DEFAULT 1,
        FileFilter NVARCHAR(256) NULL,                      -- e.g., *.txt;*.xlsx
        ExcludePatterns NVARCHAR(MAX) NULL,                 -- JSON array of patterns to ignore
        EnableReadAuditing BIT NOT NULL DEFAULT 0,
        CreatedOn DATETIME2(3) NOT NULL,
        LastEventOn DATETIME2(3) NULL,
        CONSTRAINT [FK_MonitoredShares_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id),
        CONSTRAINT [UQ_MonitoredShares_ServerShare] 
            UNIQUE (MonitoredServerId, UncPath)
    );
    
    CREATE NONCLUSTERED INDEX IX_MonitoredShares_ServerId ON dbo.MonitoredShares(MonitoredServerId)
        WHERE IsEnabled = 1;
    CREATE NONCLUSTERED INDEX IX_MonitoredShares_LastEventOn ON dbo.MonitoredShares(LastEventOn DESC);
END

-- ============================================================================
-- FileAuditEvents — APPEND-ONLY LEDGER TABLE (the immutable audit fact)
-- ============================================================================
IF OBJECT_ID('dbo.FileAuditEvents', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.FileAuditEvents
    (
        Id BIGINT IDENTITY(1,1) NOT NULL PRIMARY KEY,   -- T-SQL identity (NOT ANSI GENERATED ALWAYS)
        FilePath NVARCHAR(1000) NOT NULL,                   -- sanitized; if truncated, PathTruncated=1
        PathTruncated BIT NOT NULL DEFAULT 0,
        Action NVARCHAR(50) NOT NULL,                       -- Create|Update|Delete|Rename|PermissionChange|Move
        SubjectId BIGINT NOT NULL,                          -- FK to DataSubjects (PSEUDONYM, not raw username)
        Timestamp DATETIME2(3) NOT NULL,                    -- event time (UTC)
        IngestTime DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(), -- when inserted (UTC)
        OldFilePath NVARCHAR(1000) NULL,                    -- for Rename/Move
        MachineName NVARCHAR(256) NOT NULL,                 -- originating file server
        MonitoredShareId INT NOT NULL,
        MonitoredServerId INT NOT NULL,
        AttributionState NVARCHAR(50) NOT NULL,             -- Matched|Inferred|NoSubject|NoFsEvent|Ambiguous|Reconciled
        CorrelationConfidence FLOAT NOT NULL,               -- 0.0 - 1.0
        EventKey NVARCHAR(256) NOT NULL UNIQUE,             -- dedup/idempotency key (deterministic hash)
        CorrelationAmbiguity NVARCHAR(MAX) NULL,            -- JSON array of ambiguous subjects (if AttributionState=Ambiguous)
        ClientIpAddress NVARCHAR(45) NULL,                  -- OPTIONAL enrichment from a correlated Audit File Share
                                                             -- event (5145). Null if unavailable/not enabled/local access.
                                                             -- Same pseudonymization/retention reasoning as the rest of
                                                             -- the row applies (spec 10.3) - not a separate data category.
        
        -- Ledger configuration: append-only, no updates/deletes
        CONSTRAINT [FK_FileAuditEvents_DataSubjects] 
            FOREIGN KEY (SubjectId) REFERENCES dbo.DataSubjects(Id),
        CONSTRAINT [FK_FileAuditEvents_MonitoredShares] 
            FOREIGN KEY (MonitoredShareId) REFERENCES dbo.MonitoredShares(Id),
        CONSTRAINT [FK_FileAuditEvents_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id),
        CONSTRAINT [CK_FileAuditEvents_TimestampLogic] 
            CHECK (Timestamp >= '2000-01-01' AND Timestamp <= SYSUTCDATETIME())
    )
    WITH (LEDGER = ON (APPEND_ONLY = ON));
    
    -- Indexes on the ledger fact table (read-heavy, no updates)
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_Timestamp 
        ON dbo.FileAuditEvents(Timestamp DESC);
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_SubjectId_Timestamp 
        ON dbo.FileAuditEvents(SubjectId, Timestamp DESC);
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_Action_Timestamp 
        ON dbo.FileAuditEvents(Action, Timestamp DESC);
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_ShareId_Timestamp 
        ON dbo.FileAuditEvents(MonitoredShareId, Timestamp DESC);
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_ServerId_Timestamp 
        ON dbo.FileAuditEvents(MonitoredServerId, Timestamp DESC);
    CREATE NONCLUSTERED INDEX IX_FileAuditEvents_EventKey 
        ON dbo.FileAuditEvents(EventKey);
    
    -- Partitioning by month on Timestamp (for archival and performance)
    -- Note: Partition function/scheme is created below
END

-- Partition function and scheme for FileAuditEvents (month-based)
IF NOT EXISTS (SELECT 1 FROM sys.partition_functions WHERE name = 'pf_FileAuditEvents_Monthly')
BEGIN
    CREATE PARTITION FUNCTION pf_FileAuditEvents_Monthly (DATETIME2)
        AS RANGE LEFT FOR VALUES
        (
            '2024-01-01', '2024-02-01', '2024-03-01', '2024-04-01', '2024-05-01', '2024-06-01',
            '2024-07-01', '2024-08-01', '2024-09-01', '2024-10-01', '2024-11-01', '2024-12-01',
            '2025-01-01', '2025-02-01', '2025-03-01', '2025-04-01', '2025-05-01', '2025-06-01',
            '2025-07-01', '2025-08-01', '2025-09-01', '2025-10-01', '2025-11-01', '2025-12-01'
        );
    
    CREATE PARTITION SCHEME ps_FileAuditEvents_Monthly
        AS PARTITION pf_FileAuditEvents_Monthly ALL TO ([PRIMARY]);
    
    -- NOTE: To actually use partitioning, the clustered index must be rebuilt on the scheme.
    -- This is commented because it requires downtime; do this during off-hours if needed:
    -- ALTER INDEX PK__FileAuditEvents ON dbo.FileAuditEvents
    --     REBUILD WITH (DATA_COMPRESSION = PAGE, FILLFACTOR = 90)
    --     ON ps_FileAuditEvents_Monthly;
END

-- FileAuditEventScores — mutable enrichment, 1:1 with FileAuditEvents
IF OBJECT_ID('dbo.FileAuditEventScores', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.FileAuditEventScores
    (
        FileAuditEventId BIGINT PRIMARY KEY,
        AnomalyScore FLOAT NULL,                            -- 0.0 - 1.0
        RiskLevel NVARCHAR(50) NULL,                        -- Low|Medium|High|Critical
        IsSuspicious BIT NULL,                              -- ML binary result
        ScoredOn DATETIME2(3) NULL,
        ModelVersion NVARCHAR(100) NULL,
        
        CONSTRAINT [FK_FileAuditEventScores_FileAuditEvents] 
            FOREIGN KEY (FileAuditEventId) REFERENCES dbo.FileAuditEvents(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_FileAuditEventScores_RiskLevel 
        ON dbo.FileAuditEventScores(RiskLevel)
        WHERE RiskLevel IN ('High', 'Critical') AND IsSuspicious = 1;
END

-- ============================================================================
-- Step 3: Operational & observability tables
-- ============================================================================

-- DeadLetterEvent — unwritable events after retries
IF OBJECT_ID('dbo.DeadLetterEvents', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.DeadLetterEvents
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        CapturedOn DATETIME2(3) NOT NULL,
        MonitoredServerId INT NOT NULL,
        RawPayloadJson NVARCHAR(MAX) NOT NULL,             -- PSEUDONYMIZED before insert: SubjectId substituted, raw username/SID removed (spec 10.9). Never an ungoverned identity copy.
        FailureReason NVARCHAR(MAX) NOT NULL,
        AttemptCount INT NOT NULL DEFAULT 1,
        Status NVARCHAR(50) NOT NULL DEFAULT 'Pending',   -- Pending|Replayed|Discarded
        ResolvedOn DATETIME2(3) NULL,
        WriterPrincipal NVARCHAR(256) NULL,               -- ORIGINAL_LOGIN() des schreibenden Watchers (#30); Replay prüft die Bindung
        CONSTRAINT [FK_DeadLetterEvents_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_DeadLetterEvents_Status 
        ON dbo.DeadLetterEvents(Status)
        WHERE Status = 'Pending';
END

-- ReconciliationScanRecord — downtime gap filling
IF OBJECT_ID('dbo.ReconciliationScanRecords', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.ReconciliationScanRecords
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        MonitoredServerId INT NOT NULL,
        MonitoredShareId INT NOT NULL,
        StartedOn DATETIME2(3) NOT NULL,
        CompletedOn DATETIME2(3) NULL,
        ScanType NVARCHAR(50) NOT NULL,                     -- Startup|Scheduled|GapFill
        FilesScanned INT NOT NULL DEFAULT 0,
        DiscrepanciesFound INT NOT NULL DEFAULT 0,
        Status NVARCHAR(50) NOT NULL,                       -- Running|Completed|Failed
        Error NVARCHAR(MAX) NULL,
        CONSTRAINT [FK_ReconciliationScanRecords_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id),
        CONSTRAINT [FK_ReconciliationScanRecords_MonitoredShares] 
            FOREIGN KEY (MonitoredShareId) REFERENCES dbo.MonitoredShares(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_ReconciliationScanRecords_ShareId_StartedOn 
        ON dbo.ReconciliationScanRecords(MonitoredShareId, StartedOn DESC);
END

-- AuditConfigCheckRecord — SACL and audit-policy health checks
IF OBJECT_ID('dbo.AuditConfigCheckRecords', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuditConfigCheckRecords
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        MonitoredShareId INT NOT NULL,
        CheckedOn DATETIME2(3) NOT NULL,
        AuditPolicyOk BIT NOT NULL,                         -- "Audit object access" enabled
        SaclPresent BIT NOT NULL,                           -- SACL on root + sampled subfolders
        Reachable BIT NOT NULL,
        FileShareAuditPolicyOk BIT NULL,                    -- NULL = hosting server not flagged (not applicable); else checked result
        Detail NVARCHAR(MAX) NULL,
        CONSTRAINT [FK_AuditConfigCheckRecords_MonitoredShares] 
            FOREIGN KEY (MonitoredShareId) REFERENCES dbo.MonitoredShares(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_AuditConfigCheckRecords_ShareId_CheckedOn 
        ON dbo.AuditConfigCheckRecords(MonitoredShareId, CheckedOn DESC);
END

-- AppAuditLog — application-level audit trail of privileged actions
-- This is an append-only record of who did what to the audit platform itself
IF OBJECT_ID('dbo.AppAuditLog', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AppAuditLog
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        ActorName NVARCHAR(256) NOT NULL,                   -- DOMAIN\admin (raw, not pseudonym; scoped access logs this)
        Action NVARCHAR(256) NOT NULL,                      -- Login|ShareCreated|ShareDeleted|ScrubTriggered|ErasureExecuted|etc
        ResourceType NVARCHAR(50) NULL,                     -- Server|Share|Subject|Retention|etc
        ResourceId NVARCHAR(256) NULL,
        Detail NVARCHAR(MAX) NULL,
        ActedOn DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
        SourceIpAddress NVARCHAR(45) NULL,
        Result NVARCHAR(50) NOT NULL,                       -- Success|Failure|Denied
        ErrorReason NVARCHAR(MAX) NULL
    );
    
    CREATE NONCLUSTERED INDEX IX_AppAuditLog_ActedOn 
        ON dbo.AppAuditLog(ActedOn DESC);
    CREATE NONCLUSTERED INDEX IX_AppAuditLog_Action 
        ON dbo.AppAuditLog(Action, ActedOn DESC);
END

-- AppSettings — über die Einstellungsseite geänderte Engine-/Anzeigeparameter (Issue #31).
-- Nur Abweichungen vom Standard aus appsettings.json; die Historie steht im AppAuditLog (Action = SettingChanged).
-- Umgebungsspezifische Schlüssel und Geheimnisse werden hier nie abgelegt.
IF OBJECT_ID('dbo.AppSettings', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AppSettings
    (
        SettingKey NVARCHAR(128) NOT NULL CONSTRAINT PK_AppSettings PRIMARY KEY,
        SettingValue NVARCHAR(400) NOT NULL,
        ChangedBy NVARCHAR(256) NOT NULL,
        ChangedOn DATETIME2(3) NOT NULL CONSTRAINT DF_AppSettings_ChangedOn DEFAULT SYSUTCDATETIME()
    );
END

-- JwtRevocations — serverseitige JWT-Sperrliste der Web-App (Issue #71). Übersteht Neustarts der Web-App.
-- RevocationKind: Token (Schlüssel = jti) oder User (Schlüssel = Anmeldename in Großschreibung, gilt für alle bis
-- RevokedOn ausgestellten Token). Abgelaufene Zeilen (ExpiresOn) löscht die Web-App beim Laden; höchstens 24 h für User.
IF OBJECT_ID('dbo.JwtRevocations', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.JwtRevocations
    (
        RevocationKind NVARCHAR(10) NOT NULL CONSTRAINT CK_JwtRevocations_Kind CHECK (RevocationKind IN (N'Token', N'User')),
        RevocationKey NVARCHAR(256) NOT NULL,
        RevokedOn DATETIME2(3) NOT NULL,
        ExpiresOn DATETIME2(3) NOT NULL,
        CONSTRAINT PK_JwtRevocations PRIMARY KEY (RevocationKind, RevocationKey)
    );
    CREATE NONCLUSTERED INDEX IX_JwtRevocations_ExpiresOn ON dbo.JwtRevocations(ExpiresOn);
END

-- ============================================================================
-- Step 4: GDPR tables
-- ============================================================================

-- DataSubjectRequest — DSAR, erasure, rectification, restriction, objection
IF OBJECT_ID('dbo.DataSubjectRequests', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.DataSubjectRequests
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        RequestType NVARCHAR(50) NOT NULL,                  -- Access|Erasure|Rectification|Restriction|Objection
        SubjectId BIGINT NULL,                              -- resolved DataSubject (nullable until matched)
        RequestedFor NVARCHAR(256) NOT NULL,                -- identifier as supplied by requester
        RequestedByAdmin NVARCHAR(256) NOT NULL,
        RequestedOn DATETIME2(3) NOT NULL,
        Status NVARCHAR(50) NOT NULL DEFAULT 'Open',       -- Open|InProgress|Fulfilled|Rejected
        RejectionReason NVARCHAR(MAX) NULL,                 -- Art. 17(3) exemption, legal obligation, etc
        FulfilledOn DATETIME2(3) NULL,
        ArtifactPath NVARCHAR(MAX) NULL,                    -- export package for Access requests
        DueOn DATETIME2(3) NOT NULL,                        -- RequestedOn + 30 days by default
        CONSTRAINT [FK_DataSubjectRequests_DataSubjects] 
            FOREIGN KEY (SubjectId) REFERENCES dbo.DataSubjects(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_DataSubjectRequests_Status_DueOn 
        ON dbo.DataSubjectRequests(Status, DueOn)
        WHERE Status IN ('Open', 'InProgress');
    CREATE NONCLUSTERED INDEX IX_DataSubjectRequests_SubjectId 
        ON dbo.DataSubjectRequests(SubjectId)
        WHERE SubjectId IS NOT NULL;
END

-- RetentionPolicy — enforced storage-limitation rules
IF OBJECT_ID('dbo.RetentionPolicies', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.RetentionPolicies
    (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        Name NVARCHAR(256) NOT NULL UNIQUE,
        RetentionDays INT NOT NULL,                         -- days to retain facts; after this, archival + shred-eligible
        ArchiveBeforePurge BIT NOT NULL DEFAULT 1,          -- 1 = export before purge
        Enabled BIT NOT NULL DEFAULT 1,
        LegalBasis NVARCHAR(MAX) NULL,                      -- documented basis (Art. 6, Art. 9, etc)
        UpdatedOn DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
        UpdatedByAdmin NVARCHAR(256) NOT NULL,
        CONSTRAINT [CK_RetentionPolicies_Days] CHECK (RetentionDays > 0)
    );
    
    -- Seed a default policy
    IF NOT EXISTS (SELECT 1 FROM dbo.RetentionPolicies WHERE Name = 'Default')
    BEGIN
        INSERT INTO dbo.RetentionPolicies (Name, RetentionDays, Enabled, LegalBasis, UpdatedByAdmin)
        VALUES (N'Default', 1095, 1, N'Security-first retention. Legitimate interest + legal obligation (Art. 6(1)(f)/(c)): insider-threat detection and forensic attribution. Erasure exempt under Art. 17(3). 3-year window keyed to German limitation period (BGB ss 195/199); attribution becomes deletion-eligible only after the window elapses and no legal hold applies.', N'system');
    END
END

-- EventLogScrubRecord — audit log of scrubbing operations
IF OBJECT_ID('dbo.EventLogScrubRecords', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.EventLogScrubRecords
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        MonitoredServerId INT NOT NULL,
        ScrubTimestamp DATETIME2(3) NOT NULL,
        EventsProcessed INT NOT NULL DEFAULT 0,
        EventsScrubbed INT NOT NULL DEFAULT 0,
        TriggerType NVARCHAR(50) NOT NULL,                  -- Scheduled|OnDemand
        DurationMs INT NOT NULL,
        Outcome NVARCHAR(30) NOT NULL DEFAULT N'Completed',  -- Completed|Failed|DataAtRisk (#25)
        RiskFromRecordId BIGINT NULL,                       -- bei DataAtRisk: gefährdeter RecordId-Bereich
        RiskToRecordId BIGINT NULL,
        CONSTRAINT [FK_EventLogScrubRecords_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_EventLogScrubRecords_ServerId_ScrubTimestamp 
        ON dbo.EventLogScrubRecords(MonitoredServerId, ScrubTimestamp DESC);
END

-- MlModelMetadata — track ML model versions
IF OBJECT_ID('dbo.MlModelMetadata', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.MlModelMetadata
    (
        Id INT IDENTITY(1,1) PRIMARY KEY,
        ModelName NVARCHAR(256) NOT NULL,                   -- AnomalyDetection|RiskClassification|etc
        TrainedOn DATETIME2(3) NOT NULL,
        TrainingEventCount INT NOT NULL,
        Accuracy FLOAT NOT NULL,                            -- 0.0 - 1.0
        ModelFilePath NVARCHAR(MAX) NOT NULL,               -- path to .zip model file
        IsActive BIT NOT NULL DEFAULT 0,
        -- SHA-256 (hex) von model.zip und meta.json: vor dem Laden geprüft (Issue #70, Sicherheitsbefund)
        ModelSha256 CHAR(64) NULL,
        MetaSha256 CHAR(64) NULL
    );

    -- A UNIQUE CONSTRAINT cannot carry a WHERE clause in T-SQL; it must be a
    -- filtered unique INDEX. Enforces "only one active model per model name".
    CREATE UNIQUE NONCLUSTERED INDEX UX_MlModelMetadata_NameActive
        ON dbo.MlModelMetadata(ModelName)
        WHERE IsActive = 1;
END

-- LedgerVerificationRecord — tamper-check audit trail
IF OBJECT_ID('dbo.LedgerVerificationRecords', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.LedgerVerificationRecords
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        VerifiedOn DATETIME2(3) NOT NULL,
        Succeeded BIT NOT NULL,                             -- 0 = TAMPER DETECTED (CRITICAL ALERT)
        TriggerType NVARCHAR(50) NOT NULL,                  -- Scheduled|OnDemand
        DigestSource NVARCHAR(MAX) NULL,                    -- where the trusted digest came from
        FailureDetail NVARCHAR(MAX) NULL,                   -- populated if Succeeded=0
        DurationMs INT NOT NULL
    );
    
    CREATE NONCLUSTERED INDEX IX_LedgerVerificationRecords_VerifiedOn 
        ON dbo.LedgerVerificationRecords(VerifiedOn DESC);
    CREATE NONCLUSTERED INDEX IX_LedgerVerificationRecords_Succeeded 
        ON dbo.LedgerVerificationRecords(Succeeded, VerifiedOn DESC);
END

-- ============================================================================
-- Step 5: SQL Server Audit (logs all access to the audit database itself)
-- ============================================================================

-- Create the server audit (writes to Security log or a specified file)
IF NOT EXISTS (SELECT 1 FROM sys.server_audits WHERE name = 'FileAuditDb_Audit')
BEGIN
    -- TO FILE on BOTH platforms (spec 0.6.1 rule 3). Windows *could* use
    -- TO SECURITY_LOG; Linux CANNOT, so TO FILE keeps one code path.
    -- On Linux the path MUST be a mounted volume, or the audit trail lives in the
    -- container's writable layer and dies with `docker rm`.
    --
    -- The audit path must NOT be the ledger digest WORM store: audit records naming
    -- a data subject would otherwise land in immutable storage that post-expiry
    -- shredding can never reach (spec 10.9).
    DECLARE @HostPlatform2 NVARCHAR(50) = (SELECT TOP (1) host_platform FROM sys.dm_os_host_info);
    DECLARE @AuditPath2 NVARCHAR(260) =
        CASE WHEN @HostPlatform2 = N'Linux' THEN N'/var/opt/mssql/audit/' ELSE N'C:\SQLAudit\' END;

    DECLARE @sql NVARCHAR(MAX) = N'
        CREATE SERVER AUDIT FileAuditDb_Audit
            TO FILE (FILEPATH = N''' + @AuditPath2 + N''', MAXSIZE = 1024 MB, MAX_ROLLOVER_FILES = 32)
            WITH (ON_FAILURE = FAIL_OPERATION, QUEUE_DELAY = 1000);';
    -- Zielverzeichnis muss existieren (sonst Msg 33072). Einmaliger Setup-Schritt, idempotent;
    -- kein Dateizugriff der Anwendung. Auf Linux liegt es unter /var/opt/mssql (gemountetes Volume).
    EXEC master.sys.xp_create_subdir @AuditPath2;
    -- Server-Audits nur im Kontext von master anlegbar (Msg 33074).
    EXEC master.sys.sp_executesql @sql;
    -- STATE ist in CREATE SERVER AUDIT nicht zulässig; Aktivierung separat.
    EXEC master.sys.sp_executesql N'ALTER SERVER AUDIT FileAuditDb_Audit WITH (STATE = ON);';

    PRINT 'Server audit created at ' + @AuditPath2;
END

-- Create the database audit specification (what to audit within FileAuditDb)
IF NOT EXISTS (SELECT 1 FROM sys.database_audit_specifications WHERE name = 'FileAuditDb_AuditSpec')
BEGIN
    CREATE DATABASE AUDIT SPECIFICATION FileAuditDb_AuditSpec
        FOR SERVER AUDIT FileAuditDb_Audit
        -- Aktionen kommagetrennt mit EINER ON-Klausel; je Objekt/Gruppe ein eigenes ADD.
        -- SELECT/INSERT/UPDATE/DELETE/EXECUTE auf allen dbo-Objekten (DELETE selten, nie auf dem Ledger)
        ADD (SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::dbo BY public),
        -- DDL-Änderungen (in Produktion selten); im CREATE, da ALTER bei STATE = ON nicht möglich ist
        ADD (SCHEMA_OBJECT_CHANGE_GROUP)
        WITH (STATE = ON);
END

-- ============================================================================
-- Step 6: Configure Ledger Digest Storage (WORM target)
-- ============================================================================

-- [LINUX / ON-PREM] AUTOMATIC DIGEST UPLOAD IS NOT AVAILABLE HERE.
-- Microsoft supports automatic digest generation/storage ONLY to Azure Storage
-- accounts. There is no on-prem target, so LEDGER_DIGEST_STORAGE_ENDPOINT cannot
-- be used in this deployment. Digests MUST be generated and stored externally.
--
-- MECHANISM (spec 0.7.4): the web app's ledger service, on a schedule (default
-- every 30 minutes), executes:
--
--     EXEC sys.sp_generate_database_ledger_digest;
--
-- and writes the returned JSON, timestamped, to the WORM share:
--     Development: \\LABWORM\LedgerDigests
--     Production:  \\WORM01.ap-architekten.local\LedgerDigests
--
-- Custody SHOULD be independent of the Ubuntu host / docker admins wherever an
-- organization can support it -- that independence is what turns the external
-- digest into "an admin cannot tamper UNDETECTABLY" rather than just "another
-- copy the same admin can also edit". Anyone in the `docker` group is
-- effectively root over the database files.
--
-- IN THIS DEPLOYMENT, independence does NOT hold: the same two named
-- administrators (see ENVIRONMENT.md ss7) administer both the host and the WORM
-- share. This is an accepted, documented risk (spec Component 10.11), not an
-- oversight -- do not silently "fix" it by assuming separate custody exists.
--
-- VERIFICATION: collect the stored digests into a JSON array and pass to:
--
--     EXEC sys.sp_verify_database_ledger @digests;
--
-- Results are recorded in dbo.LedgerVerificationRecords. Requires snapshot
-- isolation (enabled at Step 0).
--
-- RESIDUAL WINDOW: tampering between two digest generations is not detectable.
-- The 30-minute default must be documented in the DPIA.

-- Inspect current digest locations / ledger state:
--   SELECT * FROM sys.database_ledger_digest_locations;
--   SELECT * FROM sys.database_ledger_blocks;

-- ============================================================================
-- Step 7: Create least-privilege roles
-- ============================================================================

-- LOGIN TYPE differs by environment; the ROLE SPLIT BELOW IS IDENTICAL (spec 0.6.1 rule 7):
--   Production (Windows SQL): AD logins for the watcher/web-app service accounts,
--                             Integrated Security, NO password anywhere.
--   Development (Linux container): SQL logins sfam_watcher / sfam_webapp; passwords
--                             held in DPAPI on the Windows hosts, never in config.
-- This is a CONNECTION STRING concern only - zero code difference. Never use 'sa'.
--
-- role_watcher — for the Watcher Service instances
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'role_watcher' AND type = 'R')
BEGIN
    CREATE ROLE role_watcher;
    
    -- INSERT on scores. Das Ledger FileAuditEvents erreicht der Watcher nur über usp_Watcher_InsertAuditEvents
    -- (Issue #17): kein direktes INSERT/SELECT, siehe DENY unten.
    GRANT INSERT ON dbo.FileAuditEventScores TO role_watcher;
    
    -- INSERT on operational tables
    -- DeadLetterEvents: kein direktes INSERT, nur über usp_Watcher_WriteDeadLetter (#30)
    -- ReconciliationScanRecords: nur über usp_Watcher_RecordReconciliationScan (Issue #24), kein direktes INSERT
    -- EventLogScrubRecords: kein direktes INSERT, nur über usp_Watcher_RecordScrub (#25)

    -- Read configuration
    GRANT SELECT ON dbo.RetentionPolicies TO role_watcher;

    -- Issue #17 (Least Privilege): KEIN direkter Zugriff auf MonitoredServers, MonitoredShares und
    -- DataSubjects (auch kein SELECT: InstanceIds fremder Server bleiben unsichtbar) und KEIN EXECUTE auf das
    -- ganze Schema. Die eigene Konfiguration liefert usp_Watcher_GetMyConfig. Registrierung, Heartbeat, LocalPath und
    -- DataSubject-Upsert laufen ausschließlich über usp_Watcher_* (EXECUTE-Grants in Step 8b).

    -- DENY all dangerous operations
    DENY SELECT ON dbo.FileAuditEvents TO role_watcher;
    DENY INSERT ON dbo.FileAuditEvents TO role_watcher;
    -- Issue #23: AuditConfigCheckRecords nur über usp_Watcher_RecordAuditConfigCheck
    DENY INSERT ON dbo.AuditConfigCheckRecords TO role_watcher;
    DENY INSERT ON dbo.DeadLetterEvents TO role_watcher;
    DENY DELETE ON dbo.FileAuditEvents TO role_watcher;
    DENY UPDATE ON dbo.FileAuditEvents TO role_watcher;
    DENY ALTER ON SCHEMA::dbo TO role_watcher;
END

-- role_webapp — for the ASP.NET Core Web App
IF NOT EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'role_webapp' AND type = 'R')
BEGIN
    CREATE ROLE role_webapp;
    
    -- SELECT everything (read-only for most things)
    GRANT SELECT ON dbo.FileAuditEvents TO role_webapp;
    GRANT SELECT ON dbo.FileAuditEventScores TO role_webapp;
    GRANT SELECT ON dbo.MonitoredServers TO role_webapp;
    GRANT SELECT ON dbo.MonitoredShares TO role_webapp;
    GRANT SELECT ON dbo.DataSubjects TO role_webapp;
    GRANT SELECT ON dbo.DeadLetterEvents TO role_webapp;
    GRANT SELECT ON dbo.ReconciliationScanRecords TO role_webapp;
    GRANT SELECT ON dbo.AuditConfigCheckRecords TO role_webapp;
    GRANT SELECT ON dbo.EventLogScrubRecords TO role_webapp;
    GRANT SELECT ON dbo.MlModelMetadata TO role_webapp;
    GRANT SELECT ON dbo.LedgerVerificationRecords TO role_webapp;
    GRANT SELECT ON dbo.AppAuditLog TO role_webapp;
    GRANT SELECT ON dbo.DataSubjectRequests TO role_webapp;
    GRANT SELECT ON dbo.RetentionPolicies TO role_webapp;
    
    -- INSERT/UPDATE operational tables
    GRANT INSERT, UPDATE ON dbo.MonitoredServers TO role_webapp;
    GRANT INSERT, UPDATE, DELETE ON dbo.MonitoredShares TO role_webapp;
    GRANT INSERT, UPDATE ON dbo.MlModelMetadata TO role_webapp;
    -- ML-Bewertung zentral in der Web-App (Issue #70): nur INSERT, Ledger FileAuditEvents bleibt unberührt
    GRANT INSERT ON dbo.FileAuditEventScores TO role_webapp;
    GRANT INSERT ON dbo.LedgerVerificationRecords TO role_webapp;
    GRANT INSERT ON dbo.AppAuditLog TO role_webapp;
    GRANT INSERT, UPDATE ON dbo.DataSubjectRequests TO role_webapp;
    GRANT INSERT, UPDATE ON dbo.DeadLetterEvents TO role_webapp;
    GRANT INSERT, UPDATE ON dbo.ReconciliationScanRecords TO role_webapp;
    GRANT INSERT, UPDATE ON dbo.RetentionPolicies TO role_webapp;
    -- Identity writes: upsert on first sighting, LastSeen updates, and the
    -- post-expiry crypto-shred. NOTE (spec 10.4): nothing at the DB layer prevents
    -- a premature shred — eligibility is enforced in application code via
    -- usp_MarkExpiredSubjectsShredEligible. For DB-side enforcement, move the shred
    -- behind a dedicated proc that re-checks eligibility and revoke this UPDATE.
    GRANT INSERT, UPDATE ON dbo.DataSubjects TO role_webapp;
    
    -- EXECUTE: kein Schema-weites Recht (Issue #17). Die konkreten Prozeduren (usp_PurgeOldScores,
    -- usp_MarkExpiredSubjectsShredEligible, usp_GetEventStats, usp_Admin_*) werden in Step 8b erteilt; die
    -- Watcher-Prozeduren sind für role_webapp per DENY gesperrt.
    
    -- DENY ledger fact mutations and schema changes
    DENY DELETE ON dbo.FileAuditEvents TO role_webapp;
    DENY UPDATE ON dbo.FileAuditEvents TO role_webapp;
    DENY ALTER ON SCHEMA::dbo TO role_webapp;
END

-- Issue #28: Ledger-Verifikation (sys.sp_verify_database_ledger) verlangt VIEW LEDGER CONTENT; die Digest-Erzeugung
-- (sys.sp_generate_database_ledger_digest) läuft mit den vorhandenen Rechten. Idempotent, auch für bestehende Rollen.
GRANT VIEW LEDGER CONTENT TO role_webapp;

-- Issue #31: Einstellungsseite liest und ändert dbo.AppSettings. Idempotent, auch für bestehende Rollen.
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'role_webapp' AND type = 'R')
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.AppSettings TO role_webapp;

-- Issue #71: JWT-Sperrliste. Idempotent, auch für bestehende Rollen.
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = 'role_webapp' AND type = 'R')
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.JwtRevocations TO role_webapp;

-- ============================================================================
-- Step 8: Create stored procedures
-- ============================================================================

-- usp_PurgeOldScores — nightly deletion of old scores (not ledger fact)
IF OBJECT_ID('dbo.usp_PurgeOldScores', 'P') IS NULL
BEGIN
    EXEC sys.sp_executesql N'
        CREATE PROCEDURE dbo.usp_PurgeOldScores
            @RetentionDays INT = 90,
            @BatchSize INT = 10000
        AS
        BEGIN
            SET NOCOUNT ON;
            
            DECLARE @CutoffDate DATETIME2 = DATEADD(DAY, -@RetentionDays, CAST(SYSUTCDATETIME() AS DATE));
            DECLARE @RowsDeleted INT = 0;
            
            WHILE 1 = 1
            BEGIN
                DELETE TOP (@BatchSize) FROM dbo.FileAuditEventScores
                WHERE FileAuditEventId IN (
                    SELECT Id FROM dbo.FileAuditEvents
                    WHERE Timestamp < @CutoffDate
                );
                
                SET @RowsDeleted = @@ROWCOUNT;
                IF @RowsDeleted = 0 BREAK;
                
                WAITFOR DELAY ''00:00:01'';  -- 1 second between batches to avoid log explosion
            END
            
            INSERT INTO dbo.AppAuditLog 
                (ActorName, Action, ResourceType, Detail, Result)
            VALUES
                (SYSTEM_USER, N''PurgeOldScores'', N''Retention'', 
                 N''Purged scores older than '' + CAST(@RetentionDays AS NVARCHAR(10)) + N'' days'',
                 N''Success'');
        END
    ';
END

-- usp_MarkExpiredSubjectsShredEligible — retention-expiry job (3-year statute window)
-- Mirror of the removed auto-shred, keyed on the limitation period instead of 90 days.
-- Marks a subject deletion-eligible ONLY if: no in-window event references it, no legal hold,
-- no open data-subject request. Does NOT shred here — shredding is a separate audited step.
IF OBJECT_ID('dbo.usp_MarkExpiredSubjectsShredEligible', 'P') IS NULL
BEGIN
    EXEC sys.sp_executesql N'
        CREATE PROCEDURE dbo.usp_MarkExpiredSubjectsShredEligible
            @RetentionDays INT = 1095   -- 3 years (BGB ss 195/199)
        AS
        BEGIN
            SET NOCOUNT ON;
            DECLARE @Cutoff DATETIME2 = DATEADD(DAY, -@RetentionDays, SYSUTCDATETIME());

            -- Subjects whose most recent in-window event is older than the cutoff,
            -- with no legal hold and no open request, become shred-eligible.
            SELECT ds.Id AS SubjectId
            INTO #ShredEligible
            FROM dbo.DataSubjects ds
            WHERE ds.ErasedOn IS NULL
              AND ds.LegalHold = 0
              AND ds.SubjectKey NOT IN (N''UNKNOWN'', N''SYSTEM'')
              AND NOT EXISTS (
                    SELECT 1 FROM dbo.FileAuditEvents e
                    WHERE e.SubjectId = ds.Id AND e.Timestamp >= @Cutoff
              )
              AND NOT EXISTS (
                    SELECT 1 FROM dbo.DataSubjectRequests r
                    WHERE r.SubjectId = ds.Id AND r.Status IN (N''Open'', N''InProgress'')
              );

            -- Record eligibility (shredding itself is performed by the web app, audited).
            INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
            SELECT SYSTEM_USER, N''SubjectShredEligible'', N''Subject'', CAST(SubjectId AS NVARCHAR(50)),
                   N''3-year retention window elapsed; no hold; no open request'', N''Success''
            FROM #ShredEligible;

            SELECT SubjectId FROM #ShredEligible;  -- returned to caller for the shred step
            DROP TABLE #ShredEligible;
        END
    ';
END

-- ----------------------------------------------------------------------------
-- ATTRIBUTION ACCESS SCOPE (SecurityAuditor)
-- Resolving SubjectId -> raw DOMAIN\user is gated, at the application layer, to a
-- dedicated SecurityAuditor scope (spec 10.10), distinct from general admins, and
-- every resolution is written to AppAuditLog. role_webapp retains the DB-level
-- SELECT on DataSubjects (the app enforces the scope and logs each lookup); regular
-- admins see the pseudonym only. If stricter DB-side separation is required, split
-- identity reads behind a dedicated proc and grant EXECUTE only to a SecurityAuditor
-- DB principal.
-- ----------------------------------------------------------------------------


IF OBJECT_ID('dbo.usp_GetEventStats', 'P') IS NULL
BEGIN
    EXEC sys.sp_executesql N'
        CREATE PROCEDURE dbo.usp_GetEventStats
            @MonitoredServerId INT = NULL,
            @MonitoredShareId INT = NULL,
            @FromDate DATETIME2 = NULL,
            @ToDate DATETIME2 = NULL
        AS
        BEGIN
            SET NOCOUNT ON;
            
            SELECT
                ISNULL(@FromDate, DATEADD(DAY, -30, CAST(SYSUTCDATETIME() AS DATE))) AS QueryFromDate,
                ISNULL(@ToDate, CAST(SYSUTCDATETIME() AS DATE)) AS QueryToDate,
                COUNT(*) AS TotalEvents,
                SUM(CASE WHEN e.Action = N''Create'' THEN 1 ELSE 0 END) AS CreateCount,
                SUM(CASE WHEN e.Action = N''Update'' THEN 1 ELSE 0 END) AS UpdateCount,
                SUM(CASE WHEN e.Action = N''Delete'' THEN 1 ELSE 0 END) AS DeleteCount,
                SUM(CASE WHEN e.Action = N''Rename'' THEN 1 ELSE 0 END) AS RenameCount,
                SUM(CASE WHEN s.RiskLevel = N''High'' OR s.RiskLevel = N''Critical'' THEN 1 ELSE 0 END) AS HighRiskCount,
                SUM(CASE WHEN s.IsSuspicious = 1 THEN 1 ELSE 0 END) AS SuspiciousCount
            FROM dbo.FileAuditEvents e
            LEFT JOIN dbo.FileAuditEventScores s ON e.Id = s.FileAuditEventId
            WHERE 
                (@MonitoredServerId IS NULL OR e.MonitoredServerId = @MonitoredServerId)
                AND (@MonitoredShareId IS NULL OR e.MonitoredShareId = @MonitoredShareId)
                AND e.Timestamp >= ISNULL(@FromDate, DATEADD(DAY, -30, CAST(SYSUTCDATETIME() AS DATE)))
                AND e.Timestamp <= ISNULL(@ToDate, CAST(SYSUTCDATETIME() AS DATE));
        END
    ';
END

-- ============================================================================
-- Step 8b: Watcher-Prozeduren (Issue #17) und EXECUTE nur auf diese Prozeduren
-- Schlüssel ist die InstanceId, gebunden an den Datenbank-Login (MonitoredServers.DbPrincipal); die
-- Prozeduren ändern nur die eigene Zeile. Zugriff auf die Tabellen erfolgt per Besitzverkettung
-- (gleicher Schemabesitzer dbo), role_watcher braucht keine Tabellenrechte.
-- Freigabe neuer Watcher: selbstregistrierte Server sind IsEnabled = 0; ein Admin gibt sie über die
-- Web-App frei (UPDATE durch role_webapp). Alternativ legt der Admin die Zeile vorab mit MachineName und
-- ExpectedDbPrincipal an; nur dieser Login darf sie per Register binden. Bestehende Zeilen ohne Bindung bindet
-- der Admin explizit mit EXEC dbo.usp_Admin_BindServerPrincipal @MonitoredServerId, @DbPrincipal.
-- ============================================================================

-- Rollentrennung: usp_Watcher_* sind nur für Mitglieder von role_watcher (IS_ROLEMEMBER, Fehler 50011; db_owner
-- ausgenommen), usp_Admin_* nur für role_webapp (Fehler 50012). Zusätzlich gelten DENY EXECUTE auf die jeweils andere
-- Seite. Es gibt kein EXECUTE AS: die Prozeduren und Tabellen gehören dbo (Besitzverkettung), IS_ROLEMEMBER sieht
-- den echten Aufrufer.
-- Alle Watcher-Prozeduren prüfen den Aufrufer über ORIGINAL_LOGIN(): eine Zeile in MonitoredServers gehört
-- dem Datenbank-Login, der sie registriert hat (DbPrincipal). Die InstanceId allein genügt nie; der Login
-- lässt sich vom Aufrufer nicht wählen (Issue #17, Sicherheitsbefund IDOR).

-- usp_Watcher_Register — Selbstregistrierung, idempotent über InstanceId.
--   * bekannte InstanceId: nur für den eigenen Login -> Aktualisierung
--   * unbekannte InstanceId, Maschinenname einer bereits gebundenen Zeile des eigenen Logins -> Neuinstallation,
--     InstanceId wird übernommen
--   * Zeile ohne Bindung (DbPrincipal NULL): nur wenn der Admin den Login vorab als ExpectedDbPrincipal
--     hinterlegt hat und er dem aufrufenden Login entspricht; sonst Fehler 50007 (Admin bindet explizit über
--     usp_Admin_BindServerPrincipal). Ein Watcher kann eine Zeile nie von sich aus übernehmen.
--   * Maschinenname eines anderen Logins -> Fehler 50001
--   * unbekannter Rechner -> neue Zeile mit IsEnabled = 0; ein Admin gibt sie über die Web-App frei
-- DisplayName und IsEnabled pflegt ausschließlich der Admin.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_Register
        @InstanceId UNIQUEIDENTIFIER,
        @MachineName NVARCHAR(256),
        @DisplayName NVARCHAR(256) = NULL,
        @WatcherVersion NVARCHAR(50) = NULL,
        @IpAddress NVARCHAR(45) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        DECLARE @Id INT;
        DECLARE @Owner NVARCHAR(256);
        DECLARE @Expected NVARCHAR(256);
        DECLARE @Principal NVARCHAR(256) = ORIGINAL_LOGIN();
        DECLARE @Now DATETIME2(3) = SYSUTCDATETIME();

        BEGIN TRANSACTION;

        SELECT @Id = Id, @Owner = DbPrincipal, @Expected = ExpectedDbPrincipal
        FROM dbo.MonitoredServers WITH (UPDLOCK, HOLDLOCK) WHERE InstanceId = @InstanceId;

        IF @Id IS NOT NULL
        BEGIN
            IF @Owner IS NOT NULL AND @Owner <> @Principal
                THROW 50004, N''Die Watcher-Instanz ist an einen anderen Datenbank-Login gebunden.'', 1;
            IF @Owner IS NULL AND (@Expected IS NULL OR @Expected <> @Principal)
                THROW 50007, N''Die Watcher-Instanz ist nicht gebunden; ein Admin muss den Login zuordnen.'', 1;

            IF EXISTS (SELECT 1 FROM dbo.MonitoredServers WHERE Id = @Id AND MachineName <> @MachineName)
                THROW 50009, N''Der Maschinenname ist für den Watcher unveränderlich; eine Umbenennung nimmt ein Admin vor (usp_Admin_RenameServer).'', 1;

            UPDATE dbo.MonitoredServers
            SET WatcherVersion = @WatcherVersion, IpAddress = @IpAddress,
                LastHeartbeatOn = @Now, DbPrincipal = @Principal
            WHERE Id = @Id;
        END
        ELSE
        BEGIN
            SELECT @Id = Id, @Owner = DbPrincipal, @Expected = ExpectedDbPrincipal
            FROM dbo.MonitoredServers WITH (UPDLOCK, HOLDLOCK) WHERE MachineName = @MachineName;

            IF @Id IS NOT NULL
            BEGIN
                IF @Owner IS NOT NULL AND @Owner <> @Principal
                    THROW 50001, N''Der Maschinenname ist bereits einer anderen Watcher-Instanz zugeordnet.'', 1;
                IF @Owner IS NULL AND (@Expected IS NULL OR @Expected <> @Principal)
                    THROW 50007, N''Der Rechner ist vorbereitet, aber nicht diesem Login zugeordnet; ein Admin muss ihn binden.'', 1;

                UPDATE dbo.MonitoredServers
                SET InstanceId = @InstanceId, WatcherVersion = @WatcherVersion, IpAddress = @IpAddress,
                    LastHeartbeatOn = @Now, DbPrincipal = @Principal
                WHERE Id = @Id;
            END
            ELSE
            BEGIN
                INSERT INTO dbo.MonitoredServers
                    (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, LastHeartbeatOn,
                     WatcherVersion, IpAddress, DbPrincipal)
                VALUES
                    (@MachineName, @InstanceId, ISNULL(@DisplayName, @MachineName), 0, @Now, @Now,
                     @WatcherVersion, @IpAddress, @Principal);
                SET @Id = CAST(SCOPE_IDENTITY() AS INT);
            END
        END

        COMMIT TRANSACTION;

        SELECT Id, IsEnabled FROM dbo.MonitoredServers WHERE Id = @Id;
    END
';

-- usp_Watcher_Heartbeat — Heartbeat und Gesundheitsfelder der eigenen Zeile (InstanceId UND Login).
-- Läuft auch für deaktivierte Server weiter (Spec: Idle mit Heartbeat) und meldet IsEnabled zurück.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_Heartbeat
        @InstanceId UNIQUEIDENTIFIER,
        @WatcherVersion NVARCHAR(50) = NULL,
        @IpAddress NVARCHAR(45) = NULL,
        @LastScrubOn DATETIME2(3) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        UPDATE dbo.MonitoredServers
        SET LastHeartbeatOn = SYSUTCDATETIME(),
            WatcherVersion = @WatcherVersion,
            IpAddress = @IpAddress,
            LastScrubOn = ISNULL(@LastScrubOn, LastScrubOn)
        WHERE InstanceId = @InstanceId AND DbPrincipal = ORIGINAL_LOGIN();

        IF @@ROWCOUNT = 0
            THROW 50002, N''Unbekannte Watcher-Instanz für diesen Login; zuerst usp_Watcher_Register aufrufen.'', 1;

        SELECT IsEnabled FROM dbo.MonitoredServers WHERE InstanceId = @InstanceId AND DbPrincipal = ORIGINAL_LOGIN();
    END
';

-- usp_Watcher_SetShareLocalPath — LocalPath/Unresolved einer Freigabe des eigenen Servers (NULL = Unresolved).
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_SetShareLocalPath
        @InstanceId UNIQUEIDENTIFIER,
        @ShareId INT,
        @LocalPath NVARCHAR(256) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        UPDATE s
        SET LocalPath = @LocalPath,
            Unresolved = CASE WHEN @LocalPath IS NULL THEN 1 ELSE 0 END
        FROM dbo.MonitoredShares s
        JOIN dbo.MonitoredServers v ON v.Id = s.MonitoredServerId
        WHERE s.Id = @ShareId AND v.InstanceId = @InstanceId AND v.DbPrincipal = ORIGINAL_LOGIN();

        IF @@ROWCOUNT = 0
            THROW 50003, N''Die Freigabe gehört nicht zu dieser Watcher-Instanz.'', 1;
    END
';

-- usp_Watcher_GetMyConfig — einzige Leseschnittstelle des Watchers: eigene Serverzeile (Id, IsEnabled) und
-- die Freigaben dieses Servers. role_watcher hat kein SELECT auf MonitoredServers/MonitoredShares.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_GetMyConfig
        @InstanceId UNIQUEIDENTIFIER
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;

        DECLARE @Id INT;
        SELECT @Id = Id FROM dbo.MonitoredServers WHERE InstanceId = @InstanceId AND DbPrincipal = ORIGINAL_LOGIN();

        IF @Id IS NULL
            THROW 50002, N''Unbekannte Watcher-Instanz für diesen Login; zuerst usp_Watcher_Register aufrufen.'', 1;

        SELECT Id, IsEnabled FROM dbo.MonitoredServers WHERE Id = @Id;

        SELECT Id, UncPath, LocalPath, DisplayName, IsEnabled, Unresolved, IncludeSubdirectories,
               FileFilter, ExcludePatterns, EnableReadAuditing
        FROM dbo.MonitoredShares
        WHERE MonitoredServerId = @Id
        ORDER BY Id;
    END
';

-- usp_Watcher_RecordReconciliationScan — protokolliert einen Abgleichslauf (Spec 3b.6) für eine Freigabe des eigenen,
-- aktivierten und an den Login gebundenen Servers. Einziger Schreibweg des Watchers auf ReconciliationScanRecords
-- (kein direktes INSERT). Prüft Aufzählungswerte und Zähler; der Fehlertext ist auf 500 Zeichen begrenzt und enthält
-- laut Aufrufer nur Typnamen, nie Pfade oder Identitäten.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_RecordReconciliationScan
        @InstanceId UNIQUEIDENTIFIER,
        @ShareId INT,
        @StartedOn DATETIME2(3),
        @CompletedOn DATETIME2(3),
        @ScanType NVARCHAR(50),
        @FilesScanned INT,
        @DiscrepanciesFound INT,
        @Status NVARCHAR(50),
        @Error NVARCHAR(500) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        IF @ScanType NOT IN (N''Startup'', N''Scheduled'', N''GapFill'')
            OR @Status NOT IN (N''Completed'', N''Failed'')
            OR @FilesScanned < 0 OR @DiscrepanciesFound < 0
            OR @StartedOn IS NULL OR @CompletedOn IS NULL OR @CompletedOn < @StartedOn
            THROW 50013, N''Ungültige Angaben zum Abgleichslauf.'', 1;

        DECLARE @ServerId INT;
        SELECT @ServerId = v.Id
        FROM dbo.MonitoredServers v
        JOIN dbo.MonitoredShares s ON s.MonitoredServerId = v.Id
        WHERE v.InstanceId = @InstanceId AND v.DbPrincipal = ORIGINAL_LOGIN() AND v.IsEnabled = 1 AND s.Id = @ShareId;

        IF @ServerId IS NULL
            THROW 50003, N''Die Freigabe gehört nicht zu dieser aktivierten Watcher-Instanz.'', 1;

        INSERT INTO dbo.ReconciliationScanRecords
            (MonitoredServerId, MonitoredShareId, StartedOn, CompletedOn, ScanType, FilesScanned, DiscrepanciesFound, Status, Error)
        VALUES (@ServerId, @ShareId, @StartedOn, @CompletedOn, @ScanType, @FilesScanned, @DiscrepanciesFound, @Status, @Error);
    END
';

-- usp_Watcher_UpsertDataSubject — Pseudonym-Upsert. Geschredderte (ErasedOn) und unter Legal Hold stehende
-- Zeilen sowie die reservierten Subjekte UNKNOWN/SYSTEM werden nie verändert. Die SID bleibt fest, sobald sie
-- gesetzt ist; UserName ändert sich nur bei gleicher SID. Bei abweichender SID bleibt die Zeile unverändert,
-- der Vorfall wird im AppAuditLog vermerkt (ohne Klaridentität) und Fehler 50006 ausgelöst.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_UpsertDataSubject
        @SubjectKey NVARCHAR(256),
        @UserName NVARCHAR(256),
        @Sid NVARCHAR(256),
        @Seen DATETIME2(3)
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        DECLARE @Id BIGINT;
        DECLARE @StoredSid NVARCHAR(256);
        DECLARE @Erased DATETIME2(3);
        DECLARE @Hold BIT;
        DECLARE @Conflict BIT = 0;

        BEGIN TRANSACTION;

        SELECT @Id = Id, @StoredSid = Sid, @Erased = ErasedOn, @Hold = LegalHold
        FROM dbo.DataSubjects WITH (UPDLOCK, HOLDLOCK) WHERE SubjectKey = @SubjectKey;

        IF @Id IS NULL
        BEGIN
            INSERT INTO dbo.DataSubjects (SubjectKey, UserName, Sid, FirstSeen, LastSeen)
            VALUES (@SubjectKey, @UserName, @Sid, @Seen, @Seen);
            SET @Id = CAST(SCOPE_IDENTITY() AS BIGINT);
        END
        ELSE IF @Erased IS NULL AND @Hold = 0 AND @SubjectKey NOT IN (N''UNKNOWN'', N''SYSTEM'')
        BEGIN
            IF @StoredSid IS NULL OR @StoredSid = @Sid
                UPDATE dbo.DataSubjects
                SET LastSeen = CASE WHEN LastSeen < @Seen THEN @Seen ELSE LastSeen END,
                    UserName = @UserName,
                    Sid = @Sid
                WHERE Id = @Id;
            ELSE
            BEGIN
                SET @Conflict = 1;
                INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result, ErrorReason)
                VALUES (ORIGINAL_LOGIN(), N''SubjectSidMismatch'', N''Subject'', @SubjectKey,
                        N''Gemeldete SID weicht von der gespeicherten ab; Zeile unverändert.'', N''Denied'',
                        N''Pseudonym existiert mit anderer SID'');
            END
        END

        COMMIT TRANSACTION;

        IF @Conflict = 1
            THROW 50006, N''Gemeldete SID weicht von der gespeicherten ab.'', 1;

        SELECT @Id;
    END
';

-- usp_Watcher_FindDataSubjectId — liefert nur die Id, nie Klaridentität (kein SELECT-Recht auf DataSubjects nötig).
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_FindDataSubjectId
        @SubjectKey NVARCHAR(256)
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = @SubjectKey;
    END
';

-- Tabellentyp für den Ledger-Batch (Spalten wie PendingAuditEvent mit aufgelöster SubjectId; Ordinal = Reihenfolge)
IF TYPE_ID(N'dbo.AuditEventBatch') IS NULL
    EXEC sys.sp_executesql N'
        CREATE TYPE dbo.AuditEventBatch AS TABLE
        (
            Ordinal INT NOT NULL,
            EventKey NVARCHAR(256) NOT NULL,
            MachineName NVARCHAR(256) NOT NULL,
            MonitoredServerId INT NOT NULL,
            MonitoredShareId INT NOT NULL,
            FilePath NVARCHAR(1000) NOT NULL,
            PathTruncated BIT NOT NULL,
            OldFilePath NVARCHAR(1000) NULL,
            Action NVARCHAR(50) NOT NULL,
            SubjectId BIGINT NOT NULL,
            Timestamp DATETIME2(3) NOT NULL,
            AttributionState NVARCHAR(50) NOT NULL,
            CorrelationConfidence FLOAT NOT NULL,
            CorrelationAmbiguity NVARCHAR(MAX) NULL,
            ClientIpAddress NVARCHAR(45) NULL
        )
    ';

-- usp_Watcher_InsertAuditEvents — einziger Schreibweg des Watchers ins Ledger (kein SELECT/INSERT auf
-- FileAuditEvents; Zugriff per Besitzverkettung, DENY für role_watcher bleibt wirksam). Jede Zeile muss zu einem aktivierten,
-- an den Aufrufer gebundenen Server gehören, die Freigabe muss diesem Server gehören und der MachineName
-- muss dem des Servers entsprechen, sonst Fehler 50005 und nichts wird geschrieben. Idempotent über EventKey,
-- alles in einer Transaktion; liefert die Anzahl neu eingefügter Zeilen.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_InsertAuditEvents
        @Events dbo.AuditEventBatch READONLY
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        IF EXISTS (SELECT 1 FROM @Events e
                   WHERE NOT EXISTS (SELECT 1
                                     FROM dbo.MonitoredShares s
                                     JOIN dbo.MonitoredServers v ON v.Id = s.MonitoredServerId
                                     WHERE s.Id = e.MonitoredShareId AND v.Id = e.MonitoredServerId
                                       AND v.IsEnabled = 1 AND v.DbPrincipal = ORIGINAL_LOGIN()
                                       AND v.MachineName = e.MachineName))
            THROW 50005, N''Server, Freigabe oder Maschinenname passen nicht zum aktivierten, an diesen Login gebundenen Server.'', 1;

        DECLARE @Inserted INT;

        DECLARE @CollisionOwner INT;
        DECLARE @CollisionCaller INT;

        BEGIN TRANSACTION;

        -- EventKey bereits von einem ANDEREN Server belegt: ablehnen, nichts schreiben (sonst könnte ein Server die
        -- Ereignisse eines anderen durch Vorab-Schreiben des Schlüssels unterdrücken). Gleiche Server: still überspringen.
        SELECT TOP (1) @CollisionOwner = f.MonitoredServerId, @CollisionCaller = e.MonitoredServerId
        FROM @Events e
        JOIN dbo.FileAuditEvents f WITH (UPDLOCK, HOLDLOCK) ON f.EventKey = e.EventKey
        WHERE f.MonitoredServerId <> e.MonitoredServerId;

        IF @CollisionOwner IS NOT NULL
        BEGIN
            ROLLBACK TRANSACTION;
            INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result, ErrorReason)
            VALUES (ORIGINAL_LOGIN(), N''EventKeyCollision'', N''Server'', CAST(@CollisionCaller AS NVARCHAR(50)),
                    N''EventKey bereits von Server '' + CAST(@CollisionOwner AS NVARCHAR(50)) + N'' belegt; Batch von Server ''
                    + CAST(@CollisionCaller AS NVARCHAR(50)) + N'' abgewiesen.'', N''Denied'',
                    N''EventKey-Kollision zwischen Servern'');
            THROW 50010, N''Ein EventKey ist bereits für einen anderen Server vergeben; Batch abgewiesen.'', 1;
        END

        INSERT INTO dbo.FileAuditEvents
            (FilePath, PathTruncated, Action, SubjectId, Timestamp, OldFilePath, MachineName,
             MonitoredShareId, MonitoredServerId, AttributionState, CorrelationConfidence,
             EventKey, CorrelationAmbiguity, ClientIpAddress)
        SELECT e.FilePath, e.PathTruncated, e.Action, e.SubjectId, e.Timestamp, e.OldFilePath, e.MachineName,
               e.MonitoredShareId, e.MonitoredServerId, e.AttributionState, e.CorrelationConfidence,
               e.EventKey, e.CorrelationAmbiguity, e.ClientIpAddress
        FROM (SELECT *, ROW_NUMBER() OVER (PARTITION BY EventKey ORDER BY Ordinal) AS Rn FROM @Events) e
        WHERE e.Rn = 1
          AND NOT EXISTS (SELECT 1 FROM dbo.FileAuditEvents f WITH (UPDLOCK, HOLDLOCK) WHERE f.EventKey = e.EventKey)
        ORDER BY e.Ordinal;

        SET @Inserted = @@ROWCOUNT;

        COMMIT TRANSACTION;

        SELECT @Inserted;
    END
';

-- Tabellentyp für die Schlüsselabfrage des Event-Log-Scrubbers (#25)
IF TYPE_ID(N'dbo.EventKeyBatch') IS NULL
    EXEC sys.sp_executesql N'
        CREATE TYPE dbo.EventKeyBatch AS TABLE
        (
            EventKey NVARCHAR(256) NOT NULL
        )
    ';

-- usp_Watcher_ConfirmEventKeys — Event-Log-Scrubber (#25): liefert die Teilmenge der übergebenen EventKeys, die im
-- Ledger EXISTIEREN UND einem aktivierten, an den Aufrufer gebundenen Server gehören. Fremde Server bleiben
-- unsichtbar (ein Schlüssel eines anderen Servers wird nie bestätigt). Kein SELECT auf FileAuditEvents nötig
-- (Besitzverkettung). Höchstens 1000 Schlüssel je Aufruf (Fehler 50013).
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_ConfirmEventKeys
        @Keys dbo.EventKeyBatch READONLY
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;

        IF NOT EXISTS (SELECT 1 FROM dbo.MonitoredServers WHERE IsEnabled = 1 AND DbPrincipal = ORIGINAL_LOGIN())
            THROW 50002, N''Kein aktivierter, an diesen Login gebundener Server.'', 1;

        IF (SELECT COUNT(*) FROM @Keys) > 1000
            THROW 50013, N''Zu viele Schlüssel (höchstens 1000 je Aufruf).'', 1;

        SELECT DISTINCT k.EventKey
        FROM @Keys k
        WHERE EXISTS (SELECT 1
                      FROM dbo.FileAuditEvents f
                      JOIN dbo.MonitoredServers v ON v.Id = f.MonitoredServerId
                      WHERE f.EventKey = k.EventKey
                        AND v.IsEnabled = 1 AND v.DbPrincipal = ORIGINAL_LOGIN());
    END
';

-- usp_Watcher_RecordScrub — Event-Log-Scrubber (#25): protokolliert einen Lauf in EventLogScrubRecords für den
-- EINEN aktivierten, an den Aufrufer gebundenen Server (Server und Zeitpunkt bestimmt die Datenbank, nicht der
-- Aufrufer). Outcome Completed|Failed|DataAtRisk; bei DataAtRisk der gefährdete RecordId-Bereich (keine Identität). Das direkte INSERT-Recht von role_watcher auf die Tabelle entfällt. Fehler 50002: kein eindeutig
-- gebundener Server; 50014: ungültige Werte. Liefert die Id der neuen Zeile.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_RecordScrub
        @EventsProcessed INT,
        @EventsScrubbed INT,
        @TriggerType NVARCHAR(50),
        @DurationMs INT,
        @Outcome NVARCHAR(30) = N''Completed'',
        @RiskFromRecordId BIGINT = NULL,
        @RiskToRecordId BIGINT = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;

        IF @EventsProcessed IS NULL OR @EventsScrubbed IS NULL OR @DurationMs IS NULL OR @TriggerType IS NULL
           OR @EventsProcessed < 0 OR @EventsScrubbed < 0 OR @EventsScrubbed > @EventsProcessed OR @DurationMs < 0
           OR @TriggerType NOT IN (N''Scheduled'', N''OnDemand'')
           OR @Outcome IS NULL OR @Outcome NOT IN (N''Completed'', N''Failed'', N''DataAtRisk'')
           OR (@Outcome = N''DataAtRisk'' AND (@RiskFromRecordId IS NULL OR @RiskFromRecordId < 0))
           OR (@Outcome <> N''DataAtRisk'' AND (@RiskFromRecordId IS NOT NULL OR @RiskToRecordId IS NOT NULL))
           OR (@RiskToRecordId IS NOT NULL AND @RiskToRecordId < @RiskFromRecordId)
            THROW 50014, N''Ungültige Werte für den Scrub-Lauf.'', 1;

        DECLARE @ServerId INT;
        IF (SELECT COUNT(*) FROM dbo.MonitoredServers WHERE IsEnabled = 1 AND DbPrincipal = ORIGINAL_LOGIN()) <> 1
            THROW 50002, N''Kein eindeutiger, aktivierter, an diesen Login gebundener Server.'', 1;
        SELECT @ServerId = Id FROM dbo.MonitoredServers WHERE IsEnabled = 1 AND DbPrincipal = ORIGINAL_LOGIN();

        INSERT INTO dbo.EventLogScrubRecords
            (MonitoredServerId, ScrubTimestamp, EventsProcessed, EventsScrubbed, TriggerType, DurationMs,
             Outcome, RiskFromRecordId, RiskToRecordId)
        VALUES (@ServerId, SYSUTCDATETIME(), @EventsProcessed, @EventsScrubbed, @TriggerType, @DurationMs,
                @Outcome, @RiskFromRecordId, @RiskToRecordId);

        SELECT CAST(SCOPE_IDENTITY() AS BIGINT);
    END
';

-- usp_Admin_BindServerPrincipal — explizite Admin-Aktion: bindet eine Server-Zeile an einen Datenbank-Login
-- (DbPrincipal und ExpectedDbPrincipal) oder löst die Bindung (NULL). Nötig für Zeilen, die vor Migration 003
-- angelegt wurden. Aufruf nur durch Admins (role_webapp über EXECUTE auf das Schema dbo); role_watcher hat kein
-- EXECUTE. Der Vorgang wird im AppAuditLog vermerkt.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Admin_BindServerPrincipal
        @MonitoredServerId INT,
        @DbPrincipal NVARCHAR(256) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_webapp''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50012, N''Aufruf nur für Mitglieder von role_webapp.'', 1;
        SET XACT_ABORT ON;

        BEGIN TRANSACTION;

        UPDATE dbo.MonitoredServers
        SET DbPrincipal = @DbPrincipal, ExpectedDbPrincipal = @DbPrincipal
        WHERE Id = @MonitoredServerId;

        IF @@ROWCOUNT = 0
            THROW 50008, N''Unbekannter Server.'', 1;

        INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
        VALUES (ORIGINAL_LOGIN(), N''ServerPrincipalBound'', N''Server'', CAST(@MonitoredServerId AS NVARCHAR(50)),
                ISNULL(N''Gebunden an Login '' + @DbPrincipal, N''Bindung gelöst''), N''Success'');

        COMMIT TRANSACTION;
    END
';

-- usp_Admin_RenameServer — explizite Admin-Aktion: benennt den Maschinennamen einer Server-Zeile um (Genehmigung
-- und Bindung bleiben erhalten). Der Watcher darf den Namen nicht ändern (usp_Watcher_Register, Fehler 50009).
-- Aufruf nur durch Admins (role_webapp); der Vorgang wird im AppAuditLog vermerkt.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Admin_RenameServer
        @MonitoredServerId INT,
        @MachineName NVARCHAR(256)
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_webapp''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50012, N''Aufruf nur für Mitglieder von role_webapp.'', 1;
        SET XACT_ABORT ON;

        DECLARE @OldName NVARCHAR(256);

        BEGIN TRANSACTION;

        SELECT @OldName = MachineName FROM dbo.MonitoredServers WITH (UPDLOCK) WHERE Id = @MonitoredServerId;
        IF @OldName IS NULL
            THROW 50008, N''Unbekannter Server.'', 1;

        UPDATE dbo.MonitoredServers SET MachineName = @MachineName WHERE Id = @MonitoredServerId;

        INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
        VALUES (ORIGINAL_LOGIN(), N''ServerRenamed'', N''Server'', CAST(@MonitoredServerId AS NVARCHAR(50)),
                N''Maschinenname '' + @OldName + N'' -> '' + @MachineName, N''Success'');

        COMMIT TRANSACTION;
    END
';

-- usp_Watcher_RecordAuditConfigCheck — einziger Schreibweg des Watchers in AuditConfigCheckRecords (Issue #23).
-- Nur für eine Freigabe des aktivierten, an den Login gebundenen Servers mit passender InstanceId (sonst Fehler 50003).
-- Der Zeitpunkt kommt vom Server (SYSUTCDATETIME). FileShareAuditPolicyOk wird für nicht markierte Server
-- (EnableFileShareAuditing = 0) immer NULL gespeichert: "nicht anwendbar" wird nie mit "geprüft und fehlerhaft"
-- verwechselt. Fehlende Pflichtwerte: Fehler 50013.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_RecordAuditConfigCheck
        @InstanceId UNIQUEIDENTIFIER,
        @ShareId INT,
        @AuditPolicyOk BIT,
        @SaclPresent BIT,
        @Reachable BIT,
        @FileShareAuditPolicyOk BIT = NULL,
        @Detail NVARCHAR(2000) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;
        SET XACT_ABORT ON;

        IF @InstanceId IS NULL OR @ShareId IS NULL OR @AuditPolicyOk IS NULL OR @SaclPresent IS NULL OR @Reachable IS NULL
            THROW 50013, N''Pflichtwerte der Audit-Konfigurationsprüfung fehlen.'', 1;

        DECLARE @Flagged BIT;
        SELECT @Flagged = v.EnableFileShareAuditing
        FROM dbo.MonitoredShares s
        JOIN dbo.MonitoredServers v ON v.Id = s.MonitoredServerId
        WHERE s.Id = @ShareId AND v.InstanceId = @InstanceId AND v.DbPrincipal = ORIGINAL_LOGIN() AND v.IsEnabled = 1;

        IF @Flagged IS NULL
            THROW 50003, N''Die Freigabe gehört nicht zu dieser aktivierten Watcher-Instanz.'', 1;

        INSERT INTO dbo.AuditConfigCheckRecords
            (MonitoredShareId, CheckedOn, AuditPolicyOk, SaclPresent, Reachable, FileShareAuditPolicyOk, Detail)
        VALUES
            (@ShareId, SYSUTCDATETIME(), @AuditPolicyOk, @SaclPresent, @Reachable,
             CASE WHEN @Flagged = 1 THEN @FileShareAuditPolicyOk ELSE NULL END, @Detail);
    END
';

-- usp_Watcher_WriteDeadLetter — einziger Schreibweg des Watchers nach DeadLetterEvents (Issue #30; kein direktes
-- INSERT, DENY für role_watcher bleibt wirksam). Der Server muss an den Aufrufer gebunden sein (auch deaktiviert, damit
-- nichts verloren geht), sonst Fehler 50005. Vermerkt ORIGINAL_LOGIN() als WriterPrincipal; das Replay prüft die Bindung
-- erneut. Fehler 50014: Pflichtwerte fehlen.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_WriteDeadLetter
        @MonitoredServerId INT,
        @Payload NVARCHAR(MAX),
        @Reason NVARCHAR(MAX)
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;

        IF @MonitoredServerId IS NULL OR @Payload IS NULL OR @Reason IS NULL
            THROW 50014, N''Pflichtwerte des Dead-Letter-Eintrags fehlen.'', 1;

        IF NOT EXISTS (SELECT 1 FROM dbo.MonitoredServers WHERE Id = @MonitoredServerId AND DbPrincipal = ORIGINAL_LOGIN())
            THROW 50005, N''Server ist nicht an diesen Login gebunden.'', 1;

        INSERT INTO dbo.DeadLetterEvents (CapturedOn, MonitoredServerId, RawPayloadJson, FailureReason, WriterPrincipal)
        VALUES (SYSUTCDATETIME(), @MonitoredServerId, @Payload, @Reason, ORIGINAL_LOGIN());
    END
';

-- usp_Admin_ReplayDeadLetter — spielt einen Dead-Letter-Eintrag erneut in das Ledger ein (Issue #30, Spec 7.7).
-- Nur für role_webapp (Fehler 50012). Der Eintrag wird gesperrt (UPDLOCK, HOLDLOCK), parallele Aufrufe laufen
-- nacheinander. Idempotent: ein bereits erledigter Eintrag ändert nichts (AlreadyReplayed); steht der EventKey schon im
-- Ledger desselben Servers, wird nichts geschrieben und der Eintrag erledigt (AlreadyInLedger). SubjectKeys werden über
-- DataSubjects in SubjectIds übersetzt; fehlt einer, bleibt der Eintrag offen (Unresolved, AttemptCount + 1).
-- Bindungsprüfung wie usp_Watcher_InsertAuditEvents: Server aktiviert, Freigabe gehört ihm, MachineName passt und der
-- schreibende Login (WriterPrincipal) ist an den Server gebunden; sonst Invalid (Eintrag bleibt offen, verwerfbar).
-- Jede Aktion steht in derselben Transaktion im AppAuditLog. Rückgabe: Ergebnis als Text (DeadLetterOutcome).
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Admin_ReplayDeadLetter
        @DeadLetterId BIGINT,
        @Actor NVARCHAR(256),
        @SourceIp NVARCHAR(45) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_webapp''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50012, N''Aufruf nur für Mitglieder von role_webapp.'', 1;
        SET XACT_ABORT ON;

        IF @DeadLetterId IS NULL OR NULLIF(LTRIM(RTRIM(@Actor)), N'''') IS NULL
            THROW 50013, N''Pflichtwerte der Dead-Letter-Aktion fehlen.'', 1;

        DECLARE @Status NVARCHAR(50), @Payload NVARCHAR(MAX), @DeadServerId INT, @Writer NVARCHAR(256), @Outcome NVARCHAR(50);
        DECLARE @EventKey NVARCHAR(256), @MachineName NVARCHAR(256), @ServerId INT, @ShareId INT, @FilePath NVARCHAR(1000),
                @PathTruncated BIT, @OldFilePath NVARCHAR(1000), @Action NVARCHAR(50), @SubjectKey NVARCHAR(256),
                @TimestampText NVARCHAR(40), @Timestamp DATETIME2(3), @AttributionState NVARCHAR(50),
                @CorrelationConfidence FLOAT, @Ambiguity NVARCHAR(MAX), @ClientIp NVARCHAR(45);
        DECLARE @SubjectId BIGINT, @AmbiguityIds NVARCHAR(MAX), @AmbiguityMissing INT, @OwnerServerId INT;

        BEGIN TRANSACTION;

        SELECT @Status = Status, @Payload = RawPayloadJson, @DeadServerId = MonitoredServerId, @Writer = WriterPrincipal
        FROM dbo.DeadLetterEvents WITH (UPDLOCK, HOLDLOCK)
        WHERE Id = @DeadLetterId;

        IF @Status IS NULL
            SET @Outcome = N''NotFound'';
        ELSE IF @Status = N''Replayed''
            SET @Outcome = N''AlreadyReplayed'';
        ELSE IF @Status = N''Discarded''
            SET @Outcome = N''AlreadyDiscarded'';
        ELSE IF ISJSON(@Payload) <> 1
            SET @Outcome = N''Invalid'';
        ELSE
        BEGIN
            SELECT @EventKey = EventKey, @MachineName = MachineName, @ServerId = MonitoredServerId, @ShareId = MonitoredShareId,
                   @FilePath = FilePath, @PathTruncated = PathTruncated, @OldFilePath = OldFilePath, @Action = Action,
                   @SubjectKey = SubjectKey, @TimestampText = Timestamp, @AttributionState = AttributionState,
                   @CorrelationConfidence = CorrelationConfidence, @Ambiguity = CorrelationAmbiguity, @ClientIp = ClientIpAddress
            FROM OPENJSON(@Payload) WITH (
                EventKey NVARCHAR(256), MachineName NVARCHAR(256), MonitoredServerId INT, MonitoredShareId INT,
                FilePath NVARCHAR(1000), PathTruncated BIT, OldFilePath NVARCHAR(1000), Action NVARCHAR(50),
                SubjectKey NVARCHAR(256), Timestamp NVARCHAR(40), AttributionState NVARCHAR(50),
                CorrelationConfidence FLOAT, CorrelationAmbiguity NVARCHAR(MAX), ClientIpAddress NVARCHAR(45));

            SET @Timestamp = CONVERT(DATETIME2(3), SWITCHOFFSET(TRY_CONVERT(DATETIMEOFFSET(7), @TimestampText, 127), N''+00:00''));

            IF @EventKey IS NULL OR @MachineName IS NULL OR @FilePath IS NULL OR @Action IS NULL OR @SubjectKey IS NULL
               OR @Timestamp IS NULL OR @AttributionState IS NULL OR @CorrelationConfidence IS NULL OR @PathTruncated IS NULL
               OR @ServerId IS NULL OR @ServerId <> @DeadServerId
               OR (@Ambiguity IS NOT NULL AND ISJSON(@Ambiguity) <> 1)
               OR NOT EXISTS (SELECT 1
                              FROM dbo.MonitoredShares s
                              JOIN dbo.MonitoredServers v ON v.Id = s.MonitoredServerId
                              WHERE s.Id = @ShareId AND v.Id = @ServerId AND v.IsEnabled = 1
                                AND v.MachineName = @MachineName AND v.DbPrincipal = @Writer)
                SET @Outcome = N''Invalid'';
            ELSE
            BEGIN
                SELECT @SubjectId = Id FROM dbo.DataSubjects WHERE SubjectKey = @SubjectKey;

                IF @Ambiguity IS NOT NULL
                    SELECT @AmbiguityIds = N''['' + ISNULL(STRING_AGG(CAST(d.Id AS NVARCHAR(20)), N'','')
                                                      WITHIN GROUP (ORDER BY CAST(j.[key] AS INT)), N'''') + N'']'',
                           @AmbiguityMissing = SUM(CASE WHEN d.Id IS NULL THEN 1 ELSE 0 END)
                    FROM OPENJSON(@Ambiguity) j
                    LEFT JOIN dbo.DataSubjects d ON d.SubjectKey = j.[value];

                IF @SubjectId IS NULL OR ISNULL(@AmbiguityMissing, 0) > 0
                    SET @Outcome = N''Unresolved'';
                ELSE
                BEGIN
                    SELECT @OwnerServerId = MonitoredServerId
                    FROM dbo.FileAuditEvents WITH (UPDLOCK, HOLDLOCK)
                    WHERE EventKey = @EventKey;

                    IF @OwnerServerId IS NOT NULL AND @OwnerServerId <> @ServerId
                        SET @Outcome = N''Conflict'';
                    ELSE IF @OwnerServerId IS NOT NULL
                        SET @Outcome = N''AlreadyInLedger'';
                    ELSE
                    BEGIN
                        INSERT INTO dbo.FileAuditEvents
                            (FilePath, PathTruncated, Action, SubjectId, Timestamp, OldFilePath, MachineName,
                             MonitoredShareId, MonitoredServerId, AttributionState, CorrelationConfidence,
                             EventKey, CorrelationAmbiguity, ClientIpAddress)
                        VALUES
                            (@FilePath, @PathTruncated, @Action, @SubjectId, @Timestamp, @OldFilePath, @MachineName,
                             @ShareId, @ServerId, @AttributionState, @CorrelationConfidence,
                             @EventKey, CASE WHEN @Ambiguity IS NULL THEN NULL ELSE @AmbiguityIds END, @ClientIp);
                        SET @Outcome = N''Replayed'';
                    END
                END
            END
        END

        IF @Outcome IN (N''Replayed'', N''AlreadyInLedger'')
            UPDATE dbo.DeadLetterEvents
            SET Status = N''Replayed'', ResolvedOn = SYSUTCDATETIME(), AttemptCount = AttemptCount + 1
            WHERE Id = @DeadLetterId;
        ELSE IF @Outcome IN (N''Unresolved'', N''Conflict'', N''Invalid'')
            UPDATE dbo.DeadLetterEvents SET AttemptCount = AttemptCount + 1 WHERE Id = @DeadLetterId;

        INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, SourceIpAddress, Result, ErrorReason)
        VALUES (@Actor, N''DeadLetterReplayed'', N''DeadLetter'', CAST(@DeadLetterId AS NVARCHAR(50)), N''Ergebnis: '' + @Outcome,
                @SourceIp,
                CASE WHEN @Outcome IN (N''Replayed'', N''AlreadyInLedger'', N''AlreadyReplayed'') THEN N''Success'' ELSE N''Failure'' END,
                CASE WHEN @Outcome IN (N''Replayed'', N''AlreadyInLedger'', N''AlreadyReplayed'') THEN NULL ELSE @Outcome END);

        COMMIT TRANSACTION;

        SELECT @Outcome;
    END
';

-- usp_Admin_DiscardDeadLetter — verwirft einen offenen Dead-Letter-Eintrag mit Begründung (Issue #30, Spec 7.7).
-- Nur für role_webapp (Fehler 50012); Begründung ist Pflicht (Fehler 50013). Ein erneut eingespielter Eintrag lässt
-- sich nicht mehr verwerfen (AlreadyReplayed). Jede Aktion steht in derselben Transaktion im AppAuditLog.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Admin_DiscardDeadLetter
        @DeadLetterId BIGINT,
        @Actor NVARCHAR(256),
        @Reason NVARCHAR(500),
        @SourceIp NVARCHAR(45) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_webapp''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50012, N''Aufruf nur für Mitglieder von role_webapp.'', 1;
        SET XACT_ABORT ON;

        IF @DeadLetterId IS NULL OR NULLIF(LTRIM(RTRIM(@Actor)), N'''') IS NULL OR NULLIF(LTRIM(RTRIM(@Reason)), N'''') IS NULL
            THROW 50013, N''Pflichtwerte der Dead-Letter-Aktion fehlen.'', 1;

        DECLARE @Status NVARCHAR(50), @Outcome NVARCHAR(50);

        BEGIN TRANSACTION;

        SELECT @Status = Status FROM dbo.DeadLetterEvents WITH (UPDLOCK, HOLDLOCK) WHERE Id = @DeadLetterId;

        SET @Outcome = CASE
            WHEN @Status IS NULL THEN N''NotFound''
            WHEN @Status = N''Replayed'' THEN N''AlreadyReplayed''
            WHEN @Status = N''Discarded'' THEN N''AlreadyDiscarded''
            ELSE N''Discarded'' END;

        IF @Outcome = N''Discarded''
            UPDATE dbo.DeadLetterEvents SET Status = N''Discarded'', ResolvedOn = SYSUTCDATETIME() WHERE Id = @DeadLetterId;

        INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, SourceIpAddress, Result, ErrorReason)
        VALUES (@Actor, N''DeadLetterDiscarded'', N''DeadLetter'', CAST(@DeadLetterId AS NVARCHAR(50)),
                N''Ergebnis: '' + @Outcome + N''; Begründung: '' + @Reason, @SourceIp,
                CASE WHEN @Outcome IN (N''Discarded'', N''AlreadyDiscarded'') THEN N''Success'' ELSE N''Failure'' END,
                CASE WHEN @Outcome IN (N''Discarded'', N''AlreadyDiscarded'') THEN NULL ELSE @Outcome END);

        COMMIT TRANSACTION;

        SELECT @Outcome;
    END
';

-- usp_Watcher_GetSettings — einziger Leseweg des Watchers auf dbo.AppSettings (Issue #43). Liefert nur die
-- Watcher-Schlüssel (CollectionEngine:*, EventLogScrubSettings:*); umgebungsspezifische Schlüssel und Geheimnisse
-- stehen ohnehin nie in der Tabelle. role_watcher hat kein Tabellenrecht; Zugriff per Besitzverkettung.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_GetSettings
    AS
    BEGIN
        SET NOCOUNT ON;
        IF ISNULL(IS_ROLEMEMBER(N''role_watcher''), 0) <> 1 AND ISNULL(IS_ROLEMEMBER(N''db_owner''), 0) <> 1
            THROW 50011, N''Aufruf nur für Mitglieder von role_watcher.'', 1;

        SELECT SettingKey, SettingValue
        FROM dbo.AppSettings
        WHERE SettingKey LIKE N''CollectionEngine:%'' OR SettingKey LIKE N''EventLogScrubSettings:%'';
    END
';

-- role_watcher: EXECUTE nur auf die konkret benötigten Objekte (Issue #17, Least Privilege)
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Heartbeat TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_SetShareLocalPath TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_GetMyConfig TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_UpsertDataSubject TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_FindDataSubjectId TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_InsertAuditEvents TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordReconciliationScan TO role_watcher;
GRANT EXECUTE ON TYPE::dbo.AuditEventBatch TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordAuditConfigCheck TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_ConfirmEventKeys TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordScrub TO role_watcher;
GRANT EXECUTE ON TYPE::dbo.EventKeyBatch TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_WriteDeadLetter TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_GetSettings TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_BindServerPrincipal TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_RenameServer TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_ReplayDeadLetter TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_DiscardDeadLetter TO role_watcher;

-- role_webapp: kein EXECUTE auf das Schema dbo mehr, sondern genau diese Prozeduren; keine Watcher-Prozeduren
GRANT EXECUTE ON OBJECT::dbo.usp_PurgeOldScores TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_MarkExpiredSubjectsShredEligible TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_GetEventStats TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_BindServerPrincipal TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_RenameServer TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_ReplayDeadLetter TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_DiscardDeadLetter TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_Heartbeat TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_SetShareLocalPath TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_GetMyConfig TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_UpsertDataSubject TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_FindDataSubjectId TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_InsertAuditEvents TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordReconciliationScan TO role_webapp;
DENY EXECUTE ON TYPE::dbo.AuditEventBatch TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordAuditConfigCheck TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_ConfirmEventKeys TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordScrub TO role_webapp;
DENY EXECUTE ON TYPE::dbo.EventKeyBatch TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_WriteDeadLetter TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_GetSettings TO role_webapp;

-- ============================================================================
-- Step 9: Create SQL Agent jobs (optional, comment out if not using SQL Agent)
-- ============================================================================

-- Job: Nightly purge of old scores (not ledger fact)
/*
USE msdb;
GO

IF NOT EXISTS (SELECT 1 FROM sysjobs WHERE name = 'SmbFileAuditMonitor_PurgeOldScores')
BEGIN
    DECLARE @JobId UNIQUEIDENTIFIER;
    EXEC sp_add_job @job_name = N'SmbFileAuditMonitor_PurgeOldScores',
                    @enabled = 1,
                    @job_id = @JobId OUTPUT;
    
    EXEC sp_add_jobstep @job_id = @JobId,
                        @step_name = N'Purge ML scores older than 90 days (NOT attribution)',
                        @database_name = N'FileAuditDb',
                        @command = N'EXEC dbo.usp_PurgeOldScores @RetentionDays=90, @BatchSize=10000',
                        @subsystem = N'TSQL';
    
    EXEC sp_add_schedule @schedule_name = N'Nightly at 2 AM',
                         @freq_type = 4,  -- daily
                         @freq_interval = 1,
                         @active_start_time = 020000;  -- 02:00:00
    
    EXEC sp_attach_schedule @job_id = @JobId,
                            @schedule_name = N'Nightly at 2 AM';
END
GO
*/

-- ============================================================================
-- Step 10: Verify setup
-- ============================================================================

PRINT 'FileAuditDb initialization complete.';
PRINT '';
PRINT 'Summary:';
PRINT '  - Regular database; ONLY dbo.FileAuditEvents is a ledger table (APPEND-ONLY)';
PRINT '  - dbo.DataSubjects is intentionally NON-ledger so post-expiry shred truly erases';
PRINT '  - Identity retained 3 years (BGB ss 195/199), then shred-eligible';
PRINT '  - Operational tables: DeadLetterEvent, ReconciliationScanRecord, AppAuditLog, etc.';
PRINT '  - GDPR tables: DataSubjectRequest, RetentionPolicy';
PRINT '  - SQL Server Audit: FileAuditDb_Audit (logs all access)';
PRINT '  - Least-privilege roles: role_watcher, role_webapp';
PRINT '';
PRINT 'Next steps:';
PRINT '  1. Digest storage: external scheduled job -> WORM share (automatic upload is Azure-only)';
PRINT '     NOTE: in this deployment the WORM share and the docker/SQL host share the';
PRINT '     same 2 administrators -- accepted risk, see spec Component 10.11 / ENVIRONMENT.md.';
PRINT '  2. Enable SQL Agent job for nightly score purge (or use external scheduler)';
PRINT '  3. Deploy Watcher Service instances on each file server';
PRINT '  4. Deploy Web App to IIS';
PRINT '  5. Verify NTFS SACLs and audit policy on file servers (see GPO_AUDIT_CONFIGURATION.md)';
PRINT '  6. [DEV/Linux container] Confirm /var/opt/mssql AND the audit dir are MOUNTED VOLUMES';
PRINT '     (container writable layer = audit trail lost on docker rm)';
PRINT '  7. [PROD/Windows] Verify what the Linux lab CANNOT test:';
PRINT '       - Integrated Security connects; roles map to the right AD service accounts';
PRINT '       - TLS with a REAL certificate (TrustServerCertificate=false)';
PRINT '       - Audit dir exists, writable, NOT on the ledger digest WORM volume';
PRINT '       - Collation matches the lab (Latin1_General_CI_AS)';
PRINT '       - Edition supports Ledger';
PRINT '';
PRINT 'To generate a digest (schedule this externally, every 30 min):';
PRINT '  EXEC sys.sp_generate_database_ledger_digest;';
PRINT 'To verify, pass the collected digest JSON array to:';
PRINT '  EXEC sys.sp_verify_database_ledger @digests;';
PRINT '  (requires ALLOW_SNAPSHOT_ISOLATION ON - set at Step 0)';
PRINT '';

GO
