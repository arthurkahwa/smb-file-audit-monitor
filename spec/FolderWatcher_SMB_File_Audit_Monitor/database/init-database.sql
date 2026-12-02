-- ============================================================================
-- SMB FILE AUDIT MONITOR — init-database.sql
-- SQL Server 2022+ database initialization script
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
-- Create a Database Master Key (if not already present)
IF NOT EXISTS (SELECT 1 FROM sys.symmetric_keys WHERE symmetric_key_id = 101)
BEGIN
    CREATE MASTER KEY ENCRYPTION BY PASSWORD = 'StrongPassword123!@#';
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
        ErasureRequestedAt DATETIME2(3) NULL,
        ErasedAt DATETIME2(3) NULL,                        -- set when crypto-shredded; identity is null
        CONSTRAINT [CK_DataSubjects_NotBothErasedAndHeld] CHECK ((ErasedAt IS NULL OR LegalHold = 0))
    );
    
    -- Seed reserved system subjects
    INSERT INTO dbo.DataSubjects (SubjectKey, UserName, DisplayName, FirstSeen, LastSeen)
    VALUES
        (N'UNKNOWN', N'UNKNOWN', N'[Unattributed Event]', SYSUTCDATETIME(), SYSUTCDATETIME()),
        (N'SYSTEM', N'SYSTEM', N'[System Account]', SYSUTCDATETIME(), SYSUTCDATETIME());
    
    CREATE NONCLUSTERED INDEX IX_DataSubjects_Sid ON dbo.DataSubjects(Sid);
    CREATE NONCLUSTERED INDEX IX_DataSubjects_LastSeen ON dbo.DataSubjects(LastSeen DESC);
    CREATE NONCLUSTERED INDEX IX_DataSubjects_ErasedAt ON dbo.DataSubjects(ErasedAt) 
        WHERE ErasedAt IS NOT NULL;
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
        RegisteredAt DATETIME2(3) NOT NULL,
        LastHeartbeatAt DATETIME2(3) NULL,
        WatcherVersion NVARCHAR(50) NULL,
        IpAddress NVARCHAR(45) NULL,
        LastScrubAt DATETIME2(3) NULL,
        EnableFileShareAuditing BIT NOT NULL DEFAULT 0     -- admin opt-in; "flagged" for optional 5140/5145 client-IP enrichment (spec 3b.4/GPO Phase 1b)
    );
    
    CREATE NONCLUSTERED INDEX IX_MonitoredServers_LastHeartbeatAt ON dbo.MonitoredServers(LastHeartbeatAt DESC)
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
        CreatedAt DATETIME2(3) NOT NULL,
        LastEventAt DATETIME2(3) NULL,
        CONSTRAINT [FK_MonitoredShares_MonitoredServers] 
            FOREIGN KEY (MonitoredServerId) REFERENCES dbo.MonitoredServers(Id),
        CONSTRAINT [UQ_MonitoredShares_ServerShare] 
            UNIQUE (MonitoredServerId, UncPath)
    );
    
    CREATE NONCLUSTERED INDEX IX_MonitoredShares_ServerId ON dbo.MonitoredShares(MonitoredServerId)
        WHERE IsEnabled = 1;
    CREATE NONCLUSTERED INDEX IX_MonitoredShares_LastEventAt ON dbo.MonitoredShares(LastEventAt DESC);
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
        AttributionState NVARCHAR(50) NOT NULL,             -- Matched|NoSubject|NoFsEvent|Ambiguous|Reconciled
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
        ScoredAt DATETIME2(3) NULL,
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
        CapturedAt DATETIME2(3) NOT NULL,
        MonitoredServerId INT NOT NULL,
        RawPayloadJson NVARCHAR(MAX) NOT NULL,             -- PSEUDONYMIZED before insert: SubjectId substituted, raw username/SID removed (spec 10.9). Never an ungoverned identity copy.
        FailureReason NVARCHAR(MAX) NOT NULL,
        AttemptCount INT NOT NULL DEFAULT 1,
        Status NVARCHAR(50) NOT NULL DEFAULT 'Pending',   -- Pending|Replayed|Discarded
        ResolvedAt DATETIME2(3) NULL,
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
        StartedAt DATETIME2(3) NOT NULL,
        CompletedAt DATETIME2(3) NULL,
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
    
    CREATE NONCLUSTERED INDEX IX_ReconciliationScanRecords_ShareId_StartedAt 
        ON dbo.ReconciliationScanRecords(MonitoredShareId, StartedAt DESC);
END

-- AuditConfigCheckRecord — SACL and audit-policy health checks
IF OBJECT_ID('dbo.AuditConfigCheckRecords', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.AuditConfigCheckRecords
    (
        Id BIGINT IDENTITY(1,1) PRIMARY KEY,
        MonitoredShareId INT NOT NULL,
        CheckedAt DATETIME2(3) NOT NULL,
        AuditPolicyOk BIT NOT NULL,                         -- "Audit object access" enabled
        SaclPresent BIT NOT NULL,                           -- SACL on root + sampled subfolders
        Reachable BIT NOT NULL,
        FileShareAuditPolicyOk BIT NULL,                    -- NULL = hosting server not flagged (not applicable); else checked result
        Detail NVARCHAR(MAX) NULL,
        CONSTRAINT [FK_AuditConfigCheckRecords_MonitoredShares] 
            FOREIGN KEY (MonitoredShareId) REFERENCES dbo.MonitoredShares(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_AuditConfigCheckRecords_ShareId_CheckedAt 
        ON dbo.AuditConfigCheckRecords(MonitoredShareId, CheckedAt DESC);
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
        ActedAt DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
        SourceIpAddress NVARCHAR(45) NULL,
        Result NVARCHAR(50) NOT NULL,                       -- Success|Failure|Denied
        ErrorReason NVARCHAR(MAX) NULL
    );
    
    CREATE NONCLUSTERED INDEX IX_AppAuditLog_ActedAt 
        ON dbo.AppAuditLog(ActedAt DESC);
    CREATE NONCLUSTERED INDEX IX_AppAuditLog_Action 
        ON dbo.AppAuditLog(Action, ActedAt DESC);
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
        RequestedAt DATETIME2(3) NOT NULL,
        Status NVARCHAR(50) NOT NULL DEFAULT 'Open',       -- Open|InProgress|Fulfilled|Rejected
        RejectionReason NVARCHAR(MAX) NULL,                 -- Art. 17(3) exemption, legal obligation, etc
        FulfilledAt DATETIME2(3) NULL,
        ArtifactPath NVARCHAR(MAX) NULL,                    -- export package for Access requests
        DueAt DATETIME2(3) NOT NULL,                        -- RequestedAt + 30 days by default
        CONSTRAINT [FK_DataSubjectRequests_DataSubjects] 
            FOREIGN KEY (SubjectId) REFERENCES dbo.DataSubjects(Id)
    );
    
    CREATE NONCLUSTERED INDEX IX_DataSubjectRequests_Status_DueAt 
        ON dbo.DataSubjectRequests(Status, DueAt)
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
        UpdatedAt DATETIME2(3) NOT NULL DEFAULT SYSUTCDATETIME(),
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
        TrainedAt DATETIME2(3) NOT NULL,
        TrainingEventCount INT NOT NULL,
        Accuracy FLOAT NOT NULL,                            -- 0.0 - 1.0
        ModelFilePath NVARCHAR(MAX) NOT NULL,               -- path to .zip model file
        IsActive BIT NOT NULL DEFAULT 0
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
        VerifiedAt DATETIME2(3) NOT NULL,
        Succeeded BIT NOT NULL,                             -- 0 = TAMPER DETECTED (CRITICAL ALERT)
        TriggerType NVARCHAR(50) NOT NULL,                  -- Scheduled|OnDemand
        DigestSource NVARCHAR(MAX) NULL,                    -- where the trusted digest came from
        FailureDetail NVARCHAR(MAX) NULL,                   -- populated if Succeeded=0
        DurationMs INT NOT NULL
    );
    
    CREATE NONCLUSTERED INDEX IX_LedgerVerificationRecords_VerifiedAt 
        ON dbo.LedgerVerificationRecords(VerifiedAt DESC);
    CREATE NONCLUSTERED INDEX IX_LedgerVerificationRecords_Succeeded 
        ON dbo.LedgerVerificationRecords(Succeeded, VerifiedAt DESC);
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
    
    -- INSERT on ledger fact and scores
    GRANT INSERT ON dbo.FileAuditEvents TO role_watcher;
    GRANT INSERT ON dbo.FileAuditEventScores TO role_watcher;
    
    -- INSERT on operational tables
    GRANT INSERT ON dbo.DeadLetterEvents TO role_watcher;
    GRANT INSERT ON dbo.ReconciliationScanRecords TO role_watcher;
    GRANT INSERT ON dbo.AuditConfigCheckRecords TO role_watcher;
    GRANT INSERT ON dbo.EventLogScrubRecords TO role_watcher;
    GRANT INSERT ON dbo.DataSubjects TO role_watcher;
    GRANT UPDATE ON dbo.DataSubjects TO role_watcher;  -- to update LastSeen
    
    -- Read configuration
    GRANT SELECT ON dbo.MonitoredServers TO role_watcher;
    GRANT SELECT ON dbo.MonitoredShares TO role_watcher;
    GRANT SELECT ON dbo.RetentionPolicies TO role_watcher;
    
    -- UPDATE own MonitoredServer row (heartbeat)
    GRANT UPDATE ON dbo.MonitoredServers TO role_watcher;
    
    -- EXECUTE stored procs
    GRANT EXECUTE ON SCHEMA::dbo TO role_watcher;
    
    -- DENY all dangerous operations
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
    
    -- EXECUTE procedures (esp. usp_PurgeOldScores, verification)
    GRANT EXECUTE ON SCHEMA::dbo TO role_webapp;
    
    -- DENY ledger fact mutations and schema changes
    DENY DELETE ON dbo.FileAuditEvents TO role_webapp;
    DENY UPDATE ON dbo.FileAuditEvents TO role_webapp;
    DENY ALTER ON SCHEMA::dbo TO role_webapp;
END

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
            WHERE ds.ErasedAt IS NULL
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
