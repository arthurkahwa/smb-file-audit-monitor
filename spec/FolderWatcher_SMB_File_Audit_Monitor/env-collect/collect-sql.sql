/* ============================================================================
   SMB FILE AUDIT MONITOR — Environment Collection: SQL SERVER
   ----------------------------------------------------------------------------
   READ-ONLY bis auf eine kurzlebige Probe-Datenbank (__sfam_ledger_probe), die angelegt und wieder entfernt wird.

   RUN ON: every SQL instance you intend to use.
     - Development: the Docker container on Ubuntu
     - Production:  the native Windows Server instance

   HOW TO RUN
     sqlcmd -S <server>,1433 -U <user> -P <pass> -i collect-sql.sql -o sql-<env>.txt
     # Windows / Integrated Security:
     sqlcmd -S <server>,1433 -E -i collect-sql.sql -o sql-prod.txt
     # From the Ubuntu docker host, against the container:
     docker exec -i <container> /opt/mssql-tools18/bin/sqlcmd -S localhost -U sa -P '<pw>' -C \
        -i /tmp/collect-sql.sql > sql-dev.txt

   ANSWERS: Does this edition support Ledger? What collation? What platform?
            Is snapshot isolation on? Does the DB already exist?
   ============================================================================ */
SET NOCOUNT ON;
PRINT '=== SECTION: instance ===';
SELECT
    CAST(SERVERPROPERTY('MachineName')      AS NVARCHAR(128)) AS MachineName,
    CAST(SERVERPROPERTY('InstanceName')     AS NVARCHAR(128)) AS InstanceName,   -- NULL = default instance (required; Linux has no named instances)
    CAST(SERVERPROPERTY('ProductVersion')   AS NVARCHAR(128)) AS ProductVersion, -- need 16.x for SQL 2022
    CAST(SERVERPROPERTY('ProductLevel')     AS NVARCHAR(128)) AS ProductLevel,
    CAST(SERVERPROPERTY('ProductUpdateLevel')AS NVARCHAR(128))AS CumulativeUpdate,
    CAST(SERVERPROPERTY('Edition')          AS NVARCHAR(128)) AS Edition,        -- *** Developer = Enterprise features. Must match prod. ***
    CAST(SERVERPROPERTY('EngineEdition')    AS INT)           AS EngineEdition,  -- 3=Enterprise/Developer, 2=Standard
    (SELECT TOP (1) host_platform FROM sys.dm_os_host_info)                     AS HostPlatform,   -- Linux | Windows
    CAST(SERVERPROPERTY('Collation')        AS NVARCHAR(128)) AS ServerCollation,
    CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS INT)   AS WindowsAuthOnly,
    CAST(SERVERPROPERTY('IsHadrEnabled')    AS INT)           AS AlwaysOnEnabled;

PRINT '';
PRINT '=== SECTION: ledger_support (CRITICAL - the whole tamper-evidence design depends on this) ===';
/* Empirical test: actually try to create an append-only ledger table.
   Version/edition strings are not a reliable proxy - this proves it.
   tempdb ist nicht verwendbar (Ledger-Tabellen in Systemdatenbanken verboten), daher eine
   kurzlebige Probe-Datenbank, die am Ende immer entfernt wird. */
IF DB_ID(N'__sfam_ledger_probe') IS NOT NULL
    EXEC(N'ALTER DATABASE [__sfam_ledger_probe] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [__sfam_ledger_probe];');
BEGIN TRY
    EXEC(N'CREATE DATABASE [__sfam_ledger_probe];');
    EXEC(N'USE [__sfam_ledger_probe];
        CREATE TABLE dbo.Probe
        (Id BIGINT IDENTITY(1,1) PRIMARY KEY, Val NVARCHAR(50) NOT NULL)
        WITH (LEDGER = ON (APPEND_ONLY = ON));');
    PRINT 'LEDGER_SUPPORTED: YES  (append-only ledger table created successfully)';

    EXEC(N'USE [__sfam_ledger_probe]; INSERT INTO dbo.Probe(Val) VALUES (N''probe'');');
    BEGIN TRY
        EXEC(N'USE [__sfam_ledger_probe]; DELETE FROM dbo.Probe;');
        PRINT 'APPEND_ONLY_ENFORCED: NO  *** UNEXPECTED - DELETE succeeded on an append-only table ***';
    END TRY
    BEGIN CATCH
        PRINT 'APPEND_ONLY_ENFORCED: YES (DELETE correctly rejected: ' + ERROR_MESSAGE() + ')';
    END CATCH
END TRY
BEGIN CATCH
    PRINT 'LEDGER_SUPPORTED: NO  *** BLOCKER *** ' + ERROR_MESSAGE();
END CATCH
IF DB_ID(N'__sfam_ledger_probe') IS NOT NULL
    EXEC(N'ALTER DATABASE [__sfam_ledger_probe] SET SINGLE_USER WITH ROLLBACK IMMEDIATE; DROP DATABASE [__sfam_ledger_probe];');

PRINT '';
PRINT '=== SECTION: digest_procs ===';
SELECT name, type_desc FROM sys.system_objects
WHERE name IN ('sp_generate_database_ledger_digest','sp_verify_database_ledger',
               'sp_verify_database_ledger_from_digest_storage');

PRINT '';
PRINT '=== SECTION: existing_database ===';
SELECT name,
       CAST(DATABASEPROPERTYEX(name,'Collation') AS NVARCHAR(128)) AS Collation,  -- MUST be identical dev vs prod (EventKey dedup)
       compatibility_level,
       is_ledger_on,                      -- expect 0: DB-level ledger would defeat crypto-shred
       snapshot_isolation_state_desc,     -- must be ON for ledger verification
       is_encrypted,                       -- TDE
       state_desc, recovery_model_desc
FROM sys.databases
WHERE name IN ('FileAuditDb','master','tempdb');

PRINT '';
PRINT '=== SECTION: tls_and_connectivity ===';
SELECT DISTINCT encrypt_option, protocol_type, auth_scheme   -- auth_scheme: KERBEROS|NTLM|SQL
FROM sys.dm_exec_connections WHERE session_id = @@SPID;

PRINT '';
PRINT '=== SECTION: sql_agent ===';
/* Design does NOT depend on Agent (all scheduling is app-driven) - informational only. */
SELECT CASE WHEN EXISTS (SELECT 1 FROM sys.dm_server_services WHERE servicename LIKE '%Agent%' AND status_desc='Running')
            THEN 'Running' ELSE 'Not running / not present' END AS SqlAgentStatus;

PRINT '';
PRINT '=== SECTION: existing_logins_and_roles ===';
SELECT name, type_desc, is_disabled FROM sys.server_principals
WHERE type IN ('S','U','G') AND name NOT LIKE '##%' AND name NOT LIKE 'NT %'
ORDER BY type_desc, name;

PRINT '';
PRINT '=== SECTION: existing_audits ===';
-- Dateipfad steht nicht in sys.server_audits, sondern in sys.server_file_audits.log_file_path
SELECT a.name AS AuditName, a.type_desc AS TargetType, f.log_file_path AS AuditFilePath, a.is_state_enabled, a.on_failure_desc
FROM sys.server_audits a
LEFT JOIN sys.server_file_audits f ON f.audit_guid = a.audit_guid;

PRINT '';
PRINT '=== SECTION: default_paths ===';
SELECT CAST(SERVERPROPERTY('InstanceDefaultDataPath') AS NVARCHAR(260)) AS DefaultDataPath,
       CAST(SERVERPROPERTY('InstanceDefaultLogPath')  AS NVARCHAR(260)) AS DefaultLogPath,
       CAST(SERVERPROPERTY('ErrorLogFileName')        AS NVARCHAR(260)) AS ErrorLogPath;

PRINT '';
PRINT '=== SECTION: resources ===';
SELECT cpu_count, physical_memory_kb/1024 AS PhysicalMemoryMB, sqlserver_start_time
FROM sys.dm_os_sys_info;

PRINT '';
PRINT '=== COLLECTION COMPLETE ===';
PRINT 'Record in ENVIRONMENT.md: Edition, HostPlatform, Collation, LEDGER_SUPPORTED, snapshot isolation.';
