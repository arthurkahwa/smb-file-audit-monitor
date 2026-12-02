-- ============================================================================
-- Migration 005: Abgleichsläufe nur über usp_Watcher_RecordReconciliationScan (Issue #24, Spec 3b.6)
--
-- Voraussetzung: Migrationen 001 bis 003. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * usp_Watcher_RecordReconciliationScan: schreibt einen Satz in ReconciliationScanRecords für eine Freigabe des
--     eigenen, aktivierten und an den Login gebundenen Servers (ORIGINAL_LOGIN(), Fehler 50003); prüft Aufzählungswerte
--     und Zähler (Fehler 50013) und role_watcher (Fehler 50011)
--   * role_watcher: direktes INSERT auf ReconciliationScanRecords entzogen, EXECUTE auf die neue Prozedur
--   * role_webapp: EXECUTE auf die neue Prozedur per DENY gesperrt
-- Idempotent: CREATE OR ALTER, REVOKE/DENY/GRANT.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 005-reconciliation-proc.sql
-- ============================================================================

USE FileAuditDb;
GO

-- Sitzungsoptionen vor allen Batches mit CREATE/ALTER (Issue #47): sqlcmd ohne -I arbeitet mit QUOTED_IDENTIFIER OFF.
-- Module speichern die Optionen beim Anlegen und scheitern sonst zur Laufzeit an gefilterten Indizes (Fehler 1934).
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

BEGIN TRY
BEGIN TRANSACTION;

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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
BEGIN
    REVOKE INSERT ON dbo.ReconciliationScanRecords FROM role_watcher;
    GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordReconciliationScan TO role_watcher;
END

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordReconciliationScan TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 005 (Abgleichslauf-Prozedur, Least Privilege) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 005 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
