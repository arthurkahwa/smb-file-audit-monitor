-- ============================================================================
-- Migration 004: Prozedur usp_Watcher_RecordAuditConfigCheck (Issue #23, SACL-/Audit-Policy-Prüfung)
--
-- Voraussetzung: Migrationen 001 bis 003. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * usp_Watcher_RecordAuditConfigCheck (CREATE OR ALTER, identischer Text): schreibt AuditConfigCheckRecords nur für
--     Freigaben des aktivierten, an den Login gebundenen Servers; Zeitpunkt vom Server; FileShareAuditPolicyOk ist für
--     nicht markierte Server immer NULL
--   * role_watcher: direktes INSERT auf AuditConfigCheckRecords wird entzogen und per DENY gesperrt;
--     EXECUTE auf die neue Prozedur; role_webapp erhält DENY EXECUTE
-- Idempotent: CREATE OR ALTER, REVOKE/DENY/GRANT.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 004-audit-config-check-proc.sql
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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
BEGIN
    REVOKE INSERT ON dbo.AuditConfigCheckRecords FROM role_watcher;
    DENY INSERT ON dbo.AuditConfigCheckRecords TO role_watcher;
END

GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordAuditConfigCheck TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordAuditConfigCheck TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 004 (usp_Watcher_RecordAuditConfigCheck) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 004 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
