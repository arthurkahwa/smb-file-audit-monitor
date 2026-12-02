-- ============================================================================
-- Migration 010: Leseweg des Watchers auf die gespeicherten Einstellungen (Issue #43)
--
-- Voraussetzung: Migrationen 001 bis 009. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * usp_Watcher_GetSettings: liefert nur die Watcher-Schlüssel aus dbo.AppSettings (CollectionEngine:*,
--     EventLogScrubSettings:*); role_watcher erhält kein Tabellenrecht
--   * role_watcher: EXECUTE auf die Prozedur; role_webapp: EXECUTE per DENY gesperrt
-- Idempotent: CREATE OR ALTER, GRANT/DENY sind wiederholbar.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 010-watcher-settings-proc.sql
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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
    GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_GetSettings TO role_watcher;
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    DENY EXECUTE ON OBJECT::dbo.usp_Watcher_GetSettings TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 010 (Leseweg Watcher-Einstellungen) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 010 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
