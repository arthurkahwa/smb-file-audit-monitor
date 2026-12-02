-- ============================================================================
-- Migration 009: Einstellungsablage für die Einstellungsseite (Issue #31)
--
-- Voraussetzung: Migrationen 001 bis 007. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * Tabelle dbo.AppSettings (nur Abweichungen vom Standard; Historie im AppAuditLog, Action = SettingChanged)
--   * role_webapp: SELECT, INSERT, UPDATE, DELETE auf dbo.AppSettings
-- Idempotent: Tabelle nur, wenn sie fehlt; GRANT ist wiederholbar.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 009-app-settings.sql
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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.AppSettings TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 009 (Einstellungsablage) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 009 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
