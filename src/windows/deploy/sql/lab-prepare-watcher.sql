-- ============================================================================
-- Vorbereitung einer Testumgebung (Lab) für den Windows-Test des Watchers. Nicht für Produktion.
--
-- Voraussetzung: src/windows/sql/init-database.sql und die Migrationen src/windows/sql/migrations/002-010 sind angewendet.
-- Legt den SQL-Login des Watchers an (Mitglied von role_watcher), hinterlegt den Dateiserver als vorbereitete,
-- aktivierte Server-Zeile mit erwartetem Login und registriert die überwachte Freigabe. Idempotent: ein zweiter
-- Lauf setzt nur das Passwort neu und protokolliert die Vorbereitung erneut in AppAuditLog.
--
-- sqlcmd-Variablen:
--   WATCHER_LOGIN  SQL-Login des Watchers, z. B. sfam_watcher
--   WATCHER_PW     Passwort des Logins (geheim: über die Umgebung übergeben, nicht mit -v)
--   MACHINE        NetBIOS-Name des Dateiservers, z. B. DATEISERVER
--   UNC            UNC-Pfad der Freigabe, z. B. \\DATEISERVER\freigabe
--   LOCALPATH      lokaler Pfad der Freigabe auf dem Dateiserver, z. B. C:\Shares\freigabe
--   SHARE_NAME     Anzeigename der Freigabe, z. B. freigabe
--
-- Aufruf (als sa bzw. db_owner; -I setzt QUOTED_IDENTIFIER ON):
--   sqlcmd -S <server>,<port> -U <admin-login> -d FileAuditDb -C -b -I \
--     -v WATCHER_LOGIN=sfam_watcher MACHINE=DATEISERVER UNC="\\DATEISERVER\freigabe" \
--        LOCALPATH="C:\Shares\freigabe" SHARE_NAME=freigabe -i lab-prepare-watcher.sql
--   mit WATCHER_PW als Umgebungsvariable; über den Docker-Host: tools/labsql.sh -p WATCHER_PW=<QUELLE> -v ...
-- ============================================================================

SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
USE master;
GO

SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;

IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'$(WATCHER_LOGIN)')
    CREATE LOGIN [$(WATCHER_LOGIN)] WITH PASSWORD = N'$(WATCHER_PW)', DEFAULT_DATABASE = FileAuditDb, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN [$(WATCHER_LOGIN)] WITH PASSWORD = N'$(WATCHER_PW)';
GO

USE FileAuditDb;
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;

IF USER_ID(N'$(WATCHER_LOGIN)') IS NULL CREATE USER [$(WATCHER_LOGIN)] FOR LOGIN [$(WATCHER_LOGIN)];
IF IS_ROLEMEMBER(N'role_watcher', N'$(WATCHER_LOGIN)') = 0 ALTER ROLE role_watcher ADD MEMBER [$(WATCHER_LOGIN)];

BEGIN TRANSACTION;

DECLARE @Machine NVARCHAR(256) = N'$(MACHINE)';
DECLARE @Login SYSNAME = N'$(WATCHER_LOGIN)';
DECLARE @Unc NVARCHAR(1000) = N'$(UNC)';
DECLARE @Now DATETIME2(3) = SYSUTCDATETIME();
DECLARE @ServerId INT;

SELECT @ServerId = Id FROM dbo.MonitoredServers WITH (UPDLOCK, HOLDLOCK) WHERE MachineName = @Machine;

IF @ServerId IS NULL
BEGIN
    -- InstanceId ist ein Platzhalter; der Watcher übernimmt die Zeile beim ersten Register über den Maschinennamen.
    INSERT INTO dbo.MonitoredServers (MachineName, InstanceId, DisplayName, IsEnabled, RegisteredOn, ExpectedDbPrincipal)
    VALUES (@Machine, NEWID(), @Machine, 1, @Now, @Login);
    SET @ServerId = CAST(SCOPE_IDENTITY() AS INT);
END
ELSE
    UPDATE dbo.MonitoredServers
    SET IsEnabled = 1, ExpectedDbPrincipal = @Login
    WHERE Id = @ServerId AND (DbPrincipal IS NULL OR DbPrincipal = @Login);

IF NOT EXISTS (SELECT 1 FROM dbo.MonitoredShares WHERE MonitoredServerId = @ServerId AND UncPath = @Unc)
    INSERT INTO dbo.MonitoredShares (MonitoredServerId, UncPath, LocalPath, DisplayName, IsEnabled, IncludeSubdirectories, ExcludePatterns, CreatedOn)
    VALUES (@ServerId, @Unc, N'$(LOCALPATH)', N'$(SHARE_NAME)', 1, 1, NULL, @Now);

INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
VALUES (ORIGINAL_LOGIN(), N'LabWatcherPrepared', N'Server', CAST(@ServerId AS NVARCHAR(50)),
        N'Lab-Vorbereitung Windows-Test: Watcher-Login erwartet, Freigabe hinterlegt', N'Success');

COMMIT TRANSACTION;

SELECT s.Id, s.MachineName, s.IsEnabled, s.ExpectedDbPrincipal, s.DbPrincipal, sh.UncPath, sh.LocalPath
FROM dbo.MonitoredServers s
LEFT JOIN dbo.MonitoredShares sh ON sh.MonitoredServerId = s.Id
WHERE s.Id = @ServerId;
GO
