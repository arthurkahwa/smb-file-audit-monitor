-- ============================================================================
-- Migration 006: Event-Log-Scrubber, Least-Privilege-Prozeduren (Issue #25)
--
-- Voraussetzung: Migrationen 001 bis 003. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * Tabellentyp dbo.EventKeyBatch und usp_Watcher_ConfirmEventKeys: bestätigt, welche EventKeys im Ledger des
--     EIGENEN, an den Aufrufer gebundenen Servers existieren (Fremdschlüssel werden nie bestätigt; role_watcher hat
--     weiterhin kein SELECT auf FileAuditEvents)
--   * usp_Watcher_RecordScrub: protokolliert einen Lauf in EventLogScrubRecords für den eigenen Server;
--     das direkte INSERT-Recht von role_watcher auf EventLogScrubRecords wird entzogen
--   * EventLogScrubRecords: Spalten Outcome (Completed|Failed|DataAtRisk), RiskFromRecordId, RiskToRecordId
--   * EXECUTE nur für role_watcher, DENY für role_webapp
-- Idempotent: CREATE TYPE nur bei Fehlen, CREATE OR ALTER, REVOKE/GRANT/DENY.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 006-scrub-procs.sql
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

IF COL_LENGTH(N'dbo.EventLogScrubRecords', N'Outcome') IS NULL
    EXEC sys.sp_executesql N'ALTER TABLE dbo.EventLogScrubRecords ADD Outcome NVARCHAR(30) NOT NULL DEFAULT N''Completed'';';
IF COL_LENGTH(N'dbo.EventLogScrubRecords', N'RiskFromRecordId') IS NULL
    EXEC sys.sp_executesql N'ALTER TABLE dbo.EventLogScrubRecords ADD RiskFromRecordId BIGINT NULL;';
IF COL_LENGTH(N'dbo.EventLogScrubRecords', N'RiskToRecordId') IS NULL
    EXEC sys.sp_executesql N'ALTER TABLE dbo.EventLogScrubRecords ADD RiskToRecordId BIGINT NULL;';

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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
    REVOKE INSERT ON dbo.EventLogScrubRecords FROM role_watcher;

GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_ConfirmEventKeys TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_RecordScrub TO role_watcher;
GRANT EXECUTE ON TYPE::dbo.EventKeyBatch TO role_watcher;

DENY EXECUTE ON OBJECT::dbo.usp_Watcher_ConfirmEventKeys TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_RecordScrub TO role_webapp;
DENY EXECUTE ON TYPE::dbo.EventKeyBatch TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 006 (Event-Log-Scrubber-Prozeduren) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 006 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
