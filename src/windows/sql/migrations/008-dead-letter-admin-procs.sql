-- ============================================================================
-- Migration 008: Dead-Letter erneut einspielen bzw. verwerfen (Issue #30, Spec 7.7)
--
-- Voraussetzung: Migrationen 001 bis 007. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * usp_Admin_ReplayDeadLetter: spielt einen offenen Eintrag idempotent über den EventKey in FileAuditEvents ein
--     (SubjectKey -> SubjectId über DataSubjects), markiert ihn als Replayed und vermerkt die Aktion im AppAuditLog
--   * usp_Admin_DiscardDeadLetter: verwirft einen offenen Eintrag mit Pflichtbegründung, ebenfalls auditiert
--   * role_webapp: EXECUTE auf beide Prozeduren; role_watcher: EXECUTE per DENY gesperrt
--   * DeadLetterEvents.WriterPrincipal; role_watcher schreibt nur noch über usp_Watcher_WriteDeadLetter (Bindung an den
--     Server, kein direktes INSERT); das Replay prüft Aktivierung, Maschinenname und Bindung des Schreibers
--     (Altbestände ohne WriterPrincipal sind nicht einspielbar, nur verwerfbar)
-- Idempotent: COL_LENGTH-Prüfung, CREATE OR ALTER, GRANT/DENY.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 008-dead-letter-admin-procs.sql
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

IF COL_LENGTH(N'dbo.DeadLetterEvents', N'WriterPrincipal') IS NULL
    ALTER TABLE dbo.DeadLetterEvents ADD WriterPrincipal NVARCHAR(256) NULL;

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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
BEGIN
    GRANT EXECUTE ON OBJECT::dbo.usp_Admin_ReplayDeadLetter TO role_webapp;
    GRANT EXECUTE ON OBJECT::dbo.usp_Admin_DiscardDeadLetter TO role_webapp;
    DENY EXECUTE ON OBJECT::dbo.usp_Watcher_WriteDeadLetter TO role_webapp;
END

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
BEGIN
    DENY EXECUTE ON OBJECT::dbo.usp_Admin_ReplayDeadLetter TO role_watcher;
    DENY EXECUTE ON OBJECT::dbo.usp_Admin_DiscardDeadLetter TO role_watcher;
    GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_WriteDeadLetter TO role_watcher;
    DENY INSERT ON dbo.DeadLetterEvents TO role_watcher;
END

COMMIT TRANSACTION;
PRINT N'Migration 008 (Dead-Letter-Schreibweg, -Replay und -Verwerfen) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 008 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
