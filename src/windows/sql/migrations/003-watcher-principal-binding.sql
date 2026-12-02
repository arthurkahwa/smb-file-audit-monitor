-- ============================================================================
-- Migration 003: Watcher an den Datenbank-Login binden, Selbstregistrierung und Ledger-Zugriff absichern (Issue #17)
--
-- Voraussetzung: Migrationen 001 und 002. Überführt eine Datenbank in den Stand von
-- src/windows/sql/init-database.sql (Step 7 und 8b):
--   * Spalten MonitoredServers.DbPrincipal (ORIGINAL_LOGIN() des registrierenden Watchers) und
--     ExpectedDbPrincipal (vom Admin vorab hinterlegter Login)
--   * Watcher-Prozeduren prüfen InstanceId UND Login (kein IDOR über eine fremde InstanceId);
--     neue Zeilen starten mit IsEnabled = 0 (Admin-Freigabe), Maschinennamen anderer Logins sind gesperrt,
--     eine unbound Zeile übernimmt nur der Login aus ExpectedDbPrincipal (sonst Fehler 50007)
--   * usp_Watcher_GetMyConfig ersetzt das SELECT auf MonitoredServers/MonitoredShares
--   * DataSubject-Upsert: SID bleibt fest, UserName nur bei gleicher SID, Konflikt -> AppAuditLog + Fehler 50006
--   * Tabellentyp dbo.AuditEventBatch und usp_Watcher_InsertAuditEvents (Besitzverkettung): einziger
--     Ledger-Schreibweg des Watchers; prüft je Zeile Server (aktiviert, an den Login gebunden), Freigabe
--     und Maschinenname (Fehler 50005)
--   * usp_Admin_BindServerPrincipal / usp_Admin_RenameServer: Binden bestehender Zeilen und Umbenennen durch
--     einen Admin (auditiert); der Watcher kann den Maschinennamen nicht ändern (Fehler 50009)
--   * Ledger: EventKey-Kollision zwischen Servern -> Batch abgewiesen (Fehler 50010) und im AppAuditLog vermerkt
--   * Rollentrennung: usp_Watcher_* prüfen IS_ROLEMEMBER('role_watcher') (Fehler 50011), usp_Admin_* role_webapp
--     (Fehler 50012); role_webapp verliert EXECUTE auf das Schema dbo und erhält nur usp_Admin_*, usp_PurgeOldScores,
--     usp_MarkExpiredSubjectsShredEligible und usp_GetEventStats, die Watcher-Prozeduren sind per DENY gesperrt
--   * role_watcher: SELECT auf MonitoredServers/MonitoredShares entzogen, INSERT auf FileAuditEvents entzogen,
--     DENY SELECT/INSERT auf FileAuditEvents, EXECUTE auf die Watcher-Prozeduren und den Tabellentyp
--
-- WICHTIG für bestehende Zeilen (z. B. Lab): DbPrincipal und ExpectedDbPrincipal sind NULL. Bis ein Admin
--   EXEC dbo.usp_Admin_BindServerPrincipal @MonitoredServerId = <Id>, @DbPrincipal = N'<Watcher-Login>';
-- ausführt, verweigern Register (Fehler 50007) und das Ledger-Schreiben (Fehler 50005) den Dienst.
-- Idempotent: ADD nur bei fehlender Spalte, CREATE OR ALTER, REVOKE/DENY/GRANT.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 003-watcher-principal-binding.sql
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

IF COL_LENGTH(N'dbo.MonitoredServers', N'DbPrincipal') IS NULL
    EXEC sys.sp_executesql N'ALTER TABLE dbo.MonitoredServers ADD DbPrincipal NVARCHAR(256) NULL;';
IF COL_LENGTH(N'dbo.MonitoredServers', N'ExpectedDbPrincipal') IS NULL
    EXEC sys.sp_executesql N'ALTER TABLE dbo.MonitoredServers ADD ExpectedDbPrincipal NVARCHAR(256) NULL;';

-- Entwurfsstand dieser Migration kannte noch eine Wächterfunktion
IF OBJECT_ID(N'dbo.fn_Watcher_MayWriteServer', N'FN') IS NOT NULL
    DROP FUNCTION dbo.fn_Watcher_MayWriteServer;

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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
BEGIN
    REVOKE SELECT ON dbo.MonitoredServers FROM role_watcher;
    REVOKE SELECT ON dbo.MonitoredShares FROM role_watcher;
    REVOKE INSERT ON dbo.FileAuditEvents FROM role_watcher;
    DENY SELECT ON dbo.FileAuditEvents TO role_watcher;
    DENY INSERT ON dbo.FileAuditEvents TO role_watcher;
END

-- role_webapp: Schema-weites EXECUTE entziehen; die Grants auf die konkreten Prozeduren folgen unten
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    REVOKE EXECUTE ON SCHEMA::dbo FROM role_webapp;

-- role_watcher: EXECUTE nur auf die konkret benötigten Objekte (Issue #17, Least Privilege)
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Heartbeat TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_SetShareLocalPath TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_GetMyConfig TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_UpsertDataSubject TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_FindDataSubjectId TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_InsertAuditEvents TO role_watcher;
GRANT EXECUTE ON TYPE::dbo.AuditEventBatch TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_BindServerPrincipal TO role_watcher;
DENY EXECUTE ON OBJECT::dbo.usp_Admin_RenameServer TO role_watcher;

-- role_webapp: kein EXECUTE auf das Schema dbo mehr, sondern genau diese Prozeduren; keine Watcher-Prozeduren
GRANT EXECUTE ON OBJECT::dbo.usp_PurgeOldScores TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_MarkExpiredSubjectsShredEligible TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_GetEventStats TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_BindServerPrincipal TO role_webapp;
GRANT EXECUTE ON OBJECT::dbo.usp_Admin_RenameServer TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_Heartbeat TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_SetShareLocalPath TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_GetMyConfig TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_UpsertDataSubject TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_FindDataSubjectId TO role_webapp;
DENY EXECUTE ON OBJECT::dbo.usp_Watcher_InsertAuditEvents TO role_webapp;
DENY EXECUTE ON TYPE::dbo.AuditEventBatch TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 003 (Login-Bindung, Registrierung, Ledger-Prozedur, DataSubject-Schutz) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 003 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
