-- ============================================================================
-- Migration 002: Watcher-Prozeduren und Least-Privilege für role_watcher (Issue #17)
--
-- Voraussetzung: Migration 001 (Spalten „…On“). Überführt eine bestehende Datenbank in den Stand von
-- src/windows/sql/init-database.sql Step 8b:
--   * legt usp_Watcher_Register/Heartbeat/SetShareLocalPath/UpsertDataSubject/FindDataSubjectId an
--     (CREATE OR ALTER, identischer Text wie in init-database.sql)
--   * entzieht role_watcher: UPDATE auf MonitoredServers und DataSubjects, INSERT auf DataSubjects
--     und EXECUTE auf das gesamte Schema dbo
--   * erteilt role_watcher EXECUTE ausschließlich auf die fünf Prozeduren
--
-- Idempotent: CREATE OR ALTER, REVOKE und GRANT ändern bei erneutem Lauf nichts. Auf einer
-- Neuinstallation ist die Migration wirkungslos.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 002-watcher-procs-least-privilege.sql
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

-- usp_Watcher_Register — Selbstregistrierung, idempotent über InstanceId (Issue #17).
-- Ändert ausschließlich die Zeile der eigenen InstanceId; DisplayName und IsEnabled pflegt der Admin
-- und bleiben unberührt. Ein Maschinenname, der einer anderen Instanz gehört, wird abgewiesen.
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
        SET XACT_ABORT ON;

        DECLARE @Id INT;
        DECLARE @Now DATETIME2(3) = SYSUTCDATETIME();

        BEGIN TRANSACTION;

        IF EXISTS (SELECT 1 FROM dbo.MonitoredServers WITH (UPDLOCK, HOLDLOCK)
                   WHERE MachineName = @MachineName AND InstanceId <> @InstanceId)
            THROW 50001, N''Der Maschinenname ist bereits einer anderen Watcher-Instanz zugeordnet.'', 1;

        SELECT @Id = Id FROM dbo.MonitoredServers WITH (UPDLOCK, HOLDLOCK) WHERE InstanceId = @InstanceId;

        IF @Id IS NULL
        BEGIN
            INSERT INTO dbo.MonitoredServers
                (MachineName, InstanceId, DisplayName, RegisteredOn, LastHeartbeatOn, WatcherVersion, IpAddress)
            VALUES
                (@MachineName, @InstanceId, ISNULL(@DisplayName, @MachineName), @Now, @Now, @WatcherVersion, @IpAddress);
            SET @Id = CAST(SCOPE_IDENTITY() AS INT);
        END
        ELSE
            UPDATE dbo.MonitoredServers
            SET MachineName = @MachineName, WatcherVersion = @WatcherVersion, IpAddress = @IpAddress, LastHeartbeatOn = @Now
            WHERE Id = @Id;

        COMMIT TRANSACTION;

        SELECT Id, IsEnabled FROM dbo.MonitoredServers WHERE Id = @Id;
    END
';

-- usp_Watcher_Heartbeat — Heartbeat und Gesundheitsfelder der eigenen Zeile (Schlüssel InstanceId).
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_Heartbeat
        @InstanceId UNIQUEIDENTIFIER,
        @WatcherVersion NVARCHAR(50) = NULL,
        @IpAddress NVARCHAR(45) = NULL,
        @LastScrubOn DATETIME2(3) = NULL
    AS
    BEGIN
        SET NOCOUNT ON;
        SET XACT_ABORT ON;

        UPDATE dbo.MonitoredServers
        SET LastHeartbeatOn = SYSUTCDATETIME(),
            WatcherVersion = @WatcherVersion,
            IpAddress = @IpAddress,
            LastScrubOn = ISNULL(@LastScrubOn, LastScrubOn)
        WHERE InstanceId = @InstanceId;

        IF @@ROWCOUNT = 0
            THROW 50002, N''Unbekannte Watcher-Instanz; zuerst usp_Watcher_Register aufrufen.'', 1;

        SELECT IsEnabled FROM dbo.MonitoredServers WHERE InstanceId = @InstanceId;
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
        SET XACT_ABORT ON;

        UPDATE s
        SET LocalPath = @LocalPath,
            Unresolved = CASE WHEN @LocalPath IS NULL THEN 1 ELSE 0 END
        FROM dbo.MonitoredShares s
        JOIN dbo.MonitoredServers v ON v.Id = s.MonitoredServerId
        WHERE s.Id = @ShareId AND v.InstanceId = @InstanceId;

        IF @@ROWCOUNT = 0
            THROW 50003, N''Die Freigabe gehört nicht zu dieser Watcher-Instanz.'', 1;
    END
';

-- usp_Watcher_UpsertDataSubject — Pseudonym-Upsert. Geschredderte (ErasedOn) und unter Legal Hold stehende
-- Zeilen sowie die reservierten Subjekte UNKNOWN/SYSTEM werden nie verändert.
EXEC sys.sp_executesql N'
    CREATE OR ALTER PROCEDURE dbo.usp_Watcher_UpsertDataSubject
        @SubjectKey NVARCHAR(256),
        @UserName NVARCHAR(256),
        @Sid NVARCHAR(256),
        @Seen DATETIME2(3)
    AS
    BEGIN
        SET NOCOUNT ON;
        SET XACT_ABORT ON;

        DECLARE @Id BIGINT;

        BEGIN TRANSACTION;

        SELECT @Id = Id FROM dbo.DataSubjects WITH (UPDLOCK, HOLDLOCK) WHERE SubjectKey = @SubjectKey;

        IF @Id IS NULL
        BEGIN
            INSERT INTO dbo.DataSubjects (SubjectKey, UserName, Sid, FirstSeen, LastSeen)
            VALUES (@SubjectKey, @UserName, @Sid, @Seen, @Seen);
            SET @Id = CAST(SCOPE_IDENTITY() AS BIGINT);
        END
        ELSE
            UPDATE dbo.DataSubjects
            SET LastSeen = CASE WHEN LastSeen < @Seen THEN @Seen ELSE LastSeen END,
                UserName = @UserName,
                Sid = @Sid
            WHERE Id = @Id AND ErasedOn IS NULL AND LegalHold = 0 AND SubjectKey NOT IN (N''UNKNOWN'', N''SYSTEM'');

        COMMIT TRANSACTION;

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
        SELECT Id FROM dbo.DataSubjects WHERE SubjectKey = @SubjectKey;
    END
';

-- Schritt 2: Rechte der Rolle verengen
IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_watcher' AND type = 'R')
BEGIN
    REVOKE UPDATE ON dbo.MonitoredServers FROM role_watcher;
    REVOKE UPDATE ON dbo.DataSubjects FROM role_watcher;
    REVOKE INSERT ON dbo.DataSubjects FROM role_watcher;
    REVOKE EXECUTE ON SCHEMA::dbo FROM role_watcher;
END

-- role_watcher: EXECUTE nur auf die konkret benötigten Prozeduren (Issue #17, Least Privilege)
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Register TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_Heartbeat TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_SetShareLocalPath TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_UpsertDataSubject TO role_watcher;
GRANT EXECUTE ON OBJECT::dbo.usp_Watcher_FindDataSubjectId TO role_watcher;

COMMIT TRANSACTION;
PRINT N'Migration 002 (Watcher-Prozeduren, Least Privilege) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 002 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
