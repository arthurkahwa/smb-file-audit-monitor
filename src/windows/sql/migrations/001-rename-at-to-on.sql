-- ============================================================================
-- Migration 001: Zeitstempel-Bezeichner „…At“ → „…On“ (Issue #10)
--
-- Überführt eine mit der Spec-Fassung von init-database.sql angelegte Datenbank
-- in den Stand von src/windows/sql/init-database.sql:
--   * Spalten umbenennen (nur reguläre Tabellen; das Ledger dbo.FileAuditEvents
--     hat keine „…At“-Spalte und bleibt unberührt)
--   * Indexnamen umbenennen
--   * gefilterten Index IX_DataSubjects_ErasedAt (Filter auf der umbenannten
--     Spalte) löschen und als IX_DataSubjects_ErasedOn neu anlegen
--   * dbo.usp_MarkExpiredSubjectsShredEligible (referenziert ErasedAt im Text)
--     neu anlegen
--
-- Idempotent: jeder Schritt prüft COL_LENGTH bzw. sys.indexes/OBJECT_DEFINITION
-- und wird nur ausgeführt, wenn der alte Name noch existiert. Mehrfaches
-- Ausführen und Ausführen auf einer Neuinstallation ändern nichts.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 001-rename-at-to-on.sql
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

-- TRY/CATCH statt nur XACT_ABORT: sp_rename meldet Fehler per RAISERROR, die XACT_ABORT
-- nicht abbricht. So wird bei jedem Fehler alles zurückgerollt (alles oder nichts).
BEGIN TRY
BEGIN TRANSACTION;

-- Schritt 1: Objekte, die ErasedAt erzwungen referenzieren (gefilterter Index, CHECK-Constraint),
-- vor der Spaltenumbenennung entfernen; sonst scheitert sp_rename („enforced dependencies“)
IF EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.DataSubjects') AND name = N'IX_DataSubjects_ErasedAt')
BEGIN
    DROP INDEX IX_DataSubjects_ErasedAt ON dbo.DataSubjects;
    PRINT N'Index IX_DataSubjects_ErasedAt entfernt (wird als IX_DataSubjects_ErasedOn neu angelegt).';
END
IF COL_LENGTH(N'dbo.DataSubjects', N'ErasedAt') IS NOT NULL
   AND OBJECT_ID(N'dbo.CK_DataSubjects_NotBothErasedAndHeld', N'C') IS NOT NULL
BEGIN
    ALTER TABLE dbo.DataSubjects DROP CONSTRAINT CK_DataSubjects_NotBothErasedAndHeld;
    PRINT N'Constraint CK_DataSubjects_NotBothErasedAndHeld entfernt (wird neu angelegt).';
END

-- Schritt 2: Spalten umbenennen
DECLARE @Columns TABLE (Id INT IDENTITY(1,1), TableName SYSNAME, OldName SYSNAME, NewName SYSNAME);
INSERT INTO @Columns (TableName, OldName, NewName) VALUES
    (N'DataSubjects',              N'ErasureRequestedAt', N'ErasureRequestedOn'),
    (N'DataSubjects',              N'ErasedAt',           N'ErasedOn'),
    (N'MonitoredServers',          N'RegisteredAt',       N'RegisteredOn'),
    (N'MonitoredServers',          N'LastHeartbeatAt',    N'LastHeartbeatOn'),
    (N'MonitoredServers',          N'LastScrubAt',        N'LastScrubOn'),
    (N'MonitoredShares',           N'CreatedAt',          N'CreatedOn'),
    (N'MonitoredShares',           N'LastEventAt',        N'LastEventOn'),
    (N'FileAuditEventScores',      N'ScoredAt',           N'ScoredOn'),
    (N'DeadLetterEvents',          N'CapturedAt',         N'CapturedOn'),
    (N'DeadLetterEvents',          N'ResolvedAt',         N'ResolvedOn'),
    (N'ReconciliationScanRecords', N'StartedAt',          N'StartedOn'),
    (N'ReconciliationScanRecords', N'CompletedAt',        N'CompletedOn'),
    (N'AuditConfigCheckRecords',   N'CheckedAt',          N'CheckedOn'),
    (N'AppAuditLog',               N'ActedAt',            N'ActedOn'),
    (N'DataSubjectRequests',       N'RequestedAt',        N'RequestedOn'),
    (N'DataSubjectRequests',       N'FulfilledAt',        N'FulfilledOn'),
    (N'DataSubjectRequests',       N'DueAt',              N'DueOn'),
    (N'RetentionPolicies',         N'UpdatedAt',          N'UpdatedOn'),
    (N'MlModelMetadata',           N'TrainedAt',          N'TrainedOn'),
    (N'LedgerVerificationRecords', N'VerifiedAt',         N'VerifiedOn');

DECLARE @i INT = 1, @n INT = (SELECT COUNT(*) FROM @Columns);
DECLARE @Table SYSNAME, @Old SYSNAME, @New SYSNAME, @Qualified NVARCHAR(776);
WHILE @i <= @n
BEGIN
    SELECT @Table = TableName, @Old = OldName, @New = NewName FROM @Columns WHERE Id = @i;

    -- Sicherheitsnetz: Ledger-Tabellen dürfen nicht verändert werden
    IF EXISTS (SELECT 1 FROM sys.tables WHERE object_id = OBJECT_ID(N'dbo.' + @Table) AND ledger_type <> 0)
        THROW 50001, N'Abbruch: Umbenennung in einer Ledger-Tabelle ist unzulässig.', 1;

    IF COL_LENGTH(N'dbo.' + @Table, @Old) IS NOT NULL AND COL_LENGTH(N'dbo.' + @Table, @New) IS NULL
    BEGIN
        SET @Qualified = N'dbo.' + @Table + N'.' + @Old;
        EXEC sys.sp_rename @objname = @Qualified, @newname = @New, @objtype = N'COLUMN';
        PRINT N'Spalte dbo.' + @Table + N'.' + @Old + N' -> ' + @New;
    END
    SET @i += 1;
END

-- Schritt 3: Indizes umbenennen
DECLARE @Indexes TABLE (Id INT IDENTITY(1,1), TableName SYSNAME, OldName SYSNAME, NewName SYSNAME);
INSERT INTO @Indexes (TableName, OldName, NewName) VALUES
    (N'MonitoredServers',          N'IX_MonitoredServers_LastHeartbeatAt',            N'IX_MonitoredServers_LastHeartbeatOn'),
    (N'MonitoredShares',           N'IX_MonitoredShares_LastEventAt',                 N'IX_MonitoredShares_LastEventOn'),
    (N'ReconciliationScanRecords', N'IX_ReconciliationScanRecords_ShareId_StartedAt', N'IX_ReconciliationScanRecords_ShareId_StartedOn'),
    (N'AuditConfigCheckRecords',   N'IX_AuditConfigCheckRecords_ShareId_CheckedAt',   N'IX_AuditConfigCheckRecords_ShareId_CheckedOn'),
    (N'AppAuditLog',               N'IX_AppAuditLog_ActedAt',                         N'IX_AppAuditLog_ActedOn'),
    (N'DataSubjectRequests',       N'IX_DataSubjectRequests_Status_DueAt',            N'IX_DataSubjectRequests_Status_DueOn'),
    (N'LedgerVerificationRecords', N'IX_LedgerVerificationRecords_VerifiedAt',        N'IX_LedgerVerificationRecords_VerifiedOn');

SELECT @i = 1, @n = (SELECT COUNT(*) FROM @Indexes);
WHILE @i <= @n
BEGIN
    SELECT @Table = TableName, @Old = OldName, @New = NewName FROM @Indexes WHERE Id = @i;
    IF EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.' + @Table) AND name = @Old)
       AND NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.' + @Table) AND name = @New)
    BEGIN
        SET @Qualified = N'dbo.' + @Table + N'.' + @Old;
        EXEC sys.sp_rename @objname = @Qualified, @newname = @New, @objtype = N'INDEX';
        PRINT N'Index ' + @Old + N' -> ' + @New;
    END
    SET @i += 1;
END

-- Schritt 4: gefilterten Index auf der umbenannten Spalte neu anlegen (wie in init-database.sql)
IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE object_id = OBJECT_ID(N'dbo.DataSubjects') AND name = N'IX_DataSubjects_ErasedOn')
BEGIN
    -- Dynamisch, da ErasedOn beim Kompilieren des Batches noch nicht existiert
    EXEC sys.sp_executesql N'CREATE NONCLUSTERED INDEX IX_DataSubjects_ErasedOn ON dbo.DataSubjects(ErasedOn)
        WHERE ErasedOn IS NOT NULL;';
    PRINT N'Index IX_DataSubjects_ErasedOn angelegt.';
END
IF OBJECT_ID(N'dbo.CK_DataSubjects_NotBothErasedAndHeld', N'C') IS NULL
BEGIN
    EXEC sys.sp_executesql N'ALTER TABLE dbo.DataSubjects WITH CHECK
        ADD CONSTRAINT [CK_DataSubjects_NotBothErasedAndHeld] CHECK ((ErasedOn IS NULL OR LegalHold = 0));';
    PRINT N'Constraint CK_DataSubjects_NotBothErasedAndHeld neu angelegt.';
END

-- Schritt 5: Prozedur mit altem Spaltennamen im Text entfernen; Neuanlage unten
-- (Text identisch mit init-database.sql, damit Neuinstallation und Migration übereinstimmen)
IF OBJECT_DEFINITION(OBJECT_ID(N'dbo.usp_MarkExpiredSubjectsShredEligible')) LIKE N'%ErasedAt%'
BEGIN
    DROP PROCEDURE dbo.usp_MarkExpiredSubjectsShredEligible;
    PRINT N'Prozedur dbo.usp_MarkExpiredSubjectsShredEligible wird neu angelegt.';
END

-- usp_MarkExpiredSubjectsShredEligible — retention-expiry job (3-year statute window)
-- Mirror of the removed auto-shred, keyed on the limitation period instead of 90 days.
-- Marks a subject deletion-eligible ONLY if: no in-window event references it, no legal hold,
-- no open data-subject request. Does NOT shred here — shredding is a separate audited step.
IF OBJECT_ID('dbo.usp_MarkExpiredSubjectsShredEligible', 'P') IS NULL
BEGIN
    EXEC sys.sp_executesql N'
        CREATE PROCEDURE dbo.usp_MarkExpiredSubjectsShredEligible
            @RetentionDays INT = 1095   -- 3 years (BGB ss 195/199)
        AS
        BEGIN
            SET NOCOUNT ON;
            DECLARE @Cutoff DATETIME2 = DATEADD(DAY, -@RetentionDays, SYSUTCDATETIME());

            -- Subjects whose most recent in-window event is older than the cutoff,
            -- with no legal hold and no open request, become shred-eligible.
            SELECT ds.Id AS SubjectId
            INTO #ShredEligible
            FROM dbo.DataSubjects ds
            WHERE ds.ErasedOn IS NULL
              AND ds.LegalHold = 0
              AND ds.SubjectKey NOT IN (N''UNKNOWN'', N''SYSTEM'')
              AND NOT EXISTS (
                    SELECT 1 FROM dbo.FileAuditEvents e
                    WHERE e.SubjectId = ds.Id AND e.Timestamp >= @Cutoff
              )
              AND NOT EXISTS (
                    SELECT 1 FROM dbo.DataSubjectRequests r
                    WHERE r.SubjectId = ds.Id AND r.Status IN (N''Open'', N''InProgress'')
              );

            -- Record eligibility (shredding itself is performed by the web app, audited).
            INSERT INTO dbo.AppAuditLog (ActorName, Action, ResourceType, ResourceId, Detail, Result)
            SELECT SYSTEM_USER, N''SubjectShredEligible'', N''Subject'', CAST(SubjectId AS NVARCHAR(50)),
                   N''3-year retention window elapsed; no hold; no open request'', N''Success''
            FROM #ShredEligible;

            SELECT SubjectId FROM #ShredEligible;  -- returned to caller for the shred step
            DROP TABLE #ShredEligible;
        END
    ';
END

COMMIT TRANSACTION;
PRINT N'Migration 001 (At -> On) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 001 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
