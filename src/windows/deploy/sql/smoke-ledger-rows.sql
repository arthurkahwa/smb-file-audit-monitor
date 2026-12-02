-- ============================================================================
-- Ledger-Einträge eines Rauchtest-Laufs (smoke-test.ps1) für verify-smoke-test.ps1.
--
-- sqlcmd-Variable RUNID = Lauf-Id (yyyyMMdd-HHmmss). Liefert keine Klaridentität: Subjekte nur als SubjectId,
-- reservierte Subjekte (UNKNOWN, SYSTEM) nur als Kennzeichen in ReservedSubject.
-- Nur lesend; der Lauf wird über den Pfadbestandteil \_smoke\<RUNID> gefunden (Tabellenscan, nur für Tests).
--
-- Erwartet (verify-smoke-test.ps1), in Reihenfolge der Ereigniszeit (Timestamp, UTC, ISO 8601):
--   Create Laufordner, Create rauchtest.txt, Update, Rename (mit OldFilePath),
--   Create ordner, Move nach ordner (mit OldFilePath), Delete.
-- Ordner-Anlagen Inferred oder NoSubject (#57), alles andere Matched. Die Id folgt der Ingest-Reihenfolge
-- (NoSubject-Einträge kommen nach Ablauf der Korrelationsfrist) und ist nur Sortierhilfe. Die Anlage von \_smoke selbst (nur beim ersten Lauf) liegt außerhalb des
-- Laufordners und wird hier nicht geliefert. Einträge mit altem Pfad im Laufordner (Rename, Move) werden auch
-- über OldFilePath gefunden.
--
-- Aufruf (Spalten durch | getrennt, für verify-smoke-test.ps1 -InputPath):
--   sqlcmd -S <server>,<port> -d FileAuditDb -C -b -I -W -s "|" -v RUNID=20261022-151644 -i smoke-ledger-rows.sql
-- ============================================================================
SET NOCOUNT ON;
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;

DECLARE @Marker NVARCHAR(100) = N'\_smoke\$(RUNID)';

SELECT e.Id,
       e.Action,
       e.AttributionState,
       e.SubjectId,
       CASE WHEN s.SubjectKey IN (N'UNKNOWN', N'SYSTEM') THEN s.SubjectKey ELSE N'' END AS ReservedSubject,
       e.FilePath,
       e.OldFilePath,
       CONVERT(VARCHAR(27), e.Timestamp, 126) AS Timestamp
FROM dbo.FileAuditEvents AS e
JOIN dbo.DataSubjects AS s ON s.Id = e.SubjectId
WHERE CHARINDEX(@Marker, e.FilePath) > 0
   OR CHARINDEX(@Marker, ISNULL(e.OldFilePath, N'')) > 0
ORDER BY e.Id;
