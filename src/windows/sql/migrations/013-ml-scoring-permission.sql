-- ============================================================================
-- Migration 013: ML-Bewertung durch die Web-App (Issues #32/#70, Spec Component 2)
--
-- Voraussetzung: Migrationen 001 bis 012. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * role_webapp: INSERT auf dbo.FileAuditEventScores. Der Bewertungsdienst der Web-App schreibt je Ereignis genau
--     eine Zeile (Score, Risikostufe, Verdacht, Modellversion). Das Append-only-Ledger dbo.FileAuditEvents bleibt
--     unverändert (weiterhin DENY UPDATE/DELETE); Modellversionen stehen in dbo.MlModelMetadata (Rechte bereits vorhanden).
--   * dbo.MlModelMetadata: Spalten ModelSha256 und MetaSha256 (SHA-256 von model.zip und meta.json). Die Web-App lädt
--     ein Modell nur, wenn beide Prüfsummen stimmen; Zeilen ohne Prüfsumme werden nicht geladen (dann Neutraining).
-- Idempotent: GRANT, Spalten nur wenn fehlend.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 013-ml-scoring-permission.sql
-- ============================================================================

USE FileAuditDb;
GO

-- Sitzungsoptionen vor allen Batches (Issue #47)
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

BEGIN TRY
BEGIN TRANSACTION;

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    GRANT INSERT ON dbo.FileAuditEventScores TO role_webapp;

IF COL_LENGTH(N'dbo.MlModelMetadata', N'ModelSha256') IS NULL
    ALTER TABLE dbo.MlModelMetadata ADD ModelSha256 CHAR(64) NULL;
IF COL_LENGTH(N'dbo.MlModelMetadata', N'MetaSha256') IS NULL
    ALTER TABLE dbo.MlModelMetadata ADD MetaSha256 CHAR(64) NULL;

COMMIT TRANSACTION;
PRINT N'Migration 013 (ML-Bewertung, Berechtigung) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 013 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
