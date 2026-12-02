-- ============================================================================
-- Migration 007: Ledger-Verifikation durch die Web-App (Issue #28, Spec 1b)
--
-- Voraussetzung: Migrationen 001 bis 005. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * role_webapp: VIEW LEDGER CONTENT, damit sys.sp_verify_database_ledger unter dem Web-App-Konto läuft
--     (Digest-Erzeugung und INSERT auf LedgerVerificationRecords sind bereits abgedeckt)
-- Idempotent: GRANT.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 007-ledger-verification-permission.sql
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

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    GRANT VIEW LEDGER CONTENT TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 007 (Ledger-Verifikation, Berechtigung) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 007 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
