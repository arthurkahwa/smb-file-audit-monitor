-- ============================================================================
-- Migration 012: Dauerhafte JWT-Sperrliste der Web-App (Issue #71)
--
-- Voraussetzung: Migrationen 001 bis 011. Überführt eine Datenbank in den Stand von src/windows/sql/init-database.sql:
--   * Tabelle dbo.JwtRevocations (Token- und Benutzersperren; abgelaufene Zeilen löscht die Web-App)
--   * role_webapp: SELECT, INSERT, UPDATE, DELETE auf dbo.JwtRevocations
-- Idempotent: Tabelle und Index nur, wenn sie fehlen; GRANT ist wiederholbar.
-- Aufruf (Lab): sqlcmd -S <server>,<port> -U <login> -d FileAuditDb -C -b -i 012-jwt-revocations.sql
-- ============================================================================

USE FileAuditDb;
GO

-- Sitzungsoptionen vor allen Batches mit CREATE/ALTER (Issue #47)
SET QUOTED_IDENTIFIER ON;
SET ANSI_NULLS ON;
GO

SET NOCOUNT ON;
SET XACT_ABORT ON;

BEGIN TRY
BEGIN TRANSACTION;

IF OBJECT_ID('dbo.JwtRevocations', 'U') IS NULL
BEGIN
    CREATE TABLE dbo.JwtRevocations
    (
        RevocationKind NVARCHAR(10) NOT NULL CONSTRAINT CK_JwtRevocations_Kind CHECK (RevocationKind IN (N'Token', N'User')),
        RevocationKey NVARCHAR(256) NOT NULL,
        RevokedOn DATETIME2(3) NOT NULL,
        ExpiresOn DATETIME2(3) NOT NULL,
        CONSTRAINT PK_JwtRevocations PRIMARY KEY (RevocationKind, RevocationKey)
    );
END

IF NOT EXISTS (SELECT 1 FROM sys.indexes WHERE name = N'IX_JwtRevocations_ExpiresOn' AND object_id = OBJECT_ID('dbo.JwtRevocations'))
    CREATE NONCLUSTERED INDEX IX_JwtRevocations_ExpiresOn ON dbo.JwtRevocations(ExpiresOn);

IF EXISTS (SELECT 1 FROM sys.database_principals WHERE name = N'role_webapp' AND type = 'R')
    GRANT SELECT, INSERT, UPDATE, DELETE ON dbo.JwtRevocations TO role_webapp;

COMMIT TRANSACTION;
PRINT N'Migration 012 (JWT-Sperrliste) abgeschlossen.';
END TRY
BEGIN CATCH
    IF @@TRANCOUNT > 0 ROLLBACK TRANSACTION;
    PRINT N'Migration 012 fehlgeschlagen, alle Änderungen zurückgerollt.';
    THROW;
END CATCH
GO
