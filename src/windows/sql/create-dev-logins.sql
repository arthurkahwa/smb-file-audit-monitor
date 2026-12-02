-- Legt die SQL-Logins fuer die Lab-Umgebung an (nur lab.local; Produktion nutzt Integrated Security).
-- Idempotent. Passwoerter kommen als sqlcmd-Variablen aus src/.env:
--   sqlcmd ... -v DEV_PW="..." WEBAPP_PW="..." -i create-dev-logins.sql
-- Entwurf: Pedalpoint (local_llm), korrigiert.

USE master;
GO

IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'sfam_dev')
    CREATE LOGIN sfam_dev WITH PASSWORD = N'$(DEV_PW)', DEFAULT_DATABASE = FileAuditDb, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN sfam_dev WITH PASSWORD = N'$(DEV_PW)';

IF NOT EXISTS (SELECT 1 FROM sys.sql_logins WHERE name = N'sfam_webapp')
    CREATE LOGIN sfam_webapp WITH PASSWORD = N'$(WEBAPP_PW)', DEFAULT_DATABASE = FileAuditDb, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN sfam_webapp WITH PASSWORD = N'$(WEBAPP_PW)';
GO

USE FileAuditDb;
GO

IF USER_ID(N'sfam_dev') IS NULL    CREATE USER sfam_dev FOR LOGIN sfam_dev;
IF USER_ID(N'sfam_webapp') IS NULL CREATE USER sfam_webapp FOR LOGIN sfam_webapp;

-- Beide Logins erhalten nur die Rechte der Web-App (Spec 0.5: Dev-Login gemappt auf role_webapp)
IF IS_ROLEMEMBER(N'role_webapp', N'sfam_dev') = 0    ALTER ROLE role_webapp ADD MEMBER sfam_dev;
IF IS_ROLEMEMBER(N'role_webapp', N'sfam_webapp') = 0 ALTER ROLE role_webapp ADD MEMBER sfam_webapp;
GO
