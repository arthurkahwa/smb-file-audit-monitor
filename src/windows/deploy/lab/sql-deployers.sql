-- ============================================================================
-- Nur Testumgebung: Windows-Anmeldungen, unter denen install-all.ps1 läuft, erhalten sysadmin auf dem SQL Server.
-- In Produktion entspricht das der einmaligen Berechtigung der Administratoren durch den DBA (Windows-Gruppe).
-- Voraussetzung: AD-Anmeldung am SQL Server ist eingerichtet (lab/sql-kerberos.ps1, lab/sql-kerberos-container.sh).
-- Idempotent. Aufruf einmalig als sa über tools/labsql.sh:
--   labsql.sh -H <docker-host> -v ADMIN_GROUP='DOMAENE\Domain Admins' -v DEPLOY_HOST='DOMAENE\HOST$' lab/sql-deployers.sql
--   ADMIN_GROUP  Gruppe der Administratoren, die den Installer interaktiv ausführen
--   DEPLOY_HOST  Computerkonto des Hosts, auf dem der Installer unbeaufsichtigt als SYSTEM läuft (Automatisierung
--                ohne Administratorkennwort); leer lassen, wenn nicht benötigt
-- ============================================================================
SET NOCOUNT ON;
USE master;

DECLARE @names TABLE (Name SYSNAME);
INSERT INTO @names VALUES (N'$(ADMIN_GROUP)');
IF N'$(DEPLOY_HOST)' <> N'' INSERT INTO @names VALUES (N'$(DEPLOY_HOST)');

DECLARE @n SYSNAME, @s NVARCHAR(MAX);
DECLARE c CURSOR LOCAL FAST_FORWARD FOR SELECT Name FROM @names;
OPEN c;
FETCH NEXT FROM c INTO @n;
WHILE @@FETCH_STATUS = 0
BEGIN
    IF SUSER_ID(@n) IS NULL
    BEGIN
        SET @s = N'CREATE LOGIN ' + QUOTENAME(@n) + N' FROM WINDOWS';
        EXEC sys.sp_executesql @s;
        PRINT N'Login angelegt: ' + @n;
    END
    IF IS_SRVROLEMEMBER(N'sysadmin', @n) = 0
    BEGIN
        SET @s = N'ALTER SERVER ROLE sysadmin ADD MEMBER ' + QUOTENAME(@n);
        EXEC sys.sp_executesql @s;
        PRINT N'sysadmin: ' + @n;
    END
    FETCH NEXT FROM c INTO @n;
END
CLOSE c;

SELECT name, type_desc, IS_SRVROLEMEMBER(N'sysadmin', name) AS IsSysadmin
FROM sys.server_principals WHERE name IN (SELECT Name FROM @names);
