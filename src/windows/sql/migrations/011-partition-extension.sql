-- ============================================================================
-- Migration 011: Partitiongrenzen auf mindestens 24 Monate in die Zukunft erweitern (Issue #30)
-- ============================================================================
-- Auf der Lab-DB ausgefuehrt. Laeuft auf Docker/Linux (Dev) und Windows (Prod).
-- Die init-database.sql hat statische Grenzen bis 2025-12-01. Diese Migration
-- fuegt alle fehlenden Monatsgrenzen bis mindestens 24 Monate ab heute hinzu.

USE FileAuditDb;
GO

DECLARE @Today DATE = CAST(SYSUTCDATETIME() AS DATE);
DECLARE @Cutoff DATE = DATEADD(MONTH, 24, @Today);
DECLARE @Month DATE;
DECLARE @Partitions INT = (SELECT COUNT(*) FROM sys.partition_range_values prv
    JOIN sys.partition_functions pf ON prv.function_id = pf.function_id
    WHERE pf.name = 'pf_FileAuditEvents_Monthly');

-- Wenn keine Partitionen existieren, nichts zu tun (init-db noch nicht gelaufen)
IF @Partitions = 0
BEGIN
    PRINT 'Keine Partitionen vorhanden — init-database.sql noch nicht ausgefuehrt.';
    RETURN;
END

-- Start bei der letzten existierenden Grenze + 1 Monat
SELECT @Month = DATEADD(MONTH, 1, MAX(CAST(value AS DATE)))
FROM sys.partition_range_values prv
JOIN sys.partition_functions pf ON prv.function_id = pf.function_id
WHERE pf.name = 'pf_FileAuditEvents_Monthly';

-- Wenn keine Grenzen existieren, ab heute starten
IF @Month IS NULL SET @Month = @Today;

-- Bis mindestens 24 Monate in die Zukunft ergaenzende Grenzen einzeln anlegen
WHILE @Month <= @Cutoff
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM sys.partition_range_values prv
        JOIN sys.partition_functions pf ON prv.function_id = pf.function_id
        WHERE pf.name = 'pf_FileAuditEvents_Monthly'
          AND CAST(prv.value AS DATE) = @Month
    )
    BEGIN
        DECLARE @boundary NVARCHAR(20) = FORMAT(@Month, 'yyyy-MM-dd');
        DECLARE @sql NVARCHAR(100) = N'ALTER PARTITION FUNCTION pf_FileAuditEvents_Monthly() SPLIT RANGE (N''' + @boundary + ''');';
        ALTER PARTITION SCHEME ps_FileAuditEvents_Monthly NEXT USED [PRIMARY];
        EXEC sp_executesql @sql;
        PRINT N'Partitiongrenze hinzugefuegt: ' + @boundary;
    END

    SET @Month = DATEADD(MONTH, 1, @Month);
END

PRINT 'Migration 011 abgeschlossen.';
GO
