using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.Shared.Tests.Data;

/// <summary>
/// Modell- und Schreibschutztests für den Lesekontext ohne Datenbank (Issue #16).
/// Die Abgleiche gegen das echte DDL liegen in den Integrationstests.
/// </summary>
public class FileAuditReadDbContextTests
{
    // Verbindung wird nie geöffnet: Modellaufbau und Schreibsperre greifen vor jedem Roundtrip
    private const string Unreachable = "Server=127.0.0.1,1;Database=FileAuditDb;Connect Timeout=1;TrustServerCertificate=True";

    private static FileAuditReadDbContext NewContext() =>
        new(new DbContextOptionsBuilder<FileAuditReadDbContext>().UseSqlServer(Unreachable).Options);

    public static TheoryData<Type, string> ErwarteteTabellen => new()
    {
        { typeof(DataSubject), "DataSubjects" },
        { typeof(MonitoredServer), "MonitoredServers" },
        { typeof(MonitoredShare), "MonitoredShares" },
        { typeof(FileAuditEvent), "FileAuditEvents" },
        { typeof(FileAuditEventScore), "FileAuditEventScores" },
        { typeof(DeadLetterEvent), "DeadLetterEvents" },
        { typeof(ReconciliationScanRecord), "ReconciliationScanRecords" },
        { typeof(AuditConfigCheckRecord), "AuditConfigCheckRecords" },
        { typeof(AppAuditLogEntry), "AppAuditLog" },
        { typeof(AppSetting), "AppSettings" },
        { typeof(JwtRevocationRecord), "JwtRevocations" },
        { typeof(DataSubjectRequest), "DataSubjectRequests" },
        { typeof(RetentionPolicy), "RetentionPolicies" },
        { typeof(EventLogScrubRecord), "EventLogScrubRecords" },
        { typeof(MlModelMetadata), "MlModelMetadata" },
        { typeof(LedgerVerificationRecord), "LedgerVerificationRecords" },
    };

    [Theory]
    [MemberData(nameof(ErwarteteTabellen))]
    public void Entitaet_IstAufDbo_TabelleAusDemDdl_Abgebildet(Type clr, string table)
    {
        using var ctx = NewContext();

        var entity = ctx.Model.FindEntityType(clr);

        Assert.NotNull(entity);
        Assert.Equal(table, entity.GetTableName());
        Assert.Equal("dbo", entity.GetSchema());
    }

    [Fact]
    public void Modell_EnthaeltGenauDieVierzehnDdlTabellen()
    {
        using var ctx = NewContext();

        Assert.Equal(ErwarteteTabellen.Count, ctx.Model.GetEntityTypes().Count());
    }

    [Fact]
    public void Standard_IstNoTracking()
    {
        using var ctx = NewContext();

        Assert.Equal(QueryTrackingBehavior.NoTracking, ctx.ChangeTracker.QueryTrackingBehavior);
    }

    [Fact]
    public void KeinBezeichner_EndetAufAt()
    {
        using var ctx = NewContext();

        var verstoesse = ctx.Model.GetEntityTypes()
            .SelectMany(e => e.GetProperties().Select(p => $"{e.ClrType.Name}.{p.Name} -> {p.GetColumnName()}"))
            .Where(n => n.EndsWith("At", StringComparison.Ordinal) || n.Contains("At ->", StringComparison.Ordinal))
            .ToList();

        Assert.Empty(verstoesse);
    }

    [Fact]
    public void LedgerSpalten_SindNichtGemappt()
    {
        using var ctx = NewContext();

        var columns = ctx.Model.FindEntityType(typeof(FileAuditEvent))!.GetProperties().Select(p => p.GetColumnName());

        Assert.DoesNotContain(columns, c => c.StartsWith("ledger_", StringComparison.OrdinalIgnoreCase));
    }

    public static TheoryData<EntityState> Schreibzustaende => new() { EntityState.Added, EntityState.Modified, EntityState.Deleted };

    [Theory]
    [MemberData(nameof(Schreibzustaende))]
    public void SaveChanges_MitFileAuditEvent_Wirft(EntityState state)
    {
        using var ctx = NewContext();
        ctx.Entry(NeuesEreignis()).State = state;

        var ex = Assert.Throws<InvalidOperationException>(() => ctx.SaveChanges());

        Assert.Contains("FileAuditEvents", ex.Message, StringComparison.Ordinal);
    }

    [Theory]
    [MemberData(nameof(Schreibzustaende))]
    public async Task SaveChangesAsync_MitFileAuditEvent_Wirft(EntityState state)
    {
        await using var ctx = NewContext();
        ctx.Entry(NeuesEreignis()).State = state;

        var ex = await Assert.ThrowsAsync<InvalidOperationException>(() => ctx.SaveChangesAsync());

        Assert.Contains("FileAuditEvents", ex.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void SaveChanges_AcceptAllChangesFalse_Wirft_Ebenfalls()
    {
        using var ctx = NewContext();
        ctx.FileAuditEvents.Add(NeuesEreignis());

        Assert.Throws<InvalidOperationException>(() => ctx.SaveChanges(acceptAllChangesOnSuccess: false));
    }

    private static FileAuditEvent NeuesEreignis() => new()
    {
        Id = 1,
        FilePath = @"\\FS01\Finance\a.xlsx",
        Action = "Create",
        SubjectId = 1,
        Timestamp = new DateTime(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc),
        MachineName = "FS01",
        MonitoredShareId = 1,
        MonitoredServerId = 1,
        AttributionState = "Matched",
        CorrelationConfidence = 1.0,
        EventKey = Guid.NewGuid().ToString("N"),
    };
}
