using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data.Configurations;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// Lesekontext über das Schema aus <c>src/windows/sql/init-database.sql</c> (Quelle der Wahrheit, keine EF-Migrationen).
/// Abfragen sind standardmäßig <see cref="QueryTrackingBehavior.NoTracking"/>.
/// Das Append-only-Ledger <c>dbo.FileAuditEvents</c> wird nie über EF geschrieben:
/// <c>SaveChanges</c> wirft, sobald ein <see cref="FileAuditEvent"/> eingefügt, geändert oder gelöscht werden soll.
/// Eingefügt wird ausschließlich über <see cref="SqlAuditEventWriter"/>.
/// </summary>
public sealed class FileAuditReadDbContext : DbContext
{
    public FileAuditReadDbContext(DbContextOptions<FileAuditReadDbContext> options)
        : base(options)
    {
        ChangeTracker.QueryTrackingBehavior = QueryTrackingBehavior.NoTracking;
    }

    public DbSet<DataSubject> DataSubjects => Set<DataSubject>();

    public DbSet<MonitoredServer> MonitoredServers => Set<MonitoredServer>();

    public DbSet<MonitoredShare> MonitoredShares => Set<MonitoredShare>();

    /// <summary>Append-only-Ledger: nur lesen.</summary>
    public DbSet<FileAuditEvent> FileAuditEvents => Set<FileAuditEvent>();

    public DbSet<FileAuditEventScore> FileAuditEventScores => Set<FileAuditEventScore>();

    public DbSet<DeadLetterEvent> DeadLetterEvents => Set<DeadLetterEvent>();

    public DbSet<ReconciliationScanRecord> ReconciliationScanRecords => Set<ReconciliationScanRecord>();

    public DbSet<AuditConfigCheckRecord> AuditConfigCheckRecords => Set<AuditConfigCheckRecord>();

    public DbSet<AppAuditLogEntry> AppAuditLog => Set<AppAuditLogEntry>();

    public DbSet<AppSetting> AppSettings => Set<AppSetting>();

    public DbSet<JwtRevocationRecord> JwtRevocations => Set<JwtRevocationRecord>();

    public DbSet<DataSubjectRequest> DataSubjectRequests => Set<DataSubjectRequest>();

    public DbSet<RetentionPolicy> RetentionPolicies => Set<RetentionPolicy>();

    public DbSet<EventLogScrubRecord> EventLogScrubRecords => Set<EventLogScrubRecord>();

    public DbSet<MlModelMetadata> MlModelMetadata => Set<MlModelMetadata>();

    public DbSet<LedgerVerificationRecord> LedgerVerificationRecords => Set<LedgerVerificationRecord>();

    /// <inheritdoc />
    public override int SaveChanges(bool acceptAllChangesOnSuccess)
    {
        RejectLedgerWrites();
        return base.SaveChanges(acceptAllChangesOnSuccess);
    }

    /// <inheritdoc />
    public override Task<int> SaveChangesAsync(bool acceptAllChangesOnSuccess, CancellationToken cancellationToken = default)
    {
        RejectLedgerWrites();
        return base.SaveChangesAsync(acceptAllChangesOnSuccess, cancellationToken);
    }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        ArgumentNullException.ThrowIfNull(modelBuilder);
        modelBuilder.HasDefaultSchema("dbo");
        LedgerModel.Configure(modelBuilder);
    }

    private void RejectLedgerWrites()
    {
        // Entries() führt DetectChanges aus, erfasst also auch nachträglich geänderte Eigenschaften
        if (ChangeTracker.Entries<FileAuditEvent>().Any(e => e.State is EntityState.Added or EntityState.Modified or EntityState.Deleted))
        {
            throw new InvalidOperationException(
                "dbo.FileAuditEvents ist eine Append-only-Ledger-Tabelle und wird nie über EF geschrieben " +
                "(Einfügen ausschließlich über SqlAuditEventWriter).");
        }
    }
}
