using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// EF-Core-DbContext für die Audit-Datenbank.
/// Quelle der Wahrheit für Schema ist src/sql/init-database.sql.
/// EF maprt auf das existierende Schema — keine Ledger-DDL über EF.
/// </summary>
public class AuditDbContext : DbContext
{
    public AuditDbContext(DbContextOptions<AuditDbContext> options) : base(options) { }

    public DbSet<FileAuditEvent> FileAuditEvents { get; set; }
    public DbSet<FileAuditEventScore> FileAuditEventScores { get; set; }
    public DbSet<DataSubject> DataSubjects { get; set; }
    public DbSet<MonitoredServer> MonitoredServers { get; set; }
    public DbSet<MonitoredShare> MonitoredShares { get; set; }
    public DbSet<DeadLetterEvent> DeadLetterEvents { get; set; }
    public DbSet<ReconciliationScanRecord> ReconciliationScanRecords { get; set; }
    public DbSet<AuditConfigCheckRecord> AuditConfigCheckRecords { get; set; }
    public DbSet<DataSubjectRequest> DataSubjectRequests { get; set; }
    public DbSet<RetentionPolicy> RetentionPolicies { get; set; }
    public DbSet<LedgerVerificationRecord> LedgerVerificationRecords { get; set; }
    public DbSet<MlModelMetadata> MlModelMetadata { get; set; }
    public DbSet<EventLogScrubRecord> EventLogScrubRecords { get; set; }

    protected override void OnModelCreating(ModelBuilder modelBuilder)
    {
        base.OnModelCreating(modelBuilder);

        // FileAuditEvents — Primärschlüssel, EventKey unique
        modelBuilder.Entity<FileAuditEvent>(builder =>
        {
            builder.HasIndex(e => e.EventKey).IsUnique();
            builder.HasIndex(e => e.Timestamp);
            builder.HasIndex(e => e.MonitoredShareId);
            builder.HasIndex(e => e.MonitoredServerId);
            builder.Property(e => e.FilePath).IsRequired().HasMaxLength(1000);
            builder.Property(e => e.Action).IsRequired().HasMaxLength(20);
            builder.Property(e => e.EventKey).IsRequired().HasMaxLength(128);
            builder.Property(e => e.MachineName).IsRequired().HasMaxLength(256);
        });

        // FileAuditEventScores — 1:1 mit FileAuditEvents
        modelBuilder.Entity<FileAuditEventScore>(builder =>
        {
            builder.HasKey(e => e.FileAuditEventId);
            builder.HasOne(e => e.FileAuditEvent)
                   .WithOne(e => e.Score)
                   .HasForeignKey<FileAuditEventScore>(e => e.FileAuditEventId);
        });

        // DataSubject — Index auf SubjectKey und Sid
        modelBuilder.Entity<DataSubject>(builder =>
        {
            builder.HasIndex(e => e.SubjectKey).IsUnique();
            builder.HasIndex(e => e.Sid).IsUnique().HasFilter("Sid IS NOT NULL");
        });

        // MonitoredServer — InstanceId unique
        modelBuilder.Entity<MonitoredServer>(builder =>
        {
            builder.HasIndex(e => e.InstanceId).IsUnique();
            builder.HasIndex(e => e.MachineName).IsUnique();
        });

        // MonitoredShares — unique pro Server
        modelBuilder.Entity<MonitoredShare>(builder =>
        {
            builder.HasIndex(e => new { e.MonitoredServerId, e.UncPath }).IsUnique();
            builder.Property(e => e.UncPath).IsRequired().HasMaxLength(500);
        });

        // DeadLetterEvents — Index auf Status
        modelBuilder.Entity<DeadLetterEvent>(builder =>
        {
            builder.HasIndex(e => e.Status);
        });

        // ReconciliationScanRecords
        modelBuilder.Entity<ReconciliationScanRecord>(builder =>
        {
            builder.HasIndex(e => new { e.MonitoredServerId, e.MonitoredShareId, e.StartedOn });
        });
    }
}
