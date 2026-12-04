using Microsoft.EntityFrameworkCore;
using Microsoft.EntityFrameworkCore.Metadata.Builders;
using SmbFileAuditMonitor.Shared.Models;

namespace SmbFileAuditMonitor.Shared.Data.Configurations;

/// <summary>
/// Fluent-Abbildung aller Tabellen aus <c>src/windows/sql/init-database.sql</c>, Spalte für Spalte.
/// Das DDL ist maßgeblich; der Drift-Test in den Integrationstests vergleicht dieses Modell mit <c>sys.columns</c>.
/// Die versteckten Ledger-Systemspalten von <c>FileAuditEvents</c> werden bewusst nicht abgebildet.
/// </summary>
internal static class LedgerModel
{
    private const string Utc3 = "datetime2(3)";
    private const string NMax = "nvarchar(max)";

    public static void Configure(ModelBuilder m)
    {
        DataSubjects(m.Entity<DataSubject>());
        MonitoredServers(m.Entity<MonitoredServer>());
        MonitoredShares(m.Entity<MonitoredShare>());
        FileAuditEvents(m.Entity<FileAuditEvent>());
        FileAuditEventScores(m.Entity<FileAuditEventScore>());
        DeadLetterEvents(m.Entity<DeadLetterEvent>());
        ReconciliationScanRecords(m.Entity<ReconciliationScanRecord>());
        AuditConfigCheckRecords(m.Entity<AuditConfigCheckRecord>());
        AppAuditLog(m.Entity<AppAuditLogEntry>());
        AppSettings(m.Entity<AppSetting>());
        JwtRevocations(m.Entity<JwtRevocationRecord>());
        DataSubjectRequests(m.Entity<DataSubjectRequest>());
        RetentionPolicies(m.Entity<RetentionPolicy>());
        EventLogScrubRecords(m.Entity<EventLogScrubRecord>());
        MlModelMetadata(m.Entity<MlModelMetadata>());
        LedgerVerificationRecords(m.Entity<LedgerVerificationRecord>());
    }

    private static void DataSubjects(EntityTypeBuilder<DataSubject> b)
    {
        b.ToTable("DataSubjects");
        b.HasKey(x => x.Id);
        b.Property(x => x.SubjectKey).HasMaxLength(256).IsRequired();
        b.Property(x => x.UserName).HasMaxLength(256);
        b.Property(x => x.DisplayName).HasMaxLength(256);
        b.Property(x => x.Sid).HasMaxLength(256);
        b.Property(x => x.FirstSeen).HasColumnType(Utc3);
        b.Property(x => x.LastSeen).HasColumnType(Utc3);
        b.Property(x => x.ErasureRequestedOn).HasColumnType(Utc3);
        b.Property(x => x.ErasedOn).HasColumnType(Utc3);
    }

    private static void MonitoredServers(EntityTypeBuilder<MonitoredServer> b)
    {
        b.ToTable("MonitoredServers");
        b.HasKey(x => x.Id);
        b.Property(x => x.MachineName).HasMaxLength(256).IsRequired();
        b.Property(x => x.DisplayName).HasMaxLength(256).IsRequired();
        b.Property(x => x.RegisteredOn).HasColumnType(Utc3);
        b.Property(x => x.LastHeartbeatOn).HasColumnType(Utc3);
        b.Property(x => x.WatcherVersion).HasMaxLength(50);
        b.Property(x => x.IpAddress).HasMaxLength(45);
        b.Property(x => x.LastScrubOn).HasColumnType(Utc3);
        b.Property(x => x.DbPrincipal).HasMaxLength(256);
        b.Property(x => x.ExpectedDbPrincipal).HasMaxLength(256);
    }

    private static void MonitoredShares(EntityTypeBuilder<MonitoredShare> b)
    {
        b.ToTable("MonitoredShares");
        b.HasKey(x => x.Id);
        b.Property(x => x.UncPath).HasMaxLength(256).IsRequired();
        b.Property(x => x.LocalPath).HasMaxLength(256);
        b.Property(x => x.DisplayName).HasMaxLength(256).IsRequired();
        b.Property(x => x.FileFilter).HasMaxLength(256);
        b.Property(x => x.ExcludePatterns).HasColumnType(NMax);
        b.Property(x => x.CreatedOn).HasColumnType(Utc3);
        b.Property(x => x.LastEventOn).HasColumnType(Utc3);
        b.HasOne(x => x.MonitoredServer).WithMany().HasForeignKey(x => x.MonitoredServerId);
    }

    private static void FileAuditEvents(EntityTypeBuilder<FileAuditEvent> b)
    {
        b.ToTable("FileAuditEvents");
        b.HasKey(x => x.Id);
        b.Property(x => x.FilePath).HasMaxLength(1000).IsRequired();
        b.Property(x => x.Action).HasMaxLength(50).IsRequired();
        b.Property(x => x.Timestamp).HasColumnType(Utc3);
        b.Property(x => x.IngestTime).HasColumnType(Utc3).HasDefaultValueSql("SYSUTCDATETIME()");
        b.Property(x => x.OldFilePath).HasMaxLength(1000);
        b.Property(x => x.MachineName).HasMaxLength(256).IsRequired();
        b.Property(x => x.AttributionState).HasMaxLength(50).IsRequired();
        b.Property(x => x.EventKey).HasMaxLength(256).IsRequired();
        b.Property(x => x.CorrelationAmbiguity).HasColumnType(NMax);
        b.Property(x => x.ClientIpAddress).HasMaxLength(45);
        b.HasOne(x => x.Subject).WithMany().HasForeignKey(x => x.SubjectId);
        b.HasOne(x => x.MonitoredShare).WithMany().HasForeignKey(x => x.MonitoredShareId);
        b.HasOne(x => x.MonitoredServer).WithMany().HasForeignKey(x => x.MonitoredServerId);
        b.HasOne(x => x.Score).WithOne(x => x.FileAuditEvent).HasForeignKey<FileAuditEventScore>(x => x.FileAuditEventId);
    }

    private static void FileAuditEventScores(EntityTypeBuilder<FileAuditEventScore> b)
    {
        b.ToTable("FileAuditEventScores");
        b.HasKey(x => x.FileAuditEventId);
        b.Property(x => x.FileAuditEventId).ValueGeneratedNever();
        b.Property(x => x.RiskLevel).HasMaxLength(50);
        b.Property(x => x.ScoredOn).HasColumnType(Utc3);
        b.Property(x => x.ModelVersion).HasMaxLength(100);
    }

    private static void DeadLetterEvents(EntityTypeBuilder<DeadLetterEvent> b)
    {
        b.ToTable("DeadLetterEvents");
        b.HasKey(x => x.Id);
        b.Property(x => x.CapturedOn).HasColumnType(Utc3);
        b.Property(x => x.RawPayloadJson).HasColumnType(NMax).IsRequired();
        b.Property(x => x.FailureReason).HasColumnType(NMax).IsRequired();
        b.Property(x => x.AttemptCount).HasDefaultValue(1);
        b.Property(x => x.Status).HasMaxLength(50).IsRequired().HasDefaultValue("Pending");
        b.Property(x => x.ResolvedOn).HasColumnType(Utc3);
        b.Property(x => x.WriterPrincipal).HasMaxLength(256);
        b.HasOne<MonitoredServer>().WithMany().HasForeignKey(x => x.MonitoredServerId);
    }

    private static void ReconciliationScanRecords(EntityTypeBuilder<ReconciliationScanRecord> b)
    {
        b.ToTable("ReconciliationScanRecords");
        b.HasKey(x => x.Id);
        b.Property(x => x.StartedOn).HasColumnType(Utc3);
        b.Property(x => x.CompletedOn).HasColumnType(Utc3);
        b.Property(x => x.ScanType).HasMaxLength(50).IsRequired();
        b.Property(x => x.Status).HasMaxLength(50).IsRequired();
        b.Property(x => x.Error).HasColumnType(NMax);
        b.HasOne<MonitoredServer>().WithMany().HasForeignKey(x => x.MonitoredServerId);
        b.HasOne<MonitoredShare>().WithMany().HasForeignKey(x => x.MonitoredShareId);
    }

    private static void AuditConfigCheckRecords(EntityTypeBuilder<AuditConfigCheckRecord> b)
    {
        b.ToTable("AuditConfigCheckRecords");
        b.HasKey(x => x.Id);
        b.Property(x => x.CheckedOn).HasColumnType(Utc3);
        b.Property(x => x.Detail).HasColumnType(NMax);
        b.HasOne<MonitoredShare>().WithMany().HasForeignKey(x => x.MonitoredShareId);
    }

    private static void AppAuditLog(EntityTypeBuilder<AppAuditLogEntry> b)
    {
        b.ToTable("AppAuditLog");
        b.HasKey(x => x.Id);
        b.Property(x => x.ActorName).HasMaxLength(256).IsRequired();
        b.Property(x => x.Action).HasMaxLength(256).IsRequired();
        b.Property(x => x.ResourceType).HasMaxLength(50);
        b.Property(x => x.ResourceId).HasMaxLength(256);
        b.Property(x => x.Detail).HasColumnType(NMax);
        b.Property(x => x.ActedOn).HasColumnType(Utc3).HasDefaultValueSql("SYSUTCDATETIME()");
        b.Property(x => x.SourceIpAddress).HasMaxLength(45);
        b.Property(x => x.Result).HasMaxLength(50).IsRequired();
        b.Property(x => x.ErrorReason).HasColumnType(NMax);
    }

    private static void AppSettings(EntityTypeBuilder<AppSetting> b)
    {
        b.ToTable("AppSettings");
        b.HasKey(x => x.SettingKey);
        b.Property(x => x.SettingKey).HasMaxLength(128);
        b.Property(x => x.SettingValue).HasMaxLength(400).IsRequired();
        b.Property(x => x.ChangedBy).HasMaxLength(256).IsRequired();
        b.Property(x => x.ChangedOn).HasColumnType(Utc3).HasDefaultValueSql("SYSUTCDATETIME()");
    }

    private static void JwtRevocations(EntityTypeBuilder<JwtRevocationRecord> b)
    {
        b.ToTable("JwtRevocations");
        b.HasKey(x => new { x.RevocationKind, x.RevocationKey });
        b.Property(x => x.RevocationKind).HasMaxLength(10);
        b.Property(x => x.RevocationKey).HasMaxLength(256);
        b.Property(x => x.RevokedOn).HasColumnType(Utc3);
        b.Property(x => x.ExpiresOn).HasColumnType(Utc3);
    }

    private static void DataSubjectRequests(EntityTypeBuilder<DataSubjectRequest> b)
    {
        b.ToTable("DataSubjectRequests");
        b.HasKey(x => x.Id);
        b.Property(x => x.RequestType).HasMaxLength(50).IsRequired();
        b.Property(x => x.RequestedFor).HasMaxLength(256).IsRequired();
        b.Property(x => x.RequestedByAdmin).HasMaxLength(256).IsRequired();
        b.Property(x => x.RequestedOn).HasColumnType(Utc3);
        b.Property(x => x.Status).HasMaxLength(50).IsRequired().HasDefaultValue("Open");
        b.Property(x => x.RejectionReason).HasColumnType(NMax);
        b.Property(x => x.FulfilledOn).HasColumnType(Utc3);
        b.Property(x => x.ArtifactPath).HasColumnType(NMax);
        b.Property(x => x.DueOn).HasColumnType(Utc3);
        b.HasOne(x => x.Subject).WithMany().HasForeignKey(x => x.SubjectId);
    }

    private static void RetentionPolicies(EntityTypeBuilder<RetentionPolicy> b)
    {
        b.ToTable("RetentionPolicies");
        b.HasKey(x => x.Id);
        b.Property(x => x.Name).HasMaxLength(256).IsRequired();
        b.Property(x => x.LegalBasis).HasColumnType(NMax);
        b.Property(x => x.UpdatedOn).HasColumnType(Utc3).HasDefaultValueSql("SYSUTCDATETIME()");
        b.Property(x => x.UpdatedByAdmin).HasMaxLength(256).IsRequired();
    }

    private static void EventLogScrubRecords(EntityTypeBuilder<EventLogScrubRecord> b)
    {
        b.ToTable("EventLogScrubRecords");
        b.HasKey(x => x.Id);
        b.Property(x => x.ScrubTimestamp).HasColumnType(Utc3);
        b.Property(x => x.TriggerType).HasMaxLength(50).IsRequired();
        b.Property(x => x.Outcome).HasMaxLength(30).IsRequired();
        b.Property(x => x.RiskFromRecordId);
        b.Property(x => x.RiskToRecordId);
        b.HasOne<MonitoredServer>().WithMany().HasForeignKey(x => x.MonitoredServerId);
    }

    private static void MlModelMetadata(EntityTypeBuilder<MlModelMetadata> b)
    {
        b.ToTable("MlModelMetadata");
        b.HasKey(x => x.Id);
        b.Property(x => x.ModelName).HasMaxLength(256).IsRequired();
        b.Property(x => x.TrainedOn).HasColumnType(Utc3);
        b.Property(x => x.ModelFilePath).HasColumnType(NMax).IsRequired();
        b.Property(x => x.ModelSha256).HasColumnType("char(64)");
        b.Property(x => x.MetaSha256).HasColumnType("char(64)");
    }

    private static void LedgerVerificationRecords(EntityTypeBuilder<LedgerVerificationRecord> b)
    {
        b.ToTable("LedgerVerificationRecords");
        b.HasKey(x => x.Id);
        b.Property(x => x.VerifiedOn).HasColumnType(Utc3);
        b.Property(x => x.TriggerType).HasMaxLength(50).IsRequired();
        b.Property(x => x.DigestSource).HasColumnType(NMax);
        b.Property(x => x.FailureDetail).HasColumnType(NMax);
    }
}
