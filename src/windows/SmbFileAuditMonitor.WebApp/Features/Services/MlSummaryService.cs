using Microsoft.EntityFrameworkCore;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.WebApp.Dtos;

namespace SmbFileAuditMonitor.WebApp.Services;

/// <summary>ML-Zusammenfassung aus Datenbankabfragen berechnet.</summary>
public sealed class MlSummaryService(AuditDbContext context) : IMlSummaryService
{
    public async Task<MlSummaryDto> GetSummaryAsync()
    {
        var now = DateTime.UtcNow;
        var today = now.Date;
        var weekAgo = today.AddDays(-7);
        var yesterday = today.AddDays(-1);

        var events = context.FileAuditEvents
            .Include(e => e.Score)
            .Include(e => e.DataSubject)
            .AsNoTracking();

        var todayEvents = events.Where(e => e.Timestamp >= today);
        var weekEvents = events.Where(e => e.Timestamp >= weekAgo);
        var yesterdayEvents = events.Where(e => e.Timestamp >= yesterday && e.Timestamp < today);

        // Zähler
        var counters = new OverviewCounters
        {
            TotalEventsToday = await todayEvents.CountAsync().ConfigureAwait(false),
            TotalEventsThisWeek = await weekEvents.CountAsync().ConfigureAwait(false),
            SuspiciousToday = await todayEvents.CountAsync(e => e.Score!.IsSuspicious == true).ConfigureAwait(false),
            CriticalToday = await todayEvents.CountAsync(e => e.Score!.RiskLevel == "Critical").ConfigureAwait(false),
            HighRiskToday = await todayEvents.CountAsync(e => e.Score!.RiskLevel == "High").ConfigureAwait(false),
            UniqueUsersToday = await todayEvents.Select(e => e.SubjectId).DistinctAsync().CountAsync().ConfigureAwait(false),
            ActiveShareCount = (await context.MonitoredShares.CountAsync(s => s.IsEnabled).ConfigureAwait(false)),
            AverageAnomalyScore = await todayEvents.Where(e => e.Score!.AnomalyScore.HasValue)
                .AverageAsync(e => e.Score!.AnomalyScore!).ConfigureAwait(false),
            EventsScrubbed24H = await context.EventLogScrubRecords
                .Where(s => s.ScrubTimestamp >= today.AddDays(-1))
                .SumAsync(s => s.EventsScrubbed).ConfigureAwait(false)
        };

        // %-Änderung gegenüber gestern
        var yesterdayCount = (double)(await yesterdayEvents.CountAsync().ConfigureAwait(false));
        counters.PercentChangeFromYesterday = counters.TotalEventsToday > 0 && yesterdayCount > 0
            ? ((counters.TotalEventsToday - yesterdayCount) / yesterdayCount) * 100.0
            : 0.0;

        // Risikoverteilung
        var allScores = await events.Where(e => e.Score!.RiskLevel != null).ToListAsync().ConfigureAwait(false);
        var totalScored = allScores.Count;
        var riskDistribution = allScores
            .GroupBy(e => e.Score!.RiskLevel!)
            .Select(g => new RiskDistributionDto
            {
                RiskLevel = g.Key,
                Count = g.Count(),
                Percentage = totalScored > 0 ? (g.Count() * 100.0 / totalScored) : 0.0
            })
            .ToList();

        // Actionsaufschlüsselung
        var actionBreakdown = await todayEvents
            .GroupBy(e => e.Action)
            .Select(g => new ActionBreakdownDto
            {
                Action = g.Key,
                Count = g.Count(),
                SuspiciousCount = g.Count(e => e.Score!.IsSuspicious == true)
            })
            .ToListAsync().ConfigureAwait(false);

        // Gefährlichste Benutzer
        var topRiskyUsers = await context.FileAuditEvents
            .Include(e => e.Score)
            .Include(e => e.DataSubject)
            .Where(e => e.Score!.IsSuspicious == true && e.Timestamp >= today)
            .GroupBy(e => e.SubjectId)
            .Select(g => new
            {
                SubjectId = g.Key,
                SuspiciousCount = g.Count(),
                TotalCount = context.FileAuditEvents.Count(e => e.SubjectId == g.Key),
                AvgScore = g.Average(e => e.Score!.AnomalyScore ?? 0.0),
                LastActivity = g.Max(e => e.Timestamp)
            })
            .OrderByDescending(x => x.SuspiciousCount)
            .Take(10)
            .ToListAsync().ConfigureAwait(false);

        var riskyUsers = topRiskyUsers.Select(x =>
        {
            var subject = context.DataSubjects.Find(x.SubjectId);
            return new UserRiskProfileDto
            {
                UserName = subject?.UserName ?? "UNKNOWN",
                TotalEvents = x.TotalCount,
                SuspiciousEvents = x.SuspiciousCount,
                AverageAnomalyScore = x.AvgScore,
                DeviationFromBaseline = x.TotalCount > 0 ? (x.SuspiciousCount * 100.0 / x.TotalCount) : 0.0,
                HighestRiskLevel = "High",
                LastActivity = x.LastActivity,
                UnusualShares = []
            };
        }).ToList();

        // Modellgesundheit
        var activeModels = await context.MlModelMetadata
            .Where(m => m.IsActive)
            .ToListAsync().ConfigureAwait(false);

        var modelHealth = new ModelHealthDto
        {
            AnomalyModelStatus = activeModels.FirstOrDefault(m => m.ModelName == "AnomalyDetection") is { IsActive: true } a
                ? "Active" : "NoModel",
            AnomalyModelTrainedOn = activeModels.FirstOrDefault(m => m.ModelName == "AnomalyDetection")?.TrainedOn,
            AnomalyModelAccuracy = activeModels.FirstOrDefault(m => m.ModelName == "AnomalyDetection")?.Accuracy,
            AnomalyModelTrainingEvents = activeModels.FirstOrDefault(m => m.ModelName == "AnomalyDetection")?.TrainingEventCount,
            RiskModelStatus = activeModels.FirstOrDefault(m => m.ModelName == "RiskClassification") is { IsActive: true } r
                ? "Active" : "NoModel",
            RiskModelTrainedOn = activeModels.FirstOrDefault(m => m.ModelName == "RiskClassification")?.TrainedOn,
            RiskModelAccuracy = activeModels.FirstOrDefault(m => m.ModelName == "RiskClassification")?.Accuracy,
            RiskModelTrainingEvents = activeModels.FirstOrDefault(m => m.ModelName == "RiskClassification")?.TrainingEventCount
        };

        return new MlSummaryDto
        {
            Counters = counters,
            RiskDistribution = riskDistribution,
            ActionBreakdown = actionBreakdown,
            TopRiskyUsers = riskyUsers,
            ModelHealth = modelHealth
        };
    }

    public async Task<MlInsightDto> GetInsightAsync()
    {
        var today = DateTime.UtcNow.Date;

        return new MlInsightDto
        {
            SuspiciousEventsToday = await context.FileAuditEvents
                .CountAsync(e => e.Score!.IsSuspicious == true && e.Timestamp >= today).ConfigureAwait(false),
            HighRiskEventsToday = await context.FileAuditEvents
                .CountAsync(e => e.Score!.RiskLevel == "High" && e.Timestamp >= today).ConfigureAwait(false),
            TopAnomalousUsers = (await context.FileAuditEvents
                .Include(e => e.DataSubject)
                .Where(e => e.Score!.AnomalyScore > 0.75 && e.Timestamp >= today)
                .Select(e => e.DataSubject!.UserName!)
                .DistinctAsync().ConfigureAwait(false)).Take(5).ToList(),
            TopAnomalousFiles = (await context.FileAuditEvents
                .Where(e => e.Score!.AnomalyScore > 0.75 && e.Timestamp >= today)
                .Select(e => e.FilePath)
                .DistinctAsync().ConfigureAwait(false)).Take(5).ToList(),
            ActiveModelVersion = await context.MlModelMetadata
                .Where(m => m.IsActive)
                .Select(m => m.ModelName)
                .FirstOrDefaultAsync().ConfigureAwait(false)
        };
    }
}
