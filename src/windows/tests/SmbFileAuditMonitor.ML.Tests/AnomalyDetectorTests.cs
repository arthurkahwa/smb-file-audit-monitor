using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.ML.Tests;

public sealed class AnomalyDetectorTests
{
    private static PendingAuditEvent Event(string path, string action, int hour) => new(
        EventKey: "k", MachineName: "fs01", MonitoredServerId: 1, MonitoredShareId: 1, FilePath: path,
        PathTruncated: false, OldFilePath: null, Action: action, SubjectKey: "subject-1",
        Timestamp: new DateTime(2026, 1, 5, hour, 0, 0, DateTimeKind.Utc), AttributionState: "Attributed",
        CorrelationConfidence: 1.0, CorrelationAmbiguity: null, ClientIpAddress: null);

    [Fact]
    public async Task Hochrisiko_Ereignis_eines_unbekannten_Benutzers_wird_nicht_vom_niedrigen_Heuristik_Score_verdeckt()
    {
        var detector = new AnomalyDetector(new MlSettings { AnomalyScoreThreshold = 0.6 });

        var result = await detector.ScoreEventAsync(Event(@"\\fs01\hr\archiv.pst", "Delete", hour: 3));

        Assert.True(result.IsAnomalous);
        Assert.True(result.Score >= 0.6);
    }

    [Fact]
    public async Task Unauffaelliges_Ereignis_bleibt_unter_dem_Schwellenwert()
    {
        var detector = new AnomalyDetector(new MlSettings { AnomalyScoreThreshold = 0.6 });

        var result = await detector.ScoreEventAsync(Event(@"\\fs01\projekte\plan.dwg", "Update", hour: 10));

        Assert.False(result.IsAnomalous);
    }
}
