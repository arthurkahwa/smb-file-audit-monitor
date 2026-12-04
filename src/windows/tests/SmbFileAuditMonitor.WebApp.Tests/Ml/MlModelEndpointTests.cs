using System.Net;
using System.Text.Json;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Ml;

namespace SmbFileAuditMonitor.WebApp.Tests.Ml;

/// <summary>Modellstatus, manuelles Neutraining und Anomalie-Zeitreihe (Issue #70, API für Web und iPad).</summary>
public sealed class MlModelEndpointTests
{
    [Fact]
    public async Task ModelHealth_liefert_Modus_Version_und_Schwellwert()
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        app.Services.GetRequiredService<MlRuntimeState>().Update(s => s with { ScoringMode = "Model", ActiveModelVersion = "kmeans-v1-x", UnscoredBacklog = 3 });
        using var client = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/model-health", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var root = json.RootElement;
        Assert.Equal("Model", root.GetProperty("scoringMode").GetString());
        Assert.Equal("kmeans-v1-x", root.GetProperty("activeModelVersion").GetString());
        Assert.Equal(0.75, root.GetProperty("anomalyScoreThreshold").GetDouble());
        Assert.Equal(10000, root.GetProperty("minTrainingEvents").GetInt32());
        Assert.Equal(3, root.GetProperty("unscoredBacklog").GetInt64());
        Assert.True(root.TryGetProperty("nextRetrainOn", out _));
        Assert.True(root.TryGetProperty("retrainPending", out _));
    }

    [Fact]
    public async Task Retrain_nur_fuer_Admins()
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        using var auditor = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var response = await auditor.PostAsync(new Uri("/api/ml/retrain", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.False(app.Services.GetRequiredService<MlRuntimeState>().Snapshot().RetrainPending);
    }

    [Fact]
    public async Task Retrain_durch_Admin_wird_angenommen_und_einmal_vorgemerkt()
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        using var admin = await MlDashboardTests.MlTestApp.ClientAsync(app, "anna");

        using var first = await admin.PostAsync(new Uri("/api/ml/retrain", UriKind.Relative), null);
        using var second = await admin.PostAsync(new Uri("/api/ml/retrain", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Accepted, first.StatusCode);
        Assert.Equal(HttpStatusCode.Accepted, second.StatusCode);
        Assert.Contains("\"alreadyPending\":true", await second.Content.ReadAsStringAsync(), StringComparison.Ordinal);
        Assert.True(app.Services.GetRequiredService<MlRuntimeState>().Snapshot().RetrainPending);
        // Admin-Aktion steht im Anwendungs-Audit-Log (Spec 8.5)
        var audit = (Privacy.RecordingAuditLog)app.Services.GetRequiredService<Shared.Privacy.IAppAuditLog>();
        Assert.Equal(2, audit.Entries.Count(e => e.Action == "MlRetrainRequested" && e.ResourceType == "MlModel"));
    }

    [Fact]
    public async Task AnomalyTimeline_liefert_Durchschnitt_und_Maximum_je_Stunde()
    {
        var db = new MlDashboardTests.FakeDb();
        db.AddEvent(1, "Delete", 42, risk: "Critical", score: 0.95, suspicious: true);
        db.AddEvent(2, "Update", 43, risk: "Low", score: 0.15, suspicious: false);
        await using var app = MlDashboardTests.MlTestApp.Create(db);
        using var client = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/anomaly-timeline?hours=24", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        using var json = JsonDocument.Parse(await response.Content.ReadAsStringAsync());
        var points = json.RootElement.EnumerateArray().ToList();
        Assert.Equal(2, points.Count);
        Assert.All(points, p =>
        {
            Assert.True(p.TryGetProperty("hour", out _));
            Assert.True(p.TryGetProperty("avgScore", out _));
            Assert.True(p.TryGetProperty("maxScore", out _));
            Assert.True(p.TryGetProperty("scored", out _));
        });
        Assert.Contains(points, p => p.GetProperty("maxScore").GetDouble() == 0.95);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(169)]
    public async Task AnomalyTimeline_prueft_hours(int hours)
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        using var client = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri($"/api/ml/anomaly-timeline?hours={hours}", UriKind.Relative));

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    [Fact]
    public async Task Dashboard_bindet_Chartjs_in_fester_Version_ueber_cdnjs_ein()
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        using var client = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        var html = await client.GetStringAsync(new Uri("/", UriKind.Relative));

        // Schwebende CDN-Versionen (z. B. chart.js@4) ändern den Inhalt und brechen die SRI-Prüfung (E2E-Befund)
        Assert.Contains("https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js", html, StringComparison.Ordinal);
        Assert.DoesNotContain("chart.js@4/", html, StringComparison.Ordinal);
    }

    [Fact]
    public async Task ML_Seite_wird_ausgeliefert_und_bindet_Chartjs_ueber_cdnjs_ein()
    {
        await using var app = MlDashboardTests.MlTestApp.Create();
        using var client = await MlDashboardTests.MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/ML", UriKind.Relative));
        var html = await response.Content.ReadAsStringAsync();

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Contains("https://cdnjs.cloudflare.com/ajax/libs/Chart.js/4.4.1/chart.umd.min.js", html, StringComparison.Ordinal);
        Assert.Contains("integrity=\"sha384-", html, StringComparison.Ordinal);
        Assert.Contains("/js/ml.js", html, StringComparison.Ordinal);
        Assert.Contains("id=\"anomalyChart\"", html, StringComparison.Ordinal);
        Assert.Contains("id=\"modelHealth\"", html, StringComparison.Ordinal);
    }
}
