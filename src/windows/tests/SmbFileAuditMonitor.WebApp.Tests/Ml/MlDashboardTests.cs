using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Models;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Ml;
using SmbFileAuditMonitor.WebApp.Tests.Events;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Ml;

/// <summary>Unit- und Integrationstests für ML-Dashboard-Endpunkte (Issue #33).</summary>
public sealed class MlDashboardTests
{
    [Fact]
    public void MlDtos_Enthalten_nur_den_aufgeloesten_Namen_keine_SID()
    {
        var types = new[] { typeof(MlSummary), typeof(ServerSnapshot), typeof(TrendPoint), typeof(RiskyFile), typeof(TopUser) };
        foreach (var t in types)
        {
            var names = t.GetProperties().Select(p => p.Name).ToArray();
            Assert.DoesNotContain(names, n => n.Contains("UserName", StringComparison.OrdinalIgnoreCase)
                || n.Contains("DisplayName", StringComparison.OrdinalIgnoreCase)
                || n.Contains("Sid", StringComparison.OrdinalIgnoreCase));
        }
    }

    [Fact]
    public void MlSummary_Hat_alle_gewuenschten_Felder()
    {
        var props = typeof(MlSummary).GetProperties().Select(p => p.Name).ToArray();
        Assert.Contains(props, n => n == "TodayCount");
        Assert.Contains(props, n => n == "SuspiciousCount");
        Assert.Contains(props, n => n == "HighRiskCount");
        Assert.Contains(props, n => n == "ServersOnline");
        Assert.Contains(props, n => n == "ByAction");
        Assert.Contains(props, n => n == "ByRisk");
        Assert.Contains(props, n => n == "ByServer");
    }

    [Fact]
    public void TrendPoint_Hat_Hour_Total_Suspicious_HighRisk()
    {
        var props = typeof(TrendPoint).GetProperties().Select(p => p.Name).ToArray();
        Assert.Contains(props, n => n == "Hour");
        Assert.Contains(props, n => n == "Total");
        Assert.Contains(props, n => n == "Suspicious");
        Assert.Contains(props, n => n == "HighRisk");
    }

    [Fact]
    public void RiskyFile_Hat_FilePath_SubjectId_Score_RiskLevel()
    {
        var props = typeof(RiskyFile).GetProperties().Select(p => p.Name).ToArray();
        Assert.Contains(props, n => n == "FilePath");
        Assert.Contains(props, n => n == "SubjectId");
        Assert.Contains(props, n => n == "Score");
        Assert.Contains(props, n => n == "RiskLevel");
    }

    [Fact]
    public void TopUser_Hat_SubjectId_Count_AvgScore()
    {
        var props = typeof(TopUser).GetProperties().Select(p => p.Name).ToArray();
        Assert.Contains(props, n => n == "SubjectId");
        Assert.Contains(props, n => n == "Count");
        Assert.Contains(props, n => n == "AvgScore");
    }

    /// <summary>Trends: hours=0 wird abgelehnt.</summary>
    [Fact]
    public async Task Trends_hours_0_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=0", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Trends: hours=-1 wird abgelehnt.</summary>
    [Fact]
    public async Task Trends_hours_negativ_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=-5", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Trends: hours=169 (>168) wird abgelehnt.</summary>
    [Fact]
    public async Task Trends_hours_169_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=169", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Trends: hours=1 ist gültig.</summary>
    [Fact]
    public async Task Trends_hours_1_ist_gueltig()
    {
        var db = new FakeDb();
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=1", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>Trends: hours=168 (7 Tage) ist gültig.</summary>
    [Fact]
    public async Task Trends_hours_168_ist_gueltig()
    {
        var db = new FakeDb();
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=168", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>Top-risky: limit=0 wird abgelehnt.</summary>
    [Fact]
    public async Task TopRisky_limit_0_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-risky?limit=0", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Top-risky: limit=101 wird abgelehnt.</summary>
    [Fact]
    public async Task TopRisky_limit_101_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-risky?limit=101", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Top-risky: limit=1 ist gültig.</summary>
    [Fact]
    public async Task TopRisky_limit_1_ist_gueltig()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-risky?limit=1", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>Top-users: limit=0 wird abgelehnt.</summary>
    [Fact]
    public async Task TopUsers_limit_0_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-users?limit=0", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Top-users: limit=100 ist gültig.</summary>
    [Fact]
    public async Task TopUsers_limit_100_ist_gueltig()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-users?limit=100", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
    }

    /// <summary>Zu viel Limit für top-users wird abgelehnt.</summary>
    [Fact]
    public async Task TopUsers_limit_101_liefert_400()
    {
        await using var app = MlTestApp.Create();
        using var client = await MlTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(new Uri("/api/ml/top-users?limit=101", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.BadRequest, response.StatusCode);
    }

    /// <summary>Summary-Endpunkt antwortet 401 ohne Anmeldung.</summary>
    [Fact]
    public async Task Summary_ohne_Anmeldung_401()
    {
        await using var app = MlTestApp.Create();
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/ml/summary", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, response.StatusCode);
    }

    /// <summary>Summary-Endpunkt antwortet 403 ohne Audit-Rolle.</summary>
    [Fact]
    public async Task Summary_ohne_Rolle_403()
    {
        await using var app = MlTestApp.Create();
        var tokens = app.Services.GetRequiredService<ITokenService>();
        var issued = tokens.Issue("guest", "Gast User", ["Domain Users"]);
        using var client = Support.TestApp.WithBearer(app, issued.Token);

        using var response = await client.GetAsync(new Uri("/api/ml/summary", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.Forbidden, response.StatusCode);
    }

    /// <summary>Summary liefert Daten mit FakeDb.</summary>
    [Fact]
    public async Task Summary_liefert_Daten()
    {
        var db = new FakeDb();
        db.AddServer(1, "FS01");
        db.AddEvent(1, "Create", 42, risk: "High", score: 0.95, suspicious: true);
        db.AddEvent(2, "Update", 43, risk: "Low", score: 0.1, suspicious: false);
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "anna");

        using var response = await client.GetAsync(new Uri("/api/ml/summary", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("todayCount", json, StringComparison.Ordinal);
        Assert.Contains("suspiciousCount", json, StringComparison.Ordinal);
        Assert.Contains("highRiskCount", json, StringComparison.Ordinal);
        Assert.Contains("serversOnline", json, StringComparison.Ordinal);
        Assert.Contains("byAction", json, StringComparison.Ordinal);
        Assert.Contains("byRisk", json, StringComparison.Ordinal);
        Assert.Contains("byServer", json, StringComparison.Ordinal);
    }

    /// <summary>Trends liefert Daten mit FakeDb.</summary>
    [Fact]
    public async Task Trends_liefert_Daten()
    {
        var db = new FakeDb();
        db.AddEvent(1, "Create", 42, risk: "High", score: 0.95, suspicious: true);
        db.AddEvent(2, "Update", 43, risk: "Medium", score: 0.6, suspicious: true);
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "anna");

        using var response = await client.GetAsync(new Uri("/api/ml/trends?hours=24", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("hour", json, StringComparison.Ordinal);
        Assert.Contains("total", json, StringComparison.Ordinal);
    }

    /// <summary>Top-risky liefert Daten mit FakeDb.</summary>
    [Fact]
    public async Task TopRisky_liefert_Daten()
    {
        var db = new FakeDb();
        db.AddEvent(1, "Create", 42, risk: "Critical", score: 0.99, suspicious: true);
        db.AddEvent(2, "Delete", 43, risk: "High", score: 0.85, suspicious: true);
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "anna");

        using var response = await client.GetAsync(new Uri("/api/ml/top-risky?limit=10", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("filePath", json, StringComparison.Ordinal);
        Assert.Contains("subjectId", json, StringComparison.Ordinal);
        Assert.Contains("score", json, StringComparison.Ordinal);
        Assert.DoesNotContain("userName", json, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Top-users liefert Daten mit FakeDb.</summary>
    [Fact]
    public async Task TopUsers_liefert_Daten()
    {
        var db = new FakeDb();
        db.AddEvent(1, "Create", 42, risk: "High", score: 0.9, suspicious: true);
        db.AddEvent(2, "Update", 42, risk: "Medium", score: 0.7, suspicious: true);
        db.AddEvent(3, "Delete", 43, risk: "Low", score: 0.3, suspicious: false);
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "anna");

        using var response = await client.GetAsync(new Uri("/api/ml/top-users?limit=10", UriKind.Relative));

        Assert.Equal(System.Net.HttpStatusCode.OK, response.StatusCode);
        var json = await response.Content.ReadAsStringAsync();
        Assert.Contains("subjectId", json, StringComparison.Ordinal);
        Assert.Contains("count", json, StringComparison.Ordinal);
        Assert.Contains("avgScore", json, StringComparison.Ordinal);
        Assert.DoesNotContain("userName", json, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>Antwort enthält no-store Header.</summary>
    [Fact]
    public async Task Response_Enthaelt_NoStore_Header()
    {
        var db = new FakeDb();
        await using var app = MlTestApp.Create(db);
        using var client = await MlTestApp.ClientAsync(app, "anna");

        var paths = new[] { "/api/ml/summary", "/api/ml/trends?hours=1", "/api/ml/top-risky?limit=1", "/api/ml/top-users?limit=1" };
        foreach (var path in paths)
        {
            using var response = await client.GetAsync(new Uri(path, UriKind.Relative));
            Assert.Equal("no-store", response.Headers.CacheControl?.ToString());
        }
    }

    /* ---------- Fake-Implementierung von <see cref="IMlDashboardQuery"/> ---------- */
    internal sealed class FakeDb : IMlDashboardQuery
    {
        private readonly List<FileAuditEvent> _events = [];
        private readonly List<MonitoredServer> _servers = [];

        public void AddServer(int id, string displayName) => _servers.Add(new MonitoredServer
        {
            Id = id, DisplayName = displayName, IsEnabled = true, LastHeartbeatOn = DateTime.UtcNow
        });

        public void AddEvent(long id, string action, long subjectId, string? risk = null, double? score = null, bool? suspicious = null)
        {
            var evt = new FileAuditEvent
            {
                Id = id,
                FilePath = $@"\\FS01\Share\datei{id}.xlsx",
                Action = action,
                SubjectId = subjectId,
                Timestamp = DateTime.UtcNow.AddHours(-id),
                IngestTime = DateTime.UtcNow.AddHours(-id),
                MonitoredServerId = 1,
                MonitoredShareId = 1,
                Score = risk != null ? new FileAuditEventScore
                {
                    AnomalyScore = score,
                    RiskLevel = risk,
                    IsSuspicious = suspicious,
                    ScoredOn = DateTime.UtcNow
                } : null
            };
            _events.Add(evt);
        }

        /// <inheritdoc />
        public async Task<MlSummary> GetSummaryAsync(CancellationToken cancellationToken)
        {
            var now = DateTime.UtcNow;
            var todayStart = new DateTime(now.Year, now.Month, now.Day, 0, 0, 0, DateTimeKind.Utc);

            var events = _events.AsQueryable();
            var servers = _servers.AsQueryable();

            var todayCount = (long)events.Count(e => e.IngestTime >= todayStart);
            var suspiciousCount = (long)events.Count(e => e.Score != null && e.Score.IsSuspicious == true);
            var highRiskCount = (long)events.Count(e => e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical"));
            var serversOnline = (long)servers.Count();

            var byAction = events
                .GroupBy(e => e.Action)
                .ToDictionary(g => g.Key, g => (long)g.Count());

            var byRisk = events
                .Where(e => e.Score != null)
                .Select(e => e.Score!.RiskLevel ?? "Low")
                .GroupBy(r => r)
                .ToDictionary(g => g.Key, g => (long)g.Count());

            var byServer = servers.Select(s => new ServerSnapshot(
                s.Id, s.DisplayName,
                (long)events.Count(e => e.MonitoredServerId == s.Id),
                (long)events.Count(e => e.MonitoredServerId == s.Id && e.Score != null && e.Score.IsSuspicious == true)
            )).ToList();

            return new MlSummary(todayCount, suspiciousCount, highRiskCount, (int)serversOnline, byAction, byRisk, byServer);
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<TrendPoint>> GetTrendsAsync(int hours, CancellationToken cancellationToken)
        {
            var now = DateTime.UtcNow;
            var from = now.AddHours(-hours);

            var points = _events
                .Where(e => e.IngestTime >= from)
                .GroupBy(e => new DateTimeOffset(new DateTime(e.IngestTime.Year, e.IngestTime.Month, e.IngestTime.Day,
                    e.IngestTime.Hour, e.IngestTime.Minute, 0, DateTimeKind.Utc)))
                .OrderBy(g => g.Key)
                .Select(g => new TrendPoint(
                    g.Key,
                    (long)g.Count(),
                    (long)g.Count(e => e.Score != null && e.Score.IsSuspicious == true),
                    (long)g.Count(e => e.Score != null && (e.Score.RiskLevel == "High" || e.Score.RiskLevel == "Critical"))
                )).ToList();

            return points;
        }

        /// <inheritdoc />
        public Task<IReadOnlyList<AnomalyPoint>> GetAnomalyTimelineAsync(int hours, CancellationToken cancellationToken)
        {
            var from = DateTime.UtcNow.AddHours(-hours);
            IReadOnlyList<AnomalyPoint> points = [.. _events
                .Where(e => e.Timestamp >= from && e.Score?.AnomalyScore != null)
                .GroupBy(e => new DateTimeOffset(new DateTime(e.Timestamp.Year, e.Timestamp.Month, e.Timestamp.Day, e.Timestamp.Hour, 0, 0, DateTimeKind.Utc)))
                .OrderBy(g => g.Key)
                .Select(g => new AnomalyPoint(g.Key, g.Average(e => e.Score!.AnomalyScore!.Value), g.Max(e => e.Score!.AnomalyScore!.Value), g.LongCount()))];
            return Task.FromResult(points);
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<RiskyFile>> GetTopRiskyAsync(int limit, CancellationToken cancellationToken)
        {
            var risky = _events
                .Where(e => e.Score != null && (e.Score!.AnomalyScore ?? 0.0) > 0.0)
                .Select(e => new RiskyFile(
                    e.FilePath, e.SubjectId, e.Score!.AnomalyScore!.Value, e.Score.RiskLevel ?? "Low"))
                .OrderByDescending(a => a.Score)
                .Take(limit).ToList();

            return risky;
        }

        /// <inheritdoc />
        public async Task<IReadOnlyList<TopUser>> GetTopUsersAsync(int limit, CancellationToken cancellationToken)
        {
            var users = _events
                .Where(e => e.Score != null && e.Score.IsSuspicious == true)
                .GroupBy(e => e.SubjectId)
                .Select(g => new
                {
                    g.Key,
                    Count = (long)g.Count(),
                    AvgScore = g.Average(e => e.Score!.AnomalyScore!.Value)
                })
                .OrderByDescending(u => u.AvgScore)
                .ThenByDescending(u => u.Count)
                .Take(limit)
                .Select(u => new TopUser(u.Key, u.Count, u.AvgScore)).ToList();

            return users;
        }
    }

    /* ---------- Test-Anwendung ---------- */
    internal static class MlTestApp
    {
        public static WebApplicationFactory<Program> Create(FakeDb? db = null)
        {
            var fakeDb = db ?? new FakeDb();
            return TestApp.Create(Directory(), settings: new Dictionary<string, string?>
            {
                { "ConnectionStrings:FileAudit", "Server=dummy" }
            }).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
            {
                s.RemoveAll<IMlDashboardQuery>();
                s.AddScoped<IMlDashboardQuery>(sp => fakeDb);
            }));
        }

        public static FakeLdapAuthenticator Directory() => new FakeLdapAuthenticator()
            .AddUser("anna", "pw-anna", "Anna Admin", "FileAuditAdmins")
            .AddUser("olaf", "pw-olaf", "Olaf Auditor", "SecurityAuditors")
            .AddUser("nina", "pw-nina", "Nina Nobody", "Domain Users");

        public static async Task<HttpClient> ClientAsync(WebApplicationFactory<Program> app, string user)
        {
            using var anon = app.CreateClient();
            var token = await Support.TestApp.LoginAsync(anon, user, "pw-" + user);
            return app.WithBearer(token);
        }
    }
}
