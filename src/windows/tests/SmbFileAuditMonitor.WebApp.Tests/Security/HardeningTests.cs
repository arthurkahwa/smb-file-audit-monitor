using System.Net;
using System.Net.Http.Json;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Tests.Events;
using SmbFileAuditMonitor.WebApp.Tests.Ledger;
using SmbFileAuditMonitor.WebApp.Tests.Operations;
using SmbFileAuditMonitor.WebApp.Tests.Privacy;
using SmbFileAuditMonitor.WebApp.Tests.Servers;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Security;

/// <summary>Härtung der WebApp (Issue #62): CSRF, CSP, AllowedHosts, Metrics, Audit-Lücken, Health.</summary>
public sealed partial class HardeningTests
{
    private static Uri U(string path) => new(path, UriKind.Relative);

    private static RecordingAuditLog Audit(WebApplicationFactory<Program> app) =>
        (RecordingAuditLog)app.Services.GetRequiredService<IAppAuditLog>();

    // Der TestServer setzt keine Quell-IP; ein Startfilter setzt sie wie Kestrel es täte
    private static WebApplicationFactory<Program> WithRemoteIp(WebApplicationFactory<Program> app) =>
        app.WithWebHostBuilder(b => b.ConfigureTestServices(s => s.AddSingleton<IStartupFilter>(new RemoteIpFilter())));

    private sealed class RemoteIpFilter : IStartupFilter
    {
        public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next) => app =>
        {
            app.Use((ctx, n) =>
            {
                ctx.Connection.RemoteIpAddress = System.Net.IPAddress.Parse("10.1.2.3");
                return n();
            });
            next(app);
        };
    }

    [GeneratedRegex("'nonce-([^']+)'")]
    private static partial Regex NonceRegex();

    [GeneratedRegex(@"<script(?![^>]*\bsrc=)[^>]*>")]
    private static partial Regex InlineScriptRegex();

    // ---- CSRF auf alle zustandsändernden API-Aufrufe

    [Theory]
    [InlineData("POST", "/api/privacy/subjects/7/resolve")]
    [InlineData("PUT", "/api/servers/1")]
    [InlineData("PUT", "/api/shares/10")]
    [InlineData("DELETE", "/api/anything")]
    public async Task ZustandsaendernderAufruf_vonFremdemOrigin_403_ohneAuditEintrag(string method, string path)
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");
        using var request = new HttpRequestMessage(new HttpMethod(method), U(path));
        request.Headers.Add("Origin", "https://boese.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(Audit(app).Entries);
    }

    [Fact]
    public async Task Resolve_vonFremdemOrigin_wirdNichtAufgeloest()
    {
        var audit = new RecordingAuditLog();
        await using var app = PrivacyTestApp.Create(audit);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");
        using var request = new HttpRequestMessage(HttpMethod.Post, U("/api/privacy/subjects/7/resolve"));
        request.Headers.Add("Origin", "https://boese.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Empty(audit.Entries);
    }

    [Fact]
    public async Task Resolve_vomEigenenOrigin_funktioniert()
    {
        var audit = new RecordingAuditLog();
        await using var app = PrivacyTestApp.Create(audit);
        using var client = await EventsTestApp.ClientAsync(app, "olaf");
        using var request = new HttpRequestMessage(HttpMethod.Post, U("/api/privacy/subjects/7/resolve"));
        request.Headers.Add("Origin", "http://localhost");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.Single(audit.Entries);
    }

    [Fact]
    public async Task LesendeAufrufe_vonFremdemOrigin_bleibenErlaubt()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");
        using var request = new HttpRequestMessage(HttpMethod.Get, U("/api/me"));
        request.Headers.Add("Origin", "https://boese.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---- CSP und weitere Header

    [Fact]
    public async Task Seite_traegtCsp_mitNonce_ohneUnsafeInlineBeiSkripten()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
        Assert.Contains("default-src 'self'", csp, StringComparison.Ordinal);
        Assert.Contains("frame-ancestors 'none'", csp, StringComparison.Ordinal);
        Assert.Contains("object-src 'none'", csp, StringComparison.Ordinal);
        Assert.Contains("base-uri 'self'", csp, StringComparison.Ordinal);
        Assert.Contains("form-action 'self'", csp, StringComparison.Ordinal);
        var scriptSrc = csp.Split(';').Select(p => p.Trim()).Single(p => p.StartsWith("script-src ", StringComparison.Ordinal));
        Assert.DoesNotContain("unsafe-inline", scriptSrc, StringComparison.Ordinal);

        var nonce = NonceRegex().Match(scriptSrc).Groups[1].Value;
        Assert.NotEmpty(nonce);
        var html = await response.Content.ReadAsStringAsync();
        Assert.Contains($"nonce=\"{nonce}\"", html, StringComparison.Ordinal);
        foreach (Match m in InlineScriptRegex().Matches(html))
        {
            Assert.Contains($"nonce=\"{nonce}\"", m.Value, StringComparison.Ordinal);
        }
    }

    // Ursache des früheren Flakys: Base64-Nonces mit '+' wurden von Razor als "&#x2B;" kodiert und
    // stimmten dann textuell nicht mehr mit dem Header überein. Viele Anfragen machen das deterministisch sichtbar.
    [Fact]
    public async Task Nonce_erscheintUnkodiertImHtml_ueberVieleAnfragen()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        for (var i = 0; i < 64; i++)
        {
            using var response = await client.GetAsync(U("/"));
            var csp = Assert.Single(response.Headers.GetValues("Content-Security-Policy"));
            var nonce = NonceRegex().Match(csp).Groups[1].Value;
            Assert.Equal(nonce, System.Text.Encodings.Web.HtmlEncoder.Default.Encode(nonce));
            var html = await response.Content.ReadAsStringAsync();
            Assert.Contains($"nonce=\"{nonce}\"", html, StringComparison.Ordinal);
        }
    }

    [Fact]
    public async Task Nonce_wechseltJeAnfrage()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var a = await client.GetAsync(U("/api/me"));
        using var b = await client.GetAsync(U("/api/me"));

        Assert.NotEqual(
            a.Headers.GetValues("Content-Security-Policy").Single(),
            b.Headers.GetValues("Content-Security-Policy").Single());
    }

    // ---- AllowedHosts

    [Fact]
    public async Task FremderHostHeader_400()
    {
        await using var app = TestApp.Create();
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, U("/health/live"));
        request.Headers.Host = "boese.example";

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
    }

    // Umgebungsparität (Spec 0.3): die erlaubten Hosts folgen aus dem vorhandenen Umgebungsschlüssel
    // WatcherSettings:WebAppNotifyUrl; in Produktion ist keine Handanpassung von AllowedHosts nötig.
    [Theory]
    [InlineData("audit.firma.example", HttpStatusCode.OK)]
    [InlineData("AUDIT.firma.example", HttpStatusCode.OK)]
    [InlineData("audit", HttpStatusCode.OK)]
    [InlineData("localhost", HttpStatusCode.OK)]
    [InlineData("boese.example", HttpStatusCode.BadRequest)]
    [InlineData("audit.boese.example", HttpStatusCode.BadRequest)]
    public async Task ErlaubteHosts_folgenAusWebAppNotifyUrl(string host, HttpStatusCode expected)
    {
        await using var app = TestApp.Create(settings: new() { ["WatcherSettings:WebAppNotifyUrl"] = "https://audit.firma.example:8443/api/notify" });
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, U("/health/live"));
        request.Headers.Host = host;

        using var response = await client.SendAsync(request);

        Assert.Equal(expected, response.StatusCode);
    }

    [Fact]
    public async Task AusdruecklichesAllowedHosts_hatVorrang()
    {
        await using var app = TestApp.Create(settings: new()
        {
            ["WatcherSettings:WebAppNotifyUrl"] = "https://audit.firma.example/",
            ["AllowedHosts"] = "andere.example",
        });
        using var client = app.CreateClient();
        using var erlaubt = new HttpRequestMessage(HttpMethod.Get, U("/health/live"));
        erlaubt.Headers.Host = "andere.example";
        using var abgelehnt = new HttpRequestMessage(HttpMethod.Get, U("/health/live"));
        abgelehnt.Headers.Host = "audit.firma.example";

        using var a = await client.SendAsync(erlaubt);
        using var b = await client.SendAsync(abgelehnt);

        Assert.Equal(HttpStatusCode.OK, a.StatusCode);
        Assert.Equal(HttpStatusCode.BadRequest, b.StatusCode);
    }

    [Fact]
    public void AppSettings_enthaeltKeinenFestenHostnamen()
    {
        var json = File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "appsettings.json"));
        using var doc = System.Text.Json.JsonDocument.Parse(json);
        Assert.False(doc.RootElement.TryGetProperty("AllowedHosts", out _));
    }

    // ---- /metrics

    [Fact]
    public async Task Metrics_anonym_401()
    {
        await using var app = TestApp.Create(EventsTestApp.Directory());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/metrics"));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Metrics_alsAuditor_200()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = await EventsTestApp.ClientAsync(app, "olaf");

        using var response = await client.GetAsync(U("/metrics"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Metrics_anonym_nurMitAusdruecklicherFreigabe()
    {
        await using var app = TestApp.Create(EventsTestApp.Directory(), new() { ["Telemetry:AllowAnonymousMetrics"] = "true" });
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/metrics"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    // ---- Audit-Lücken

    [Fact]
    public async Task FehlgeschlagenerLogin_wirdProtokolliert_ohneKlarnamen()
    {
        await using var app = WithRemoteIp(TestApp.Create(EventsTestApp.Directory()));
        using var client = app.CreateClient();

        using var response = await client.PostAsJsonAsync(U("/api/auth/login"), new { username = "anna", password = "falsch" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        var entry = Assert.Single(Audit(app).Entries);
        Assert.Equal(("LoginFailed", "Failure"), (entry.Action, entry.Result));
        Assert.DoesNotContain("anna", $"{entry.ActorName}|{entry.ResourceId}|{entry.Detail}", StringComparison.OrdinalIgnoreCase);
        // Nichts aus dem Benutzernamen ableiten (auch kein Hash): Korrelation nur über Quell-IP und Zeit
        foreach (var variant in new[] { "anna", "ANNA", "Anna" })
        {
            var hash = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(System.Text.Encoding.UTF8.GetBytes(variant)));
            Assert.DoesNotContain(hash[..12], $"{entry.ActorName}|{entry.ResourceId}|{entry.Detail}", StringComparison.OrdinalIgnoreCase);
        }

        Assert.Equal("-", entry.ResourceId);
        Assert.Equal("10.1.2.3", entry.SourceIpAddress);
    }

    [Fact]
    public async Task AbgelehnterLogin_ohneBerechtigung_wirdProtokolliert()
    {
        await using var app = TestApp.Create(EventsTestApp.Directory());
        using var client = app.CreateClient();

        using var response = await client.PostAsJsonAsync(U("/api/auth/login"), new { username = "nina", password = "pw-nina" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.Equal("Denied", Assert.Single(Audit(app).Entries).Result);
    }

    [Fact]
    public async Task ErfolgreicherLogin_wirdNichtAlsFehlerProtokolliert()
    {
        await using var app = TestApp.Create(EventsTestApp.Directory());
        using var client = app.CreateClient();

        using var response = await client.PostAsJsonAsync(U("/api/auth/login"), new { username = "anna", password = "pw-anna" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        Assert.DoesNotContain(Audit(app).Entries, e => e.Result != "Success");
    }

    [Fact]
    public async Task ManuelleLedgerVerifikation_wirdProtokolliert()
    {
        var trigger = new FakeTrigger();
        await using var app = LedgerTestApp.Create(trigger: trigger);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PostAsync(U("/api/ledger/verify"), null);

        Assert.Equal(HttpStatusCode.Accepted, response.StatusCode);
        var entry = Assert.Single(Audit(app).Entries);
        Assert.Equal(("anna", "LedgerVerifyTriggered", "Success"), (entry.ActorName, entry.Action, entry.Result));
        Assert.Equal(1, trigger.Calls);
    }

    [Fact]
    public async Task ServerUndShareAenderung_gibtQuellIpWeiter()
    {
        var store = new FakeServerStore();
        await using var app = WithRemoteIp(ServersTestApp.Create(store));
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var server = await client.PutAsJsonAsync(U("/api/servers/1"), new { displayName = "Neu" });
        using var share = await client.PutAsJsonAsync(U("/api/shares/10"), new { isEnabled = false });

        Assert.Equal(HttpStatusCode.OK, server.StatusCode);
        Assert.Equal(HttpStatusCode.OK, share.StatusCode);
        Assert.Equal("10.1.2.3", store.ServerSourceIp);
        Assert.Equal("10.1.2.3", store.ShareSourceIp);
    }

    [Fact]
    public async Task Verwerfungsgrund_wirdVorDemAuditLogGeschwaerzt()
    {
        var ops = new FakeOperations();
        await using var app = OperationsTestApp.Create(ops);
        using var client = await EventsTestApp.ClientAsync(app, "anna");

        using var response = await client.PostAsJsonAsync(U("/api/ops/dead-letters/8/discard"),
            new { reason = @"Rückfrage bei LAB\alice und alice@lab.local, SID S-1-5-21-1-2-3-1104" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var call = Assert.Single(ops.Calls, c => c.Kind == "discard");
        Assert.DoesNotContain("alice", call.Reason, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", call.Reason, StringComparison.Ordinal);
        Assert.Contains("Rückfrage", call.Reason, StringComparison.Ordinal);
    }

    // ---- Health

    [Fact]
    public async Task Ready_503_wennSigningKeyFehlt_ohneDetailleck()
    {
        await using var app = TestApp.Create(secrets: new InMemorySecretStore());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/health/ready"));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.DoesNotContain("JwtSigningKey", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Ready_200_wennAllesBereit()
    {
        await using var app = TestApp.Create();
        using var client = app.CreateClient();

        using var response = await client.GetAsync(U("/health/ready"));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
