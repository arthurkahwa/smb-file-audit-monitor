using System.Net;
using System.Text;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authorization;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

/// <summary>Rate-Limiting, ProblemDetails, Health und Negotiate-Registrierung (Issue #21).</summary>
public sealed class PlatformTests
{
    private static StringContent LoginBody() =>
        new("{\"username\":\"a\",\"password\":\"b\"}", Encoding.UTF8, "application/json");

    [Fact]
    public async Task Login_Rate_Limit_liefert_429_ProblemDetails()
    {
        await using var app = TestApp.Create(settings: new() { ["RateLimiting:Login:PermitLimit"] = "2" });
        using var client = app.CreateClient();
        var statuses = new List<HttpStatusCode>();
        string? mediaType = null;
        for (var i = 0; i < 3; i++)
        {
            using var r = await client.PostAsync(new Uri("/api/auth/login", UriKind.Relative), LoginBody());
            statuses.Add(r.StatusCode);
            mediaType = r.Content.Headers.ContentType?.MediaType;
        }

        Assert.NotEqual(HttpStatusCode.TooManyRequests, statuses[0]);
        Assert.NotEqual(HttpStatusCode.TooManyRequests, statuses[1]);
        Assert.Equal(HttpStatusCode.TooManyRequests, statuses[2]);
        Assert.Equal("application/problem+json", mediaType);
    }

    [Fact]
    public async Task Allgemeines_API_Limit_greift()
    {
        await using var app = TestApp.Create(settings: new() { ["RateLimiting:Api:PermitLimit"] = "2" });
        using var client = app.CreateClient();
        var codes = new List<HttpStatusCode>();
        for (var i = 0; i < 3; i++)
        {
            using var r = await client.GetAsync(new Uri("/api/me", UriKind.Relative));
            codes.Add(r.StatusCode);
        }

        Assert.Equal(HttpStatusCode.TooManyRequests, codes[2]);
    }

    [Fact]
    public async Task Unbehandelte_Ausnahme_liefert_500_ProblemDetails_mit_TraceId_ohne_Details()
    {
        var ldap = new FakeLdapAuthenticator { ThrowOnAuthenticate = true };
        await using var app = TestApp.Create(ldap);
        using var client = app.CreateClient();

        using var response = await client.PostAsync(new Uri("/api/auth/login", UriKind.Relative), LoginBody());

        Assert.Equal(HttpStatusCode.InternalServerError, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
        var text = await response.Content.ReadAsStringAsync();
        Assert.DoesNotContain("geheimes-detail", text, StringComparison.Ordinal);
        using var json = JsonDocument.Parse(text);
        Assert.Equal(500, json.RootElement.GetProperty("status").GetInt32());
        Assert.False(string.IsNullOrWhiteSpace(json.RootElement.GetProperty("traceId").GetString()));
    }

    [Fact]
    public async Task Unbekannte_API_Route_404_ProblemDetails()
    {
        await using var app = TestApp.Create();
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/gibt-es-nicht", UriKind.Relative));

        Assert.Equal(HttpStatusCode.NotFound, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Health_live_200_auch_wenn_SQL_ausfaellt()
    {
        await using var app = TestApp.Create(probe: new FakeSqlProbe { Healthy = false });
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/health/live", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Health_ready_200_bei_erreichbarem_SQL()
    {
        await using var app = TestApp.Create(probe: new FakeSqlProbe { Healthy = true });
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/health/ready", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Health_ready_503_bei_SQL_Ausfall_ohne_Detailleck()
    {
        await using var app = TestApp.Create(probe: new FakeSqlProbe { Healthy = false });
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/health/ready", UriKind.Relative));

        Assert.Equal(HttpStatusCode.ServiceUnavailable, response.StatusCode);
        Assert.DoesNotContain("sql-down", await response.Content.ReadAsStringAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Negotiate_aktiviert_registriert_Schema_und_schuetzt_Seiten_Health_bleibt_offen()
    {
        // Der TestServer bietet kein IConnectionItemsFeature (Kestrel-only); der NegotiateHandler wirft dort bei
        // jeder Anfrage. Der echte Handshake ist daher nur gegen Kestrel/IIS prüfbar. Hier: Registrierung und Endpunkt-Metadaten.
        await using var app = TestApp.Create(settings: new() { ["Auth:Negotiate:Enabled"] = "true" });

        var schemes = await app.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetAllSchemesAsync();
        var endpoints = app.Services.GetRequiredService<EndpointDataSource>().Endpoints;
        Endpoint Find(string pattern) => endpoints.OfType<RouteEndpoint>().First(e => (e.RoutePattern.RawText ?? "").Trim('/').Equals(pattern.Trim('/'), StringComparison.OrdinalIgnoreCase));

        Assert.Contains(schemes, s => s.Name == "Negotiate");
        Assert.Contains(Find("/").Metadata.GetOrderedMetadata<IAuthorizeData>(), a => a.Policy == "Auditor");
        Assert.NotNull(Find("/Error").Metadata.GetMetadata<IAllowAnonymous>());
        Assert.NotNull(Find("/health/live").Metadata.GetMetadata<IAllowAnonymous>());
        Assert.NotNull(Find("/health/ready").Metadata.GetMetadata<IAllowAnonymous>());
    }

    [Fact]
    public async Task Negotiate_deaktiviert_registriert_kein_Schema()
    {
        await using var app = TestApp.Create(settings: new() { ["Auth:Negotiate:Enabled"] = "false" });
        using var client = app.CreateClient();

        var schemes = await app.Services.GetRequiredService<IAuthenticationSchemeProvider>().GetAllSchemesAsync();

        Assert.DoesNotContain(schemes, s => s.Name == "Negotiate");
        using var page = await client.GetAsync(new Uri("/", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, page.StatusCode);
    }
}
