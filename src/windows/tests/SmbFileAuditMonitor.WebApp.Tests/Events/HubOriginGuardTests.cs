using System.Net;
using System.Net.Http.Headers;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Schutz vor Cross-Site-WebSocket-Hijacking: Origin-Prüfung am Hub (negotiate und alle Transporte).</summary>
public sealed class HubOriginGuardTests
{
    private const string Negotiate = "/hubs/audit/negotiate?negotiateVersion=1";

    private static async Task<HttpResponseMessage> PostAsync(
        Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app, string? origin, string? bearer, string? authorization = null)
    {
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Post, new Uri(Negotiate, UriKind.Relative));
        if (origin is not null)
        {
            request.Headers.TryAddWithoutValidation("Origin", origin);
        }

        if (bearer is not null)
        {
            request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", bearer);
        }
        else if (authorization is not null)
        {
            request.Headers.TryAddWithoutValidation("Authorization", authorization);
        }

        return await client.SendAsync(request);
    }

    private static async Task<string> TokenAsync(Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app)
    {
        using var anon = app.CreateClient();
        return await TestApp.LoginAsync(anon, "olaf", "pw-olaf");
    }

    [Theory]
    [InlineData("https://boese.example")]
    [InlineData("http://localhost:8080")]   // anderer Port
    [InlineData("https://localhost")]       // anderes Schema
    [InlineData("null")]
    [InlineData("kaputt")]
    public async Task Fremder_Origin_wird_am_Negotiate_mit_403_abgewiesen(string origin)
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var token = await TokenAsync(app);

        using var response = await PostAsync(app, origin, token);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Fremder_Origin_wird_beim_WebSocket_Upgrade_mit_403_abgewiesen()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var token = await TokenAsync(app);
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri($"/hubs/audit?id=x&access_token={token}", UriKind.Relative));
        request.Headers.TryAddWithoutValidation("Origin", "https://boese.example");
        request.Headers.TryAddWithoutValidation("Connection", "Upgrade");
        request.Headers.TryAddWithoutValidation("Upgrade", "websocket");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Gleicher_Origin_ist_erlaubt()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        var token = await TokenAsync(app);

        using var response = await PostAsync(app, "http://LOCALHOST", token); // Gross-/Kleinschreibung und Standardport egal

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Fact]
    public async Task Ohne_Origin_mit_Bearer_ist_erlaubt()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());

        using var response = await PostAsync(app, null, await TokenAsync(app));

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }

    [Theory]
    [InlineData("Negotiate YIIabc")]
    [InlineData("NTLM TlRMTVNTUAAB")]
    [InlineData("Basic YTpi")]
    public async Task Ohne_Origin_mit_Negotiate_artiger_Anmeldung_403(string authorization)
    {
        await using var app = EventsTestApp.Create(new FakeLedger());

        using var response = await PostAsync(app, null, null, authorization);

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Allow_Liste_aus_der_Konfiguration_erlaubt_weitere_Origins_ohne_Wildcard()
    {
        await using var app = EventsTestApp.Create(new FakeLedger(), new()
        {
            ["Auth:Hub:AllowedOrigins:0"] = "https://Audit.Example.com:443",
            ["Auth:Hub:AllowedOrigins:1"] = "*",
        });
        var token = await TokenAsync(app);

        using var listed = await PostAsync(app, "https://audit.example.com", token);
        using var other = await PostAsync(app, "https://anders.example.com", token);

        Assert.Equal(HttpStatusCode.OK, listed.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, other.StatusCode); // "*" ist kein Wildcard
    }

    [Fact]
    public async Task Origin_Pruefung_gilt_nur_am_Hub()
    {
        await using var app = EventsTestApp.Create(new FakeLedger());
        using var client = app.CreateClient();
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("/health/live", UriKind.Relative));
        request.Headers.TryAddWithoutValidation("Origin", "https://boese.example");

        using var response = await client.SendAsync(request);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
    }
}
