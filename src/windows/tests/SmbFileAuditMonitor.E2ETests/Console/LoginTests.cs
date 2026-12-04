using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using SmbFileAuditMonitor.E2ETests.Infrastructure;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Console;

/// <summary>Anmeldung: ohne Anmeldung keine Daten, falsche Zugangsdaten und fehlende Rolle abgewiesen, angemeldet sichtbar.</summary>
[Collection(ConsoleCollection.Name)]
public class LoginTests(ConsoleTarget target, ITestOutputHelper output) : ConsoleTestBase(target, output)
{
    [Fact]
    public async Task Ohne_Anmeldung_liefert_die_Api_keine_Daten()
    {
        using var http = Target.CreateHttpClient();
        foreach (var path in new[] { "api/events", "api/servers", "api/ml/summary", "api/ops/dead-letters" })
        {
            using var response = await http.GetAsync(new Uri(path, UriKind.Relative));
            Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        }
    }

    [Fact]
    public async Task Falsche_Zugangsdaten_werden_abgewiesen()
    {
        using var http = Target.CreateHttpClient();
        // Eigener, nicht existierender Name: die Fehlversuchssperre trifft kein echtes Konto
        using var response = await http.PostAsJsonAsync(new Uri("api/auth/login", UriKind.Relative), new { username = "e2e-unbekannt", password = "falsch" });
        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [SkippableFact]
    public async Task Benutzer_ohne_berechtigte_Gruppe_erhaelt_kein_Token()
    {
        Skip.If(Target.IsRemote, "Nur lokal: braucht einen Fake-Benutzer ohne Gruppe.");
        using var http = Target.CreateHttpClient();
        using var response = await http.PostAsJsonAsync(new Uri("api/auth/login", UriKind.Relative), new { username = "e2e.niemand", password = ConsoleTarget.LocalPassword });
        // Gültige Zugangsdaten, aber keine berechtigte Gruppe: 403 (Anmeldung erkannt, Zugriff verweigert)
        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
        Assert.DoesNotContain("token", await response.Content.ReadAsStringAsync(), StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task Angemeldeter_Admin_sieht_die_Konsole_und_seine_Rollen()
    {
        var page = await OpenAsync("/");
        Assert.Equal("Dashboard", await page.Locator("main h2").First.TextContentAsync());

        var me = await page.EvaluateAsync<string>("() => fetch('/api/me', { credentials: 'same-origin' }).then(r => r.text())");
        Assert.Contains("FileAuditAdmins", me, StringComparison.Ordinal);
    }

    [SkippableFact]
    public async Task Auditor_darf_lesen_aber_nicht_verwalten()
    {
        Skip.If(Target.IsRemote, "Nur lokal: die Lab-Kennung ist Admin.");
        using var http = Target.CreateHttpClient();
        http.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", await Target.TokenAsync(TestRole.Auditor));
        using var read = await http.GetAsync(new Uri("api/events", UriKind.Relative));
        using var admin = await http.GetAsync(new Uri("api/admin/ping", UriKind.Relative));
        Assert.Equal(HttpStatusCode.OK, read.StatusCode);
        Assert.Equal(HttpStatusCode.Forbidden, admin.StatusCode);
    }
}
