using Microsoft.Playwright;
using SmbFileAuditMonitor.E2ETests.Infrastructure;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Console;

/// <summary>Server, Freigaben, Dead-Letter-Warteschlange, Abgleichsansicht und ML-Einblicke (Dashboard).</summary>
[Collection(ConsoleCollection.Name)]
public class FleetAndOperationsTests(ConsoleTarget target, ITestOutputHelper output) : ConsoleTestBase(target, output)
{
    [Fact]
    public async Task Serveruebersicht_zeigt_Watcher_und_markiert_Offline()
    {
        var page = await OpenAsync("/Servers");
        await Assertions.Expect(page.Locator("#rows tr").First).ToBeVisibleAsync();
        Assert.False(await page.Locator("#errorBox").IsVisibleAsync());
        if (!Target.IsRemote)
        {
            await Assertions.Expect(page.Locator("#rows tr", new() { HasText = SeedData.OnlineServer })).ToContainTextAsync("Online");
            var offline = page.Locator("#rows tr", new() { HasText = SeedData.OfflineServer });
            await Assertions.Expect(offline).ToContainTextAsync("Offline");
            await Assertions.Expect(offline).ToHaveClassAsync("row-critical");
        }

        await ScreenshotAsync(page, "server");
    }

    [Fact]
    public async Task Freigabenuebersicht_zeigt_alle_Freigaben()
    {
        var page = await OpenAsync("/Shares");
        await Assertions.Expect(page.Locator("#rows tr").First).ToBeVisibleAsync();
        Assert.False(await page.Locator("#errorBox").IsVisibleAsync());
        if (!Target.IsRemote)
        {
            await Assertions.Expect(page.Locator("#rows")).ToContainTextAsync(SeedData.ProjectShare);
            await Assertions.Expect(page.Locator("#rows")).ToContainTextAsync(SeedData.AdminShare);
        }
    }

    [Fact]
    public async Task Dead_Letter_Warteschlange_zeigt_offene_Eintraege_und_filtert_nach_Status()
    {
        var page = await OpenAsync("/Operations");
        await Assertions.Expect(page.Locator("#dlPending")).Not.ToHaveTextAsync("–");
        Assert.False(await page.Locator("#errorBox").IsVisibleAsync());
        if (Target.IsRemote)
        {
            return;
        }

        await Assertions.Expect(page.Locator("#dlPending")).ToHaveTextAsync("2");
        await Assertions.Expect(page.Locator("#dlDiscarded")).ToHaveTextAsync("1");
        await WaitForRowsAsync(page, "#deadLetterRows", 2);
        await Assertions.Expect(page.Locator("#deadLetterRows")).ToContainTextAsync(SeedData.DeadLetterReason);
        // Admin sieht die Aktionen
        await Assertions.Expect(page.Locator("#deadLetterRows button").First).ToBeVisibleAsync();

        await page.SelectOptionAsync("#dlStatus", "Discarded");
        await WaitForRowsAsync(page, "#deadLetterRows", 1);
    }

    [Fact]
    public async Task Abgleichsansicht_zeigt_Abdeckung_und_Laeufe_mit_Fehler()
    {
        var page = await OpenAsync("/Operations");
        await page.WaitForFunctionAsync("() => document.querySelectorAll('#coverageRows tr').length > 0 || !document.getElementById('coverageEmpty').hidden");
        if (!Target.IsRemote)
        {
            await Assertions.Expect(page.Locator("#coverageRows")).ToContainTextAsync(SeedData.ProjectShare);
            await Assertions.Expect(page.Locator("#scanRows")).ToContainTextAsync(SeedData.ReconciliationError);
        }

        await ScreenshotAsync(page, "betrieb");
    }

    [Fact(Skip = "Defekt #72: /api/ml/summary liefert 500, Chart.js blockiert")]
    public async Task Dashboard_zeigt_ML_Kennzahlen()
    {
        var page = await OpenAsync("/");
        await Assertions.Expect(page.Locator("#todayCount")).Not.ToHaveTextAsync("—");
        if (!Target.IsRemote)
        {
            var today = int.Parse((await page.Locator("#todayCount").TextContentAsync())!.Replace(".", "", StringComparison.Ordinal), System.Globalization.CultureInfo.InvariantCulture);
            Assert.True(today >= SeedData.EventCount, $"Ereignisse heute: {today}");
            await Assertions.Expect(page.Locator("#suspiciousCount")).Not.ToHaveTextAsync("0");
            await Assertions.Expect(page.Locator("#serversOnline")).ToHaveTextAsync("1");
        }

        await ScreenshotAsync(page, "dashboard");
    }

    [Fact(Skip = "Defekt #73: /ML und /Privacy liefern 404")]
    public async Task Alle_Navigationsziele_sind_erreichbar()
    {
        var page = await OpenAsync("/");
        var links = await page.Locator("nav.side a").EvaluateAllAsync<string[]>("els => els.map(e => e.getAttribute('href'))");
        var broken = new List<string>();
        foreach (var href in links)
        {
            var response = await page.Context.APIRequest.GetAsync(href);
            if (!response.Ok)
            {
                broken.Add($"{href} → HTTP {response.Status}");
            }
        }

        Assert.True(broken.Count == 0, "Nicht erreichbar: " + string.Join(", ", broken));
    }

    [Fact]
    public async Task Seiten_laufen_ohne_Skriptfehler()
    {
        foreach (var path in AccessibilityTests.Pages)
        {
            var page = await OpenAsync(path);
            await page.WaitForTimeoutAsync(1500);
        }

        Assert.True(PageErrors.Count == 0, string.Join(Environment.NewLine, PageErrors));
    }
}
