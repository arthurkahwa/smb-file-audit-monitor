using Microsoft.Playwright;
using SmbFileAuditMonitor.E2ETests.Infrastructure;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Console;

/// <summary>Ereignisprotokoll: Liste, Details, Filter, Live-Aktualisierung und Klarnamen (ohne SID).</summary>
[Collection(ConsoleCollection.Name)]
public class EventLogTests(ConsoleTarget target, ITestOutputHelper output) : ConsoleTestBase(target, output)
{
    private async Task<IPage> OpenEventsAsync()
    {
        var page = await OpenAsync("/Events");
        await page.WaitForFunctionAsync("() => document.getElementById('countText').textContent !== '0 Zeilen' || !document.getElementById('emptyState').hidden");
        Assert.False(await page.Locator("#errorBox").IsVisibleAsync(), await page.Locator("#errorBox").TextContentAsync() ?? "");
        return page;
    }

    private static async Task ApplyAsync(IPage page, string select, string value)
    {
        await page.SelectOptionAsync(select, new SelectOptionValue { Label = value });
        await page.ClickAsync("#filters button[type=submit]");
    }

    [Fact]
    public async Task Liste_zeigt_Ereignisse_und_Details_per_Tastatur()
    {
        var page = await OpenEventsAsync();
        var rows = page.Locator("#rows tr");
        if (!Target.IsRemote)
        {
            Assert.True(await rows.CountAsync() >= SeedData.EventCount);
        }

        if (await rows.CountAsync() == 0)
        {
            return;
        }

        await rows.First.FocusAsync();
        await page.Keyboard.PressAsync("Enter");
        await Assertions.Expect(page.Locator("#detail")).ToBeVisibleAsync();
        await Assertions.Expect(page.Locator("#detailBody")).ToContainTextAsync("Subjekt-Id (Pseudonym)");
        await ScreenshotAsync(page, "ereignisse");
    }

    [SkippableFact]
    public async Task Klarname_statt_Pseudonym_aber_keine_SID_auf_der_Seite()
    {
        // Nutzerentscheidung 2026-12-04 (Issue #85): berechtigte Rollen sehen den Klarnamen; SID und Konto bleiben draußen
        Skip.If(Target.IsRemote, "Nur lokal: die Testdaten kennen die Klaridentität.");
        var page = await OpenEventsAsync();
        await page.Locator("#rows tr").First.ClickAsync();
        var html = await page.ContentAsync();
        Assert.DoesNotContain(SeedData.ClearSid, html, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(SeedData.ClearUserName, html, StringComparison.OrdinalIgnoreCase);
        Assert.Contains(SeedData.ClearDisplayName, await page.Locator("#rows").InnerTextAsync(), StringComparison.Ordinal);
        Assert.Contains(SeedData.ClearDisplayName, await page.Locator("#detailBody").InnerTextAsync(), StringComparison.Ordinal);
    }

    [Fact]
    public async Task Aktionsfilter_zeigt_nur_passende_Zeilen_und_Zuruecksetzen_hebt_ihn_auf()
    {
        var page = await OpenEventsAsync();
        await ApplyAsync(page, "#f-action", "Delete");
        if (!Target.IsRemote)
        {
            await WaitForRowsAsync(page, "#rows", SeedData.ActionCounts["Delete"]);
        }
        else
        {
            await page.WaitForLoadStateAsync(LoadState.NetworkIdle);
        }

        var actions = await page.Locator("#rows tr td:nth-child(2)").AllInnerTextsAsync();
        Assert.All(actions, a => Assert.Equal("Delete", a.Trim()));

        await page.ClickAsync("#resetBtn");
        if (!Target.IsRemote)
        {
            await page.WaitForFunctionAsync("n => document.querySelectorAll('#rows tr').length >= n", SeedData.EventCount);
        }
    }

    [SkippableFact]
    public async Task Serverfilter_und_Freigabefilter_wirken()
    {
        Skip.If(Target.IsRemote, "Nur lokal: Anzahl hängt von den Testdaten ab.");
        var page = await OpenEventsAsync();
        await page.WaitForFunctionAsync("() => document.querySelectorAll('#f-server option').length > 1");
        await ApplyAsync(page, "#f-server", SeedData.OfflineServer);
        await WaitForRowsAsync(page, "#rows", 5);
        Assert.All(await page.Locator("#rows tr td:nth-child(4)").AllInnerTextsAsync(), s => Assert.Equal(SeedData.OfflineServer, s.Trim()));

        await page.ClickAsync("#resetBtn");
        await ApplyAsync(page, "#f-share", SeedData.AdminShare);
        await WaitForRowsAsync(page, "#rows", 5);
    }

    [SkippableFact]
    public async Task Neues_Ledger_Ereignis_erscheint_live_ohne_Neuladen()
    {
        Skip.If(Target.IsRemote && E2ESettings.ShareDirectory is null, "Fernmodus ohne E2E_SHARE_DIR: kein Auslöser für Live-Ereignisse.");
        var page = await OpenEventsAsync();
        await Assertions.Expect(page.Locator("#liveState")).ToHaveAttributeAsync("data-state", "open", new() { Timeout = 15_000 });

        var name = $"live-{Guid.NewGuid():N}.docx";
        if (Target.IsRemote)
        {
            await File.WriteAllTextAsync(Path.Combine(E2ESettings.ShareDirectory!, name), "e2e");
        }
        else
        {
            await Target.Seed!.InsertEventAsync(Target.Seed.ProjectShareId, name, "Move");
        }

        try
        {
            // Lokal: Tail-Intervall 1 s + Settle 1 s; fern zusätzlich Watcher-Korrelation
            await Assertions.Expect(page.Locator("#rows tr").Filter(new() { HasText = name }).First)
                .ToBeVisibleAsync(new() { Timeout = Target.IsRemote ? 60_000 : 15_000 });
            await Assertions.Expect(page.Locator("#liveRegion")).Not.ToBeEmptyAsync();
        }
        finally
        {
            if (Target.IsRemote)
            {
                File.Delete(Path.Combine(E2ESettings.ShareDirectory!, name));
            }
        }
    }
}
