using Microsoft.Playwright;
using FluentAssertions;

namespace SmbFileAuditMonitor.E2ETests;

/// <summary>Prüft, dass die Ereignisliste rendert (auch wenn leer).</summary>
public class EventListTest : IAsyncLifetime
{
    private IBrowser? _browser;
    private IBrowserContext? _context;

    public async Task InitializeAsync()
    {
        await using var playwright = await PlaywrightUtilities.CreateAsync();
        _browser = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        _context = await _browser.NewContextAsync(new() { BaseURL = "http://localhost:5000" });
    }

    public async Task DisposeAsync()
    {
        await _context?.CloseAsync().ConfigureAwait(false);
        await _browser?.CloseAsync().ConfigureAwait(false);
    }

    [Fact]
    public async Task EventList_Should_Render_Container()
    {
        // Act
        var page = await _context!.NewPageAsync();
        await page.GotoAsync("/");
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        // Assert: Der Ereignis-Container existiert (auch wenn leer)
        var table = await page.QuerySelectorAsync("table");
        table.Should().NotBeNull("Ereignistabelle sollte gerendert werden");
    }

    [Fact]
    public async Task EventList_Should_Show_EvenIf_Empty()
    {
        // Act
        var page = await _context!.NewPageAsync();
        await page.GotoAsync("/");
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        // Prüfe, ob ein leeres Element oder Ladestatus angezeigt wird
        var status = await page.QuerySelectorAsync(".loading, .empty, table");
        status.Should().NotBeNull("Es sollte Ladestatus oder leere Meldung erscheinen");
    }
}
