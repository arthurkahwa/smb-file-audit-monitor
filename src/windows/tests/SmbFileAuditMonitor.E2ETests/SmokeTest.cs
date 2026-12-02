using Microsoft.Playwright;
using FluentAssertions;

namespace SmbFileAuditMonitor.E2ETests;

/// <summary>Rauchtest: Startseite lädt, Login in LocalDev nicht erforderlich.</summary>
public class SmokeTest : IAsyncLifetime
{
    private IBrowser? _browser;
    private IBrowserContext? _context;
    private IPage? _page;

    public async Task InitializeAsync()
    {
        await using var playwright = await PlaywrightUtilities.CreateAsync();
        _browser = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        _context = await _browser.NewContextAsync(new() { BaseURL = "http://localhost:5000" });
        _page = await _context.NewPageAsync();
    }

    public async Task DisposeAsync()
    {
        await _page?.CloseAsync().ConfigureAwait(false);
        await _context?.CloseAsync().ConfigureAwait(false);
        await _browser?.CloseAsync().ConfigureAwait(false);
    }

    [Fact]
    public async Task IndexPage_Should_Load()
    {
        // Arrange & Act
        await _page!.GotoAsync("/");
        var title = await _page.GetTitleAsync();

        // Assert
        title.Should().NotBeNullOrEmpty();
        await _page.WaitForLoadStateAsync(LoadState.NetworkIdle);
    }

    [Fact]
    public async Task IndexPage_Should_Contain_Dashboard_Heading()
    {
        // Act
        await _page!.GotoAsync("/");
        await _page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        // Assert: die Dashboard-Seite zeigt eine Überschrift
        var heading = await _page.QuerySelectorAsync("h2");
        heading.Should().NotBeNull();
    }
}
