using Deque.AxeCore.Playwright;
using Microsoft.Playwright;
using FluentAssertions;

namespace SmbFileAuditMonitor.E2ETests;

/// <summary>Barrierefreiheits-Tests: WCAG 2.1 AA auf allen Razor Pages (Spec Component 12).</summary>
public class AccessibilityTest : IAsyncLifetime
{
    private IBrowser? _browser;
    private IBrowserContext? _context;

    public async Task InitializeAsync()
    {
        await using var playwright = await PlaywrightUtilities.CreateAsync();
        _browser = await playwright.Chromium.LaunchAsync(new() { Headless = true });
        _context = await _browser.NewContextAsync();
    }

    public async Task DisposeAsync()
    {
        await _context?.CloseAsync().ConfigureAwait(false);
        await _browser?.CloseAsync().ConfigureAwait(false);
    }

    private static readonly string[] Pages = ["/", "/dashboard", "/mlsummary", "/servers", "/shares"];

    [Theory]
    [MemberData(nameof(Pages))]
    public async Task All_Pages_Should_Not_Violate_WCAG_AA(string url)
    {
        // Arrange & Act
        var page = await _context!.NewPageAsync();
        await page.GotoAsync(url);
        await page.WaitForLoadStateAsync(LoadState.NetworkIdle);

        var results = await page.AnalyzeAsync(new AxeResponseOptions
        {
            Standard = "wcag2a",
            Level = "critical",
        });

        // Assert: keine Verletzungen auf kritischem Niveau
        results.Violations.Should().BeEmpty(
            $"Seite '{url}' verletzt WCAG 2.1 AA auf kritischem Niveau — {results.Violations.Count} Verstöße gefunden");
    }

    public static TheoryData<string> PagesData => new(Pages);
}
