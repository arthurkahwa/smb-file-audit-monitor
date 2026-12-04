using SmbFileAuditMonitor.E2ETests.Infrastructure;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Console;

/// <summary>axe (WCAG 2.1 AA) auf allen Seiten, im dunklen und hellen Schema; dazu Tastaturbedienung der Grundgerüste.</summary>
[Collection(ConsoleCollection.Name)]
public class AccessibilityTests(ConsoleTarget target, ITestOutputHelper output) : ConsoleTestBase(target, output)
{
    /// <summary>Alle vorhandenen Seiten der Konsole.</summary>
    public static readonly string[] Pages = ["/", "/Events", "/Servers", "/Shares", "/Operations", "/Security", "/Settings"];

    public static TheoryData<string, string> PagesAndThemes()
    {
        var data = new TheoryData<string, string>();
        foreach (var p in Pages)
        {
            data.Add(p, "dark");
            data.Add(p, "light");
        }

        return data;
    }

    [Theory]
    [MemberData(nameof(PagesAndThemes))]
    public async Task Seite_hat_keine_kritischen_axe_Befunde(string path, string theme)
    {
        var page = await OpenAsync(path, theme: theme);
        await page.WaitForTimeoutAsync(1000); // per Skript nachgeladene Inhalte
        var name = (path == "/" ? "dashboard" : path.Trim('/').ToLowerInvariant()) + "-" + theme;
        await AssertAccessibleAsync(page, name);
    }

    [Fact]
    public async Task Sprunglink_fuehrt_per_Tastatur_zum_Inhalt()
    {
        var page = await OpenAsync("/Events");
        await page.Keyboard.PressAsync("Tab");
        Assert.Equal("Zum Inhalt springen", (await page.EvaluateAsync<string>("() => document.activeElement.textContent")).Trim());
        await page.Keyboard.PressAsync("Enter");
        Assert.Equal("inhalt", await page.EvaluateAsync<string>("() => document.activeElement.id"));
    }

    [Fact]
    public async Task Schema_Umschalter_ist_per_Tastatur_bedienbar_und_meldet_den_Zustand()
    {
        var page = await OpenAsync("/");
        var before = await page.GetAttributeAsync("html", "data-theme");
        await page.FocusAsync("#themeBtn");
        await page.Keyboard.PressAsync("Enter");
        var after = await page.GetAttributeAsync("html", "data-theme");
        Assert.NotEqual(before, after);
        Assert.NotNull(await page.GetAttributeAsync("#themeBtn", "aria-pressed"));
    }
}
