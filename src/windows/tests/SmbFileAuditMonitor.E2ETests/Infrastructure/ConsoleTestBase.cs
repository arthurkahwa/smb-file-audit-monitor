using System.Text.Json;
using Deque.AxeCore.Commons;
using Deque.AxeCore.Playwright;
using Microsoft.Playwright;
using Xunit.Abstractions;

namespace SmbFileAuditMonitor.E2ETests.Infrastructure;

/// <summary>
/// Grundlage der Browser-Tests: öffnet Seiten in eigenem Kontext, sammelt Skriptfehler und führt axe (WCAG 2.1 AA) aus.
/// Kritische axe-Befunde lassen den Test scheitern (Abnahmekriterium #36); ernste werden protokolliert und im
/// Artefaktordner abgelegt.
/// </summary>
public abstract class ConsoleTestBase(ConsoleTarget target, ITestOutputHelper output) : IAsyncLifetime
{
    private static readonly JsonSerializerOptions Indented = new() { WriteIndented = true };
    private static readonly string[] AxeTags = ["wcag2a", "wcag2aa", "wcag21a", "wcag21aa"];
    private readonly List<IBrowserContext> _contexts = [];

    protected ConsoleTarget Target { get; } = target;

    protected ITestOutputHelper Output { get; } = output;

    /// <summary>Unbehandelte Skriptfehler aller in diesem Test geöffneten Seiten.</summary>
    protected List<string> PageErrors { get; } = [];

    public Task InitializeAsync() => Task.CompletedTask;

    public async Task DisposeAsync()
    {
        foreach (var c in _contexts)
        {
            await c.DisposeAsync();
        }
    }

    /// <summary>Öffnet <paramref name="path"/> angemeldet und wartet, bis das Netzwerk ruht.</summary>
    protected async Task<IPage> OpenAsync(string path, TestRole role = TestRole.Admin, string theme = "dark")
    {
        var context = await Target.NewContextAsync(role);
        _contexts.Add(context);
        await context.AddInitScriptAsync($"try {{ localStorage.setItem('sfam-theme', '{theme}'); }} catch (e) {{}}");
        var page = await context.NewPageAsync();
        page.PageError += (_, error) => PageErrors.Add($"{path}: {error}");
        page.Console += (_, message) =>
        {
            if (message.Type is "error" or "warning")
            {
                Output.WriteLine($"Browser-Konsole {path} [{message.Type}]: {message.Text}");
            }
        };
        // Nicht auf „networkidle“ warten: Live-Feed (SignalR) und Abfragen im Intervall halten das Netz nie ruhig
        var response = await page.GotoAsync(path, new PageGotoOptions { WaitUntil = WaitUntilState.Load });
        Assert.True(response is { Ok: true }, $"{path} lieferte HTTP {response?.Status}");
        return page;
    }

    /// <summary>Führt axe aus; scheitert bei kritischen Befunden.</summary>
    protected async Task AssertAccessibleAsync(IPage page, string name)
    {
        var result = await page.RunAxe(new AxeRunOptions { RunOnly = new RunOnlyOptions { Type = "tag", Values = [.. AxeTags] } });
        Directory.CreateDirectory(E2ESettings.ArtifactDirectory);
        var file = Path.Combine(E2ESettings.ArtifactDirectory, $"axe-{name}.json");
        await File.WriteAllTextAsync(file, JsonSerializer.Serialize(result.Violations.Select(v => new
        {
            v.Id, v.Impact, v.Help, v.HelpUrl, Nodes = v.Nodes.Select(n => new { Target = n.Target?.ToString(), n.Html }),
        }), Indented));

        foreach (var v in result.Violations)
        {
            Output.WriteLine($"axe {name}: [{v.Impact}] {v.Id}: {v.Help} ({v.Nodes.Length} Knoten)");
        }

        var critical = result.Violations.Where(v => v.Impact == "critical").ToList();
        Assert.True(critical.Count == 0,
            $"axe {name}: kritische Befunde: {string.Join("; ", critical.Select(v => $"{v.Id} ({string.Join(", ", v.Nodes.Select(n => n.Target?.ToString()))})"))}");
    }

    /// <summary>Speichert einen Screenshot im Artefaktordner.</summary>
    protected static async Task ScreenshotAsync(IPage page, string name)
    {
        Directory.CreateDirectory(E2ESettings.ArtifactDirectory);
        await page.ScreenshotAsync(new PageScreenshotOptions { Path = Path.Combine(E2ESettings.ArtifactDirectory, name + ".png"), FullPage = true });
    }

    /// <summary>Wartet, bis die Tabelle <paramref name="tbody"/> genau <paramref name="count"/> Zeilen hat.</summary>
    protected static Task WaitForRowsAsync(IPage page, string tbody, int count) =>
        page.WaitForFunctionAsync("([sel, n]) => document.querySelectorAll(sel + ' tr').length === n", new object[] { tbody, count });
}
