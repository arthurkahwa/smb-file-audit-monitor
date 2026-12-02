using System.Text.RegularExpressions;
using System.Xml.Linq;
using Microsoft.Extensions.Configuration;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;

namespace SmbFileAuditMonitor.WatcherService.Tests.Hosting;

/// <summary>
/// Ausgelieferte Dateien des Watcher-Dienstes (#42): <c>appsettings.json</c> bindet gültig und enthält weder Geheimnisse
/// noch Domänen-, Host- oder SID-Werte; das App-Manifest erklärt <c>longPathAware</c>; das Projekt ist ein Dienst-Exe.
/// </summary>
public sealed partial class ServiceFilesTests
{
    private static readonly string ProjectDir = Path.Combine(RepoRoot(), "SmbFileAuditMonitor.WatcherService");

    private static string RepoRoot()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir is not null; dir = dir.Parent)
        {
            if (File.Exists(Path.Combine(dir.FullName, "SmbFileAuditMonitor.sln")))
                return dir.FullName;
        }
        throw new InvalidOperationException("Repository-Wurzel nicht gefunden.");
    }

    [Fact]
    public void Appsettings_BindetUndIstGueltig()
    {
        var config = new ConfigurationBuilder().AddJsonFile(Path.Combine(ProjectDir, "appsettings.json")).Build();

        var settings = config.Get<WatcherServiceSettings>();

        Assert.NotNull(settings);
        settings.Validate();
        Assert.Equal(30, settings.ServerIdentity.HeartbeatIntervalSeconds);
        Assert.Equal(10, settings.EventLogScrubSettings.ScrubIntervalMinutes);
        Assert.NotNull(config.GetSection("ConnectionStrings")["FileAudit"]);
    }

    [Fact]
    public void Appsettings_LiestGespeicherteEinstellungenPeriodisch_UndErfasstRechteaenderungen()
    {
        var config = new ConfigurationBuilder().AddJsonFile(Path.Combine(ProjectDir, "appsettings.json")).Build();

        Assert.Equal("60", config["StoredSettings:RefreshIntervalSeconds"]);
        Assert.Equal("true", config["CollectionEngine:WatchPermissionChanges"], ignoreCase: true);
    }

    [Fact]
    public void Program_UebernimmtGespeicherteEinstellungenOhneNeustart()
    {
        // Program.cs läuft nur unter Windows; geprüft wird die Verdrahtung (#43)
        var program = File.ReadAllText(Path.Combine(ProjectDir, "Program.cs"));

        Assert.Contains("new SqlWatcherSettingsReader(", program, StringComparison.Ordinal);
        Assert.Contains("new StoredSettingsRefreshService(", program, StringComparison.Ordinal);
        Assert.Contains("new WatcherSupervisor(", program, StringComparison.Ordinal);
        Assert.Contains("WatcherServiceSettings.Load(", program, StringComparison.Ordinal);
    }

    [Fact]
    public void Appsettings_EnthaeltKeineGeheimnisseUndKeineUmgebungswerte()
    {
        foreach (var file in Directory.GetFiles(ProjectDir, "appsettings*.json"))
        {
            var text = File.ReadAllText(file);
            Assert.DoesNotMatch(SecretPattern(), text);
            Assert.DoesNotMatch(SidPattern(), text);
            Assert.DoesNotContain(".local", text, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("ap-architekten", text, StringComparison.OrdinalIgnoreCase);

            var config = new ConfigurationBuilder().AddJsonFile(file).Build();
            Assert.True(string.IsNullOrEmpty(config["ConnectionStrings:FileAudit"]), $"{Path.GetFileName(file)}: Verbindung nur aus der Umgebung");
        }
    }

    [Fact]
    public void Manifest_ErklaertLongPathAware()
    {
        var manifest = XDocument.Load(Path.Combine(ProjectDir, "app.manifest"));

        var longPath = manifest.Descendants().Single(e => e.Name.LocalName == "longPathAware");
        Assert.Equal("true", longPath.Value.Trim(), ignoreCase: true);
    }

    [Fact]
    public void Projekt_IstDienstExeMitManifest()
    {
        var project = XDocument.Load(Path.Combine(ProjectDir, "SmbFileAuditMonitor.WatcherService.csproj"));
        string? Property(string name) => project.Descendants(name).SingleOrDefault()?.Value;

        Assert.Equal("Exe", Property("OutputType"));
        Assert.Equal("app.manifest", Property("ApplicationManifest"));
        Assert.Contains(project.Descendants("PackageReference"),
            p => (string?)p.Attribute("Include") == "Microsoft.Extensions.Hosting.WindowsServices");
    }

    [GeneratedRegex(@"(?i)(password|pwd|apikey|api_key|secret|token)\s*""?\s*[:=]")]
    private static partial Regex SecretPattern();

    [GeneratedRegex(@"(?i)S-1-5-21-\d+")]
    private static partial Regex SidPattern();
}
