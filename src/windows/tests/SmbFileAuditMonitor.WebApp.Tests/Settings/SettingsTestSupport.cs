using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.WebApp.Settings;
using SmbFileAuditMonitor.WebApp.Tests.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Settings;

/// <summary>Fake-Ablage der Einstellungen (Speicher statt SQL); merkt sich jeden Schreibaufruf.</summary>
internal sealed class FakeSettingsStore : ISettingsStore
{
    private static readonly DateTime Changed = new(2026, 3, 1, 12, 0, 0, DateTimeKind.Utc);

    public Dictionary<string, StoredSetting> Rows { get; } = new(StringComparer.Ordinal);

    public List<(IReadOnlyDictionary<string, string?> Values, string Actor, string? SourceIp)> Calls { get; } = [];

    public Task<IReadOnlyDictionary<string, StoredSetting>> GetAllAsync(CancellationToken cancellationToken) =>
        Task.FromResult<IReadOnlyDictionary<string, StoredSetting>>(new Dictionary<string, StoredSetting>(Rows));

    public Task<IReadOnlyList<SettingChange>> ApplyAsync(
        IReadOnlyDictionary<string, string?> values, string actor, string? sourceIp, CancellationToken cancellationToken)
    {
        Calls.Add((values, actor, sourceIp));
        var changes = new List<SettingChange>();
        foreach (var (key, value) in values)
        {
            var old = Rows.TryGetValue(key, out var row) ? row.Value : null;
            if (old == value)
            {
                continue;
            }

            if (value is null)
            {
                Rows.Remove(key);
            }
            else
            {
                Rows[key] = new StoredSetting(value, actor, Changed);
            }

            changes.Add(new SettingChange(key, old, value));
        }

        return Task.FromResult<IReadOnlyList<SettingChange>>(changes);
    }
}

/// <summary>Testinstanz der WebApp mit Fake-Ablage statt SQL.</summary>
internal static class SettingsTestApp
{
    public static WebApplicationFactory<Program> Create(FakeSettingsStore store, Dictionary<string, string?>? settings = null) =>
        EventsTestApp.Create(new FakeLedger(), settings).WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<ISettingsStore>();
            s.AddSingleton<ISettingsStore>(store);
        }));
}
