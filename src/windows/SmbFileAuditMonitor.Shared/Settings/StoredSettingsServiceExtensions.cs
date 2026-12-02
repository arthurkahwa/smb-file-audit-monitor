using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace SmbFileAuditMonitor.Shared.Settings;

/// <summary>DI-Anbindung der gespeicherten Einstellungen an <c>IOptionsMonitor</c> (Issue #43).</summary>
public static class StoredSettingsServiceExtensions
{
    /// <summary>Standardintervall der Aktualisierung.</summary>
    public static readonly TimeSpan DefaultRefreshInterval = TimeSpan.FromSeconds(30);

    /// <summary>Registriert Stand, Leser und Aktualisierungsdienst.</summary>
    /// <param name="services">Dienste.</param>
    /// <param name="reader">Zugriff auf die Ablage.</param>
    /// <param name="logger">Serilog-Logger für Warnungen.</param>
    /// <param name="interval">Abfrageintervall.</param>
    public static IServiceCollection AddStoredSettings(
        this IServiceCollection services,
        Func<IServiceProvider, IStoredSettingsReader> reader,
        Func<IServiceProvider, Serilog.ILogger> logger,
        TimeSpan interval)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(reader);
        ArgumentNullException.ThrowIfNull(logger);
        services.AddSingleton<StoredSettingsSnapshot>();
        services.AddSingleton(sp => new StoredSettingsRefresher(reader(sp), sp.GetRequiredService<StoredSettingsSnapshot>(), logger(sp)));
        services.AddSingleton<IHostedService>(sp => new StoredSettingsRefreshService(
            sp.GetRequiredService<StoredSettingsRefresher>(), sp.GetService<TimeProvider>() ?? TimeProvider.System, interval));
        return services;
    }

    /// <summary>
    /// Überlagert die Optionen <typeparamref name="TOptions"/> mit den gespeicherten Werten unter <paramref name="section"/>
    /// (leer = Wurzel) und meldet jede Änderung an <c>IOptionsMonitor</c>. Nicht gespeicherte Werte kommen weiter aus der
    /// Konfiguration.
    /// </summary>
    public static IServiceCollection AddStoredSettingsOverlay<TOptions>(this IServiceCollection services, string section)
        where TOptions : class
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentNullException.ThrowIfNull(section);
        services.AddSingleton<IPostConfigureOptions<TOptions>>(sp =>
            new OverlayPostConfigure<TOptions>(sp.GetRequiredService<StoredSettingsSnapshot>(), section));
        services.AddSingleton<IOptionsChangeTokenSource<TOptions>>(sp =>
            new OverlayChangeTokenSource<TOptions>(sp.GetRequiredService<StoredSettingsSnapshot>()));
        return services;
    }

    /// <summary>Bindet die gespeicherten Werte auf ein bereits aus der Konfiguration gebundenes Objekt.</summary>
    public static void ApplyTo(this StoredSettingsSnapshot snapshot, object target, string section = "")
    {
        ArgumentNullException.ThrowIfNull(snapshot);
        ArgumentNullException.ThrowIfNull(target);
        var configuration = snapshot.Configuration;
        (section.Length == 0 ? configuration : configuration.GetSection(section)).Bind(target);
    }

    private sealed class OverlayPostConfigure<TOptions>(StoredSettingsSnapshot snapshot, string section) : IPostConfigureOptions<TOptions>
        where TOptions : class
    {
        public void PostConfigure(string? name, TOptions options)
        {
            if (name == Options.DefaultName)
                snapshot.ApplyTo(options, section);
        }
    }

    private sealed class OverlayChangeTokenSource<TOptions>(StoredSettingsSnapshot snapshot) : IOptionsChangeTokenSource<TOptions>
    {
        public string? Name => Options.DefaultName;

        public IChangeToken GetChangeToken() => snapshot.GetChangeToken();
    }
}
