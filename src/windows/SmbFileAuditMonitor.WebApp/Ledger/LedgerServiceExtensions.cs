using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.Shared.Telemetry;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Registrierung von Ledger-Verifikation, WORM-Digests und Dead-Letter-Übersicht (Issue #28).</summary>
public static class LedgerServiceExtensions
{
    private const string ConnectionName = "FileAudit";

    /// <summary>Quellen, Dienste und Meldekanal; die Hintergrunddienste laufen nur bei vollständiger Konfiguration.</summary>
    public static IServiceCollection AddLedgerVerification(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<LedgerOptions>().Bind(configuration.GetSection(LedgerOptions.SectionName))
            .PostConfigure(o =>
            {
                // Ohne ausdrückliche Angabe nur aktiv, wenn Datenbank und WORM-Ziel gesetzt sind
                o.Enabled ??= !string.IsNullOrWhiteSpace(configuration.GetConnectionString(ConnectionName))
                              && !string.IsNullOrWhiteSpace(o.DigestStorageTarget);
            });
        services.AddSingleton<LedgerState>();
        services.AddSingleton<ILedgerVerifyTrigger, LedgerVerifyTrigger>();

        services.AddSingleton<ILedgerDigestSource>(_ => new SqlLedgerDigestSource(Connection(configuration)));
        services.AddSingleton<ILedgerVerifier>(_ => new SqlLedgerVerifier(Connection(configuration)));
        services.AddSingleton<ILedgerVerificationStore>(sp => new MeteredLedgerVerificationStore(
            new SqlLedgerVerificationStore(Connection(configuration)), sp.GetRequiredService<AuditMetrics>()));
        services.AddSingleton<IDigestStore>(sp => new FileDigestStore(sp.GetRequiredService<IOptions<LedgerOptions>>().Value.DigestStorageTarget));
        services.AddSingleton<ILedgerAlertSink, SignalRLedgerAlertSink>();
        services.AddSingleton<LedgerDigestPublisher>();
        services.AddSingleton(sp => new LedgerVerificationRunner(
            sp.GetRequiredService<IDigestStore>(),
            sp.GetRequiredService<ILedgerVerifier>(),
            sp.GetRequiredService<ILedgerVerificationStore>(),
            sp.GetRequiredService<ILedgerAlertSink>(),
            sp.GetRequiredService<TimeProvider>(),
            LedgerLogging.CreateSerilogBridge(sp.GetRequiredService<ILoggerFactory>().CreateLogger<LedgerVerificationRunner>())));

        services.AddScoped<IDeadLetterOverviewQuery, EfDeadLetterOverviewQuery>();
        services.AddHostedService<LedgerDigestService>();
        services.AddHostedService<LedgerVerificationService>();
        return services;
    }

    private static string Connection(IConfiguration configuration) =>
        configuration.GetConnectionString(ConnectionName) ?? string.Empty;
}
