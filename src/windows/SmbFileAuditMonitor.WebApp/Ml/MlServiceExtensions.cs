using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.ML;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Registrierung von ML-Endpunkten und Bewertungsdienst (Issue #33/#70).</summary>
public static class MlServiceExtensions
{
    /// <summary>Dashboard-Abfrage, Bewertungsspeicher, Laufzeitzustand und Hintergrunddienst.</summary>
    public static IServiceCollection AddMlDashboard(this IServiceCollection services, IConfiguration configuration)
    {
        var connection = configuration.GetConnectionString("FileAudit") ?? "";
        services.AddOptions<MlSettings>().Bind(configuration.GetSection(MlSettings.SectionName));
        services.AddScoped<IMlDashboardQuery, EfMlDashboardQuery>();
        services.AddSingleton<IMlScoringStore>(new SqlMlScoringStore(connection));
        services.AddSingleton<MlRuntimeState>();
        services.AddSingleton(sp => new MlModelLocation(
            sp.GetRequiredService<IOptionsMonitor<MlSettings>>().CurrentValue.ModelDirectory,
            sp.GetRequiredService<IHostEnvironment>().ContentRootPath));
        services.AddSingleton<MlScoringCoordinator>(sp => ActivatorUtilities.CreateInstance<MlScoringCoordinator>(sp, ModelDirectoryGuards.ForCurrentPlatform()));
        services.AddHostedService<MlScoringHostedService>();
        return services;
    }
}

/// <summary>
/// Taktgeber der ML-Bewertung (Spec Component 2 „Batch training“ / „Real-time scoring“, zentral in der Web-App):
/// wartet <see cref="StartDelay"/>, lädt das aktive Modell und führt dann alle <c>MlSettings:ScoringIntervalSeconds</c>
/// (oder sofort bei angefordertem Neutraining) einen Zyklus aus. Fehler werden ohne Personenbezug protokolliert und
/// beenden den Dienst nicht.
/// </summary>
public sealed partial class MlScoringHostedService(
    MlScoringCoordinator coordinator,
    MlRuntimeState state,
    IOptionsMonitor<MlSettings> settings,
    TimeProvider time,
    ILogger<MlScoringHostedService> log) : BackgroundService
{
    /// <summary>Wartezeit nach dem Start (Web-App zuerst bedienbereit).</summary>
    public static readonly TimeSpan StartDelay = TimeSpan.FromSeconds(30);

    /// <inheritdoc />
    protected override async Task ExecuteAsync(CancellationToken stoppingToken)
    {
        if (!settings.CurrentValue.EnableRealTimeScoring)
        {
            LogDisabled(log);
            return;
        }

        try
        {
            await Task.Delay(StartDelay, time, stoppingToken).ConfigureAwait(false);
            var initialized = false;
            while (!stoppingToken.IsCancellationRequested)
            {
                try
                {
                    if (!initialized)
                    {
                        await coordinator.InitializeAsync(stoppingToken).ConfigureAwait(false);
                        initialized = true;
                    }

                    await coordinator.RunCycleAsync(stoppingToken).ConfigureAwait(false);
                }
                catch (Exception ex) when (ex is not OperationCanceledException)
                {
                    // Nur der Typ, nie die Meldung: sie könnte SQL-Parameterwerte oder Pfade enthalten
                    state.Update(s => s with { LastError = ex.GetType().Name });
                    LogCycleFailed(log, ex.GetType().Name);
                }

                var interval = TimeSpan.FromSeconds(Math.Clamp(settings.CurrentValue.ScoringIntervalSeconds, 5, 3600));
                await Task.WhenAny(Task.Delay(interval, time, stoppingToken), state.WaitForRequestAsync(stoppingToken)).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // Herunterfahren
        }
    }

    [LoggerMessage(Level = LogLevel.Information, Message = "ML-Bewertung deaktiviert (MlSettings:EnableRealTimeScoring = false).")]
    private static partial void LogDisabled(ILogger logger);

    [LoggerMessage(Level = LogLevel.Error, Message = "ML-Bewertungszyklus fehlgeschlagen ({ErrorType}); nächster Versuch im nächsten Takt.")]
    private static partial void LogCycleFailed(ILogger logger, string errorType);
}
