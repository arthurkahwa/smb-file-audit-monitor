using System.Net;
using System.Net.Sockets;
using System.Reflection;
using Serilog;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Logging;
using SmbFileAuditMonitor.Shared.Settings;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.Shared.Watcher;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;
using SmbFileAuditMonitor.WatcherService.Adapters;
using SmbFileAuditMonitor.WatcherService.Hosting;

// Watcher-Dienst (#42): nur unter Windows lauffähig, baut aber auf jeder Plattform.
if (!OperatingSystem.IsWindows())
{
    Console.Error.WriteLine("Der Watcher-Dienst läuft nur unter Windows (Security-Log, FileSystemWatcher, DPAPI).");
    return 2;
}

var builder = Host.CreateApplicationBuilder(args);
builder.Services.AddWindowsService(options => options.ServiceName = "SmbFileAuditMonitor");

var settings = builder.Configuration.Get<WatcherServiceSettings>() ?? new WatcherServiceSettings();
settings.Validate();

// Daten- und Protokollverzeichnis vor jedem Schreibzugriff mit restriktiver ACL sichern (zu offen: kein Start)
var directoryGuard = WindowsDataDirectoryGuard.Create();
directoryGuard.EnsureSecure(settings.Paths.DataDirectory!);
var logDirectory = settings.LogDirectoryPath;
directoryGuard.EnsureSecure(logDirectory);
Log.Logger = new LoggerConfiguration()
    .ReadFrom.Configuration(builder.Configuration)
    .WithIdentityRedaction()
    .WriteTo.File(Path.Combine(logDirectory, "watcher-.log"), formatProvider: System.Globalization.CultureInfo.InvariantCulture,
        rollingInterval: RollingInterval.Day, retainedFileCountLimit: 30)
    .CreateLogger();
builder.Services.AddSerilog();

try
{
    var secrets = new DpapiSecretStore(DpapiSecretStore.DefaultDirectory);
    var instanceId = InstanceIdFile.LoadOrCreate(settings.InstanceIdPath, Guid.NewGuid);
    var identity = new WatcherIdentity(instanceId, Environment.MachineName,
        string.IsNullOrWhiteSpace(settings.ServerIdentity.DisplayName) ? null : settings.ServerIdentity.DisplayName,
        Assembly.GetExecutingAssembly().GetName().Version?.ToString(), LocalIpAddress());
    var configuredConnection = builder.Configuration.GetConnectionString("FileAudit");

    // Metriken (Spec Component 8.2, #54): ein Meter für alle Sitzungen; Export per OTLP nur mit Telemetry:OtlpEndpoint
    var metrics = new AuditMetrics();
    if (!builder.Services.AddWatcherTelemetry(builder.Configuration))
        Log.Information("Kein OTLP-Endpunkt konfiguriert; Metriken und Traces werden nicht exportiert.");

    // Gespeicherte Einstellungen der Einstellungsseite (#43): erster Stand vor dem Aufbau, danach periodisch. Ist die
    // Datenbank nicht erreichbar, gilt die statische Konfiguration bzw. der letzte bekannte Stand.
    var stored = new StoredSettingsSnapshot();
    var refresher = new StoredSettingsRefresher(
        new SqlWatcherSettingsReader(WatcherConnectionString.Build(configuredConnection, secrets)), stored, Log.Logger);
    using (var initialLoad = new CancellationTokenSource(StoredSettingsRefreshService.InitialLoadTimeout))
    {
        try
        {
            await refresher.RefreshAsync(initialLoad.Token).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            Log.Warning("Gespeicherte Einstellungen nicht rechtzeitig gelesen; es gilt die statische Konfiguration.");
        }
    }

    WatcherRuntime Build(WatcherServiceSettings effective) => WatcherComposition.Build(effective, configuredConnection, secrets,
        new WatcherPlatform(
            new WindowsCapturePlatform(TimeProvider.System, effective.CollectionEngine.EnableFileShareAuditing),
            new NetShareResolver(), new FileSecuritySaclReader(), new AuditpolProcessRunner(),
            directoryGuard),
        identity, TimeProvider.System, Log.Logger, metrics);

    WatcherRuntime runtime;
    try
    {
        runtime = Build(WatcherServiceSettings.Load(builder.Configuration, stored));
    }
    catch (Exception ex) when (stored.Values.Count > 0 && ex is InvalidOperationException or ArgumentException)
    {
        // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53)
        Log.Error("Watcher mit gespeicherten Einstellungen nicht aufbaubar ({Error}); es gilt die statische Konfiguration.",
            SqlErrorDescription.Describe(ex));
        runtime = Build(settings);
    }

    var refreshSeconds = Math.Clamp(builder.Configuration.GetValue("StoredSettings:RefreshIntervalSeconds", 60), 5, 3600);
    builder.Services.AddSingleton(stored);
    builder.Services.AddSingleton(refresher);
    builder.Services.AddSingleton<IHostedService>(new StoredSettingsRefreshService(refresher, TimeProvider.System, TimeSpan.FromSeconds(refreshSeconds)));
    builder.Services.AddSingleton(new WatcherSupervisor(runtime, builder.Configuration, stored, Build, Log.Logger));
    builder.Services.AddHostedService<WatcherWorker>();
    builder.Services.Configure<HostOptions>(o => o.ShutdownTimeout = settings.HostShutdownTimeout);

    return await WatcherServiceRunner.RunAsync(builder.Build(), Log.Logger).ConfigureAwait(false);
}
catch (Exception ex)
{
    // Nur Typ und SQL-Fehlerangaben, nie der Meldungstext (#53): er kann Pfade, Konto- oder Benutzernamen enthalten
    Log.Fatal("Watcher-Dienst konnte nicht starten: {Error}", SqlErrorDescription.Describe(ex));
    return 1;
}
finally
{
    await Log.CloseAndFlushAsync().ConfigureAwait(false);
}

static string? LocalIpAddress()
{
    try
    {
        return Dns.GetHostAddresses(Dns.GetHostName())
            .FirstOrDefault(a => a.AddressFamily == AddressFamily.InterNetwork && !IPAddress.IsLoopback(a))?.ToString();
    }
    catch (SocketException)
    {
        return null;
    }
}
