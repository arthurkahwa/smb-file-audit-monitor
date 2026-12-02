using Serilog;
using Serilog.Core;
using Serilog.Events;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>
/// Brücke vom Serilog-Logger der Shared-Bibliothek in das Host-Logging: <c>Fatal</c> der Ledger-Verifikation wird zu <c>Critical</c>
/// (Spec 1b: „kritisches Serilog-Ereignis“).
/// </summary>
public static class LedgerLogging
{
    /// <summary>Erzeugt einen Serilog-Logger, der an <paramref name="target"/> weiterleitet.</summary>
    public static Serilog.ILogger CreateSerilogBridge(Microsoft.Extensions.Logging.ILogger target) =>
        new LoggerConfiguration().MinimumLevel.Verbose().WriteTo.Sink(new BridgeSink(target)).CreateLogger();

    private sealed class BridgeSink(Microsoft.Extensions.Logging.ILogger target) : ILogEventSink
    {
        private static readonly Dictionary<Microsoft.Extensions.Logging.LogLevel, Action<Microsoft.Extensions.Logging.ILogger, string, Exception?>> Writers =
            Enum.GetValues<Microsoft.Extensions.Logging.LogLevel>().ToDictionary(
                l => l,
                l => LoggerMessage.Define<string>(l, default, "{Message}"));

        public void Emit(LogEvent logEvent)
        {
            var level = Map(logEvent.Level);
            if (target.IsEnabled(level))
            {
                Writers[level](target, logEvent.RenderMessage(System.Globalization.CultureInfo.InvariantCulture), null);
            }
        }

        private static Microsoft.Extensions.Logging.LogLevel Map(LogEventLevel level) => level switch
        {
            LogEventLevel.Fatal => Microsoft.Extensions.Logging.LogLevel.Critical,
            LogEventLevel.Error => Microsoft.Extensions.Logging.LogLevel.Error,
            LogEventLevel.Warning => Microsoft.Extensions.Logging.LogLevel.Warning,
            LogEventLevel.Information => Microsoft.Extensions.Logging.LogLevel.Information,
            LogEventLevel.Debug => Microsoft.Extensions.Logging.LogLevel.Debug,
            _ => Microsoft.Extensions.Logging.LogLevel.Trace,
        };
    }
}
