using Microsoft.Extensions.Logging;
using SmbFileAuditMonitor.WebApp.Ledger;

namespace SmbFileAuditMonitor.WebApp.Tests.Ledger;

/// <summary>Das Fatal-Ereignis der Ledger-Verifikation (Serilog) muss als Critical im Host-Log ankommen.</summary>
public sealed class SerilogBridgeTests
{
    private sealed class Capture : ILogger
    {
        public List<(LogLevel Level, string Message)> Entries { get; } = [];

        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

        public bool IsEnabled(LogLevel logLevel) => true;

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Entries.Add((logLevel, formatter(state, exception)));
    }

    [Theory]
    [InlineData("Fatal", LogLevel.Critical)]
    [InlineData("Error", LogLevel.Error)]
    [InlineData("Information", LogLevel.Information)]
    public void Ereignisse_werdenMitPassendemLevelWeitergegeben(string level, LogLevel expected)
    {
        var target = new Capture();
        var serilog = LedgerLogging.CreateSerilogBridge(target);

        switch (level)
        {
            case "Fatal": serilog.Fatal("Alarm {Detail}", "x"); break;
            case "Error": serilog.Error("Alarm {Detail}", "x"); break;
            default: serilog.Information("Alarm {Detail}", "x"); break;
        }

        var entry = Assert.Single(target.Entries);
        Assert.Equal(expected, entry.Level);
        Assert.Equal("Alarm \"x\"", entry.Message);
    }
}
