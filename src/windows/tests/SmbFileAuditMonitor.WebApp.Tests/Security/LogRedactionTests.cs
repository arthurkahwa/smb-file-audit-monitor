#pragma warning disable CA1848, CA2254, CA1873 // Testcode: direkte Logger-Aufrufe sind hier gewollt
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using SmbFileAuditMonitor.WebApp.Hosting;

namespace SmbFileAuditMonitor.WebApp.Tests.Security;

/// <summary>Host-Logs der WebApp dürfen keine Klaridentität enthalten (Issue #62, Spec 10.9).</summary>
public sealed class LogRedactionTests
{
    private sealed class CaptureProvider : ILoggerProvider, ISupportExternalScope
    {
        public List<(string Message, string? Exception)> Entries { get; } = [];

        public ILogger CreateLogger(string categoryName) => new CaptureLogger(this);

        public void SetScopeProvider(IExternalScopeProvider scopeProvider)
        {
        }

        public void Dispose()
        {
        }

        private sealed class CaptureLogger(CaptureProvider owner) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;

            public bool IsEnabled(LogLevel logLevel) => true;

            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                owner.Entries.Add((formatter(state, exception), exception?.ToString()));
        }
    }

    private static (ILogger Logger, CaptureProvider Sink) Build()
    {
        var sink = new CaptureProvider();
        var services = new ServiceCollection();
        services.AddLogging(b => b.AddProvider(sink));
        services.AddIdentityRedactingLogging();
        var logger = services.BuildServiceProvider().GetRequiredService<ILoggerFactory>().CreateLogger("t");
        return (logger, sink);
    }

    [Fact]
    public void Nachricht_wirdGeschwaerzt()
    {
        var (logger, sink) = Build();

        logger.LogWarning(@"Anmeldung von {User} bei LAB\alice und alice@lab.local fehlgeschlagen", "x");

        var entry = Assert.Single(sink.Entries);
        Assert.DoesNotContain("alice", entry.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("[geschwärzt]", entry.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void Ausnahme_wirdGeschwaerzt_TypBleibtErhalten()
    {
        var (logger, sink) = Build();

        logger.LogError(new InvalidOperationException(@"Bind für LAB\alice (S-1-5-21-1-2-3-1104) gescheitert"), "Fehler");

        var entry = Assert.Single(sink.Entries);
        Assert.DoesNotContain("alice", entry.Exception!, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("S-1-5-21", entry.Exception!, StringComparison.Ordinal);
        Assert.Contains("InvalidOperationException", entry.Exception!, StringComparison.Ordinal);
    }

    [Fact]
    public void HarmloserText_bleibtUnveraendert()
    {
        var (logger, sink) = Build();

        logger.LogInformation("Ledger geprüft: {Count} Blöcke", 12);

        Assert.Equal("Ledger geprüft: 12 Blöcke", Assert.Single(sink.Entries).Message);
    }
}
