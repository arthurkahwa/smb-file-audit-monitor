using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Tests.Events;

/// <summary>Wasserzeichen-Verhalten des Ledger-Tails (nur neue Zeilen, begrenzte Batches, kein Verlust bei Fehlern).</summary>
public sealed class LedgerTailerTests
{
    private static LedgerTailer Tailer(int batch = 3) =>
        new(Options.Create(new EventFeedOptions { BatchSize = batch, SettleMs = 0 }), TimeProvider.System);

    private sealed class Sink
    {
        public List<long> Ids { get; } = [];

        public bool Fail { get; set; }

        public Task Publish(IReadOnlyList<EventDto> rows, CancellationToken ct)
        {
            if (Fail)
            {
                throw new InvalidOperationException("push-fehler");
            }

            Ids.AddRange(rows.Select(r => r.Id));
            return Task.CompletedTask;
        }
    }

    [Fact]
    public async Task Erster_Lauf_setzt_nur_das_Wasserzeichen_und_sendet_keine_Historie()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1), FakeLedger.Row(2));
        var sink = new Sink();
        var tailer = Tailer();

        var n = await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        Assert.Equal(0, n);
        Assert.Empty(sink.Ids);
        Assert.Equal(2, tailer.Watermark);
    }

    [Fact]
    public async Task Neue_Zeilen_werden_einmal_in_Reihenfolge_gesendet()
    {
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        var sink = new Sink();
        var tailer = Tailer();
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        ledger.Add(FakeLedger.Row(2), FakeLedger.Row(3));

        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        Assert.Equal([2L, 3], sink.Ids.ToArray());
        Assert.Equal(3, tailer.Watermark);
    }

    [Fact]
    public async Task Batchgroesse_begrenzt_und_Rest_folgt_im_naechsten_Lauf()
    {
        var ledger = new FakeLedger();
        var sink = new Sink();
        var tailer = Tailer(batch: 3);
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        ledger.Add(Enumerable.Range(1, 7).Select(i => FakeLedger.Row(i)).ToArray());

        var first = await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        var second = await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        var third = await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        Assert.Equal([3, 3, 1], new[] { first, second, third });
        Assert.Equal([1L, 2, 3, 4, 5, 6, 7], sink.Ids.ToArray());
    }

    [Fact]
    public async Task Fehler_beim_Senden_laesst_das_Wasserzeichen_stehen()
    {
        var ledger = new FakeLedger();
        var sink = new Sink();
        var tailer = Tailer();
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        ledger.Add(FakeLedger.Row(1));
        sink.Fail = true;

        await Assert.ThrowsAsync<InvalidOperationException>(() => tailer.PollAsync(ledger, sink.Publish, CancellationToken.None));
        sink.Fail = false;
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        Assert.Equal([1L], sink.Ids.ToArray());
    }

    [Fact]
    public void Optionen_werden_auf_sichere_Grenzen_gezwungen()
    {
        var o = new EventFeedOptions { PollIntervalMs = 1, BatchSize = 1_000_000, SettleMs = -5, ReplayMax = 0 }.Normalized();

        Assert.True(o.PollIntervalMs >= EventFeedOptions.MinPollIntervalMs);
        Assert.Equal(EventFeedOptions.MaxBatchSize, o.BatchSize);
        Assert.Equal(0, o.SettleMs);
        Assert.True(o.ReplayMax >= 1);
    }

    [Fact]
    public async Task Geaenderte_Stapelgroesse_gilt_ab_dem_naechsten_Lauf()
    {
        var current = new EventFeedOptions { BatchSize = 3, SettleMs = 0 };
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        var sink = new Sink();
        var tailer = new LedgerTailer(() => current, TimeProvider.System);
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        ledger.Add(FakeLedger.Row(2), FakeLedger.Row(3), FakeLedger.Row(4));

        current = new EventFeedOptions { BatchSize = 1, SettleMs = 0 };
        var n = await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        Assert.Equal(1, n);
        Assert.Equal([2L], sink.Ids.ToArray());
    }

    // Spec 8.3: Trace-Abschnitt „Benachrichtigung → SignalR“ (Issue #30)
    [Fact]
    public async Task Versand_startet_Span_mit_Anzahl_der_Ereignisse()
    {
        var stopped = new System.Collections.Concurrent.ConcurrentBag<System.Diagnostics.Activity>();
        using var listener = new System.Diagnostics.ActivityListener
        {
            ShouldListenTo = s => s.Name == SmbFileAuditMonitor.Shared.Telemetry.AuditTelemetry.SourceName,
            Sample = (ref System.Diagnostics.ActivityCreationOptions<System.Diagnostics.ActivityContext> _) =>
                System.Diagnostics.ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = stopped.Add,
        };
        System.Diagnostics.ActivitySource.AddActivityListener(listener);
        var ledger = new FakeLedger().Add(FakeLedger.Row(1));
        var sink = new Sink();
        var tailer = Tailer();
        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);
        ledger.Add(FakeLedger.Row(2), FakeLedger.Row(3));

        await tailer.PollAsync(ledger, sink.Publish, CancellationToken.None);

        var span = Assert.Single(stopped, a => a.OperationName == "eventfeed.publish");
        Assert.Equal(2, span.GetTagItem("event.count"));
    }
}
