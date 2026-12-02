using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>
/// Puffer zwischen <c>EventLogWatcher</c>-Callback und Pipeline: parst, leitet jedes Ergebnis an den Beobachter
/// (Lückenerkennung, 5145-Anreicherung, Dead-Letter) und reicht nur Dateizugriffe an die Korrelation weiter.
/// </summary>
public class SecurityEventQueueTests
{
    private static readonly DateTime Now = new(2026, 10, 19, 8, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Alice = new("S-1-5-21-1-2-3-1104", @"LAB\alice");

    private readonly ScriptedParser _parser = new();
    private readonly RecordingObserver _observer = new();

    private SecurityEventQueue Create(int capacity = 8) => new(_parser, capacity, _observer);

    private static FileAccessParsed Access(long recordId) =>
        new(new SecurityAuditEvent(4663, $@"D:\Shares\Finance\{recordId}.txt", 0x2, Alice, Now), recordId, "0x4ac", "File", null);

    [Fact]
    public async Task Dateizugriff_wird_weitergereicht_und_beobachtet()
    {
        var queue = Create();
        var parsed = _parser.Returns("<a/>", Access(10));

        await queue.PostAsync("<a/>", CancellationToken.None);
        queue.Complete();

        Assert.Equal([parsed.Event], await ReadAll(queue));
        Assert.Equal([parsed], _observer.Results);
    }

    [Fact]
    public async Task Position_wird_mit_dem_Ereignis_geliefert()
    {
        var queue = Create();
        var parsed = _parser.Returns("<a/>", Access(10));
        var bookmark = new object();

        await queue.PostAsync("<a/>", bookmark, CancellationToken.None);
        queue.Complete();

        var list = new List<PositionedSecurityEvent>();
        await foreach (var e in queue.ReadPositionedAsync(CancellationToken.None))
            list.Add(e);
        Assert.Equal([new PositionedSecurityEvent(parsed.Event, bookmark)], list);
    }

    [Fact]
    public async Task Freigabezugriff_5145_geht_nur_an_den_Beobachter()
    {
        var queue = Create();
        var share = _parser.Returns("<s/>", new ShareAccessParsed("192.168.2.50", 50123, @"\\*\folderwatcher", null, "a.txt", 0x2, Alice, Now, 11));

        await queue.PostAsync("<s/>", CancellationToken.None);
        queue.Complete();

        Assert.Empty(await ReadAll(queue));
        Assert.Equal([share], _observer.Results);
    }

    [Fact]
    public async Task Parserfehler_geht_nur_an_den_Beobachter()
    {
        var queue = Create();
        var failed = _parser.Returns("<x/>", new ParseFailed(4663, 12, "Feld AccessMask fehlt"));

        await queue.PostAsync("<x/>", CancellationToken.None);
        queue.Complete();

        Assert.Empty(await ReadAll(queue));
        Assert.Equal([failed], _observer.Results);
    }

    [Fact]
    public async Task Voller_Puffer_wartet_statt_zu_verwerfen()
    {
        var queue = Create(capacity: 1);
        _parser.Returns("<1/>", Access(1));
        _parser.Returns("<2/>", Access(2));

        await queue.PostAsync("<1/>", CancellationToken.None);
        var second = queue.PostAsync("<2/>", CancellationToken.None).AsTask();
        await Task.Delay(50);
        Assert.False(second.IsCompleted);

        await using var reader = queue.ReadAllAsync(CancellationToken.None).GetAsyncEnumerator();
        Assert.True(await reader.MoveNextAsync());
        Assert.Equal(1, RecordOf(reader.Current));
        await second.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(await reader.MoveNextAsync());
        Assert.Equal(2, RecordOf(reader.Current));
    }

    [Fact]
    public void Synchrones_Post_blockiert_bis_Platz_ist()
    {
        var queue = Create(capacity: 1);
        _parser.Returns("<1/>", Access(1));

        queue.Post("<1/>", CancellationToken.None);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        _parser.Returns("<2/>", Access(2));
        Assert.ThrowsAny<OperationCanceledException>(() => queue.Post("<2/>", cts.Token));
    }

    [Fact]
    public async Task Fehler_beendet_den_Leser_mit_der_Ausnahme()
    {
        var queue = Create();
        var failure = new InvalidOperationException("Abonnement verloren");

        queue.Fail(failure);

        var thrown = await Assert.ThrowsAsync<InvalidOperationException>(() => ReadAll(queue));
        Assert.Same(failure, thrown);
    }

    [Fact]
    public async Task Nach_Abschluss_wird_nichts_mehr_angenommen()
    {
        var queue = Create();
        _parser.Returns("<a/>", Access(1));
        queue.Complete();

        await queue.PostAsync("<a/>", CancellationToken.None);

        Assert.Empty(await ReadAll(queue));
        Assert.Empty(_observer.Results);
    }

    private static long RecordOf(SecurityAuditEvent e) => long.Parse(e.ObjectName[(e.ObjectName.LastIndexOf('\\') + 1)..^4], System.Globalization.CultureInfo.InvariantCulture);

    private static async Task<List<SecurityAuditEvent>> ReadAll(SecurityEventQueue queue)
    {
        var list = new List<SecurityAuditEvent>();
        await foreach (var e in queue.ReadAllAsync(CancellationToken.None))
            list.Add(e);
        return list;
    }

    private sealed class ScriptedParser : ISecurityEventParser
    {
        private readonly Dictionary<string, SecurityEventParseResult> _results = [];

        public T Returns<T>(string xml, T result) where T : SecurityEventParseResult
        {
            _results[xml] = result;
            return result;
        }

        public SecurityEventParseResult Parse(string eventXml) => _results[eventXml];
    }

    private sealed class RecordingObserver : ISecurityEventObserver
    {
        public List<SecurityEventParseResult> Results { get; } = [];
        public void OnParsed(SecurityEventParseResult result) => Results.Add(result);
    }
}
