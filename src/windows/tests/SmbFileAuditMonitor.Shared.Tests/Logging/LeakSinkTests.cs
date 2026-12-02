using System.Text;
using System.Text.Json;
using Serilog;
using Serilog.Core;
using Serilog.Events;
using Serilog.Formatting.Json;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Logging;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Spool;
using SmbFileAuditMonitor.Shared.Tests.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Logging;

/// <summary>
/// Leak-Sink-Containment (Spec 10.9, Teststrategie „Leak-sink containment“): Klaridentität aus einem
/// korrelierten Ereignis erreicht weder Spool-Datei, Dead-Letter-Payload noch Log-Ausgabe; im lokalen
/// Identitätspuffer (#40) liegt sie nur verschlüsselt und ist nach dem Upsert gelöscht.
/// </summary>
public sealed class LeakSinkTests : IDisposable
{
    private const string RawUser = "alice.mueller";
    private const string RawDomainUser = @"LAB\" + RawUser;
    private const string RawSid = "S-1-5-21-3623811015-3361044348-30300820-1013";
    private const string CandidateSid = "S-1-5-21-3623811015-3361044348-30300820-1014";
    private const string CandidateUser = "bernd.schulz";

    private static readonly DateTime T0 = new(2026, 1, 1, 10, 0, 0, DateTimeKind.Utc);
    private static readonly SubjectIdentity Subject = new(RawSid, RawDomainUser);
    private static readonly SubjectIdentity Candidate = new(CandidateSid, @"LAB\" + CandidateUser);
    private static readonly byte[] Key = "0123456789abcdef0123456789abcdef"u8.ToArray();
    private static readonly EventOrigin Origin = new("FS01", MonitoredServerId: 3, MonitoredShareId: 7);

    private readonly string _dir = Directory.CreateTempSubdirectory("sfam-leak-").FullName;

    public void Dispose() => Directory.Delete(_dir, recursive: true);

    private static Task<PendingAuditEvent> PseudonymizeAsync() =>
        new AuditEventPseudonymizer(new FakeResolver(), new EventDeduplicator(Key, 750)).CreateAsync(
            new CorrelatedEvent(@"d:\shares\finance\report.xlsx", @"D:\Shares\Finance\Report.xlsx", FileAction.Update,
                T0, null, Subject, AttributionState.Ambiguous, 0.5, [Subject, Candidate]),
            Origin, CancellationToken.None);

    /// <summary>Prüft Bytes in UTF-8 und UTF-16, damit keine Kodierung die Identität verbirgt.</summary>
    private static void AssertNoIdentity(byte[] bytes)
    {
        foreach (var needle in new[] { RawUser, CandidateUser, RawSid, CandidateSid, "S-1-5-21" })
        {
            Assert.Equal(-1, bytes.AsSpan().IndexOf(Encoding.UTF8.GetBytes(needle)));
            Assert.Equal(-1, bytes.AsSpan().IndexOf(Encoding.Unicode.GetBytes(needle)));
        }
    }

    private static byte[] ReadShared(string path)
    {
        using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
        using var ms = new MemoryStream();
        fs.CopyTo(ms);
        return ms.ToArray();
    }

    [Fact]
    public async Task Spool_DateiBytes_EnthaltenKeineKlaridentitaet()
    {
        var pending = await PseudonymizeAsync();
        var dbPath = Path.Combine(_dir, "spool.db");

        using (var spool = new SqliteDurableSpool(new SpoolOptions { Path = dbPath }))
        {
            await spool.EnqueueAsync(pending, CancellationToken.None);

            // Im WAL-Modus liegen frische Daten in der -wal-Datei: alle Spool-Dateien im offenen Zustand prüfen
            var files = Directory.GetFiles(_dir);
            Assert.Contains(files, f => f.EndsWith("-wal", StringComparison.Ordinal));
            var all = files.SelectMany(ReadShared).ToArray();
            Assert.NotEqual(-1, all.AsSpan().IndexOf(Encoding.UTF8.GetBytes(pending.EventKey)));
            AssertNoIdentity(all);

            Assert.Equal(pending, Assert.Single(await spool.DequeueBatchAsync(10, CancellationToken.None)).Event);
        }

        AssertNoIdentity(Directory.GetFiles(_dir).SelectMany(ReadShared).ToArray());
    }

    [Fact]
    public async Task DeadLetter_Payload_EnthaeltNurSubjectId()
    {
        var pending = await PseudonymizeAsync();

        // Identische Serialisierung wie SqlDeadLetterSink (RawPayloadJson)
        var payload = JsonSerializer.Serialize(pending);

        AssertNoIdentity(Encoding.UTF8.GetBytes(payload));
        using var doc = JsonDocument.Parse(payload);
        Assert.Equal(FakeResolver.KeyOf(Subject), doc.RootElement.GetProperty("SubjectKey").GetString());
        Assert.False(doc.RootElement.TryGetProperty("UserName", out _));
        Assert.False(doc.RootElement.TryGetProperty("Sid", out _));
    }

    [Fact]
    public async Task Log_KorrelationsschrittMitAllenFormen_EnthaeltKeineKlaridentitaet()
    {
        var sink = new CollectingSink();
        var logger = new LoggerConfiguration()
            .MinimumLevel.Verbose()
            .WithIdentityRedaction()
            .WriteTo.Sink(sink)
            .CreateLogger();
        var pending = await PseudonymizeAsync();

        logger.Debug("Subjekt {Subject} pseudonymisiert zu {SubjectKey}", Subject, pending.SubjectKey);
        logger.Information("Kandidaten {@Candidates}", new[] { Subject, Candidate });
        logger.Warning("Benutzer {User} mit {Sid}", RawDomainUser, RawSid);
        logger.Information("Gespoolt {@Pending}", pending);

        using var writer = new StringWriter();
        var formatter = new JsonFormatter(renderMessage: true);
        foreach (var e in sink.Events)
            formatter.Format(e, writer);
        var output = writer.ToString();

        AssertNoIdentity(Encoding.UTF8.GetBytes(output));
        Assert.Contains(pending.SubjectKey, output, StringComparison.Ordinal);
    }

    // ------------------------------------------------------------------ Identitätspuffer (#40)

    private SqlitePendingIdentityStore OpenIdentityStore(IIdentityProtector protector) =>
        new(new PendingIdentityStoreOptions { Path = Path.Combine(_dir, "identities.db") }, protector);

    private static async Task PutBothAsync(SqlitePendingIdentityStore store)
    {
        await store.PutAsync(FakeResolver.KeyOf(Subject), Subject, T0, CancellationToken.None);
        await store.PutAsync(FakeResolver.KeyOf(Candidate), Candidate, T0, CancellationToken.None);
    }

    [Fact]
    public async Task Identitaetspuffer_DateiBytes_NurVerschluesselt_NachUpsertLeer()
    {
        using var protector = new AesGcmIdentityProtector(Key);
        var subjects = new InMemoryDataSubjectStore();

        using (var store = OpenIdentityStore(protector))
        {
            await PutBothAsync(store);

            var files = Directory.GetFiles(_dir);
            Assert.Contains(files, f => f.EndsWith("-wal", StringComparison.Ordinal));
            AssertNoIdentity(files.SelectMany(ReadShared).ToArray());

            // Drain-Seite: Upsert nach DataSubjects, danach ist der Puffer leer
            await new SubjectKeyResolver(store, subjects).FlushPendingIdentitiesAsync(CancellationToken.None);
            Assert.Equal(0, store.Count);
            Assert.Equal(Subject, subjects.Rows[subjects.IdOf(FakeResolver.KeyOf(Subject))!.Value].Identity);
            AssertNoIdentity(Directory.GetFiles(_dir).SelectMany(ReadShared).ToArray());
        }

        AssertNoIdentity(Directory.GetFiles(_dir).SelectMany(ReadShared).ToArray());
    }

    [Fact]
    public async Task Identitaetspuffer_Negativkontrolle_UngeschuetzterPufferWirdErkannt()
    {
        using var store = OpenIdentityStore(new PlainTextProtector());
        await PutBothAsync(store);

        var all = Directory.GetFiles(_dir).SelectMany(ReadShared).ToArray();

        Assert.ThrowsAny<Xunit.Sdk.XunitException>(() => AssertNoIdentity(all));
    }

    private sealed class CollectingSink : ILogEventSink
    {
        public List<LogEvent> Events { get; } = [];

        public void Emit(LogEvent logEvent) => Events.Add(logEvent);
    }

    private sealed class FakeResolver : ISubjectPseudonymizer
    {
        private static readonly SubjectKeyHasher Hasher = new(Key);

        public static string KeyOf(SubjectIdentity s) => Hasher.ComputeKey(s.Sid);

        public Task<string> PseudonymizeAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct) =>
            Task.FromResult(subject is null ? SubjectPseudonymizer.UnknownSubjectKey : KeyOf(subject));
    }
}
