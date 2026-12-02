using System.Text;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.Shared.Tests.Privacy;

/// <summary>Identitätspuffer im Speicher; <see cref="Fail"/> simuliert einen defekten lokalen Puffer.</summary>
internal sealed class InMemoryPendingIdentityStore : IPendingIdentityStore
{
    private readonly Dictionary<string, PendingIdentity> _items = new(StringComparer.Ordinal);

    public volatile bool Fail;

    public int Puts { get; private set; }

    public long Count
    {
        get
        {
            lock (_items)
                return _items.Count;
        }
    }

    public Task PutAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct)
    {
        if (Fail)
            throw new IOException("Identitätspuffer nicht beschreibbar");
        lock (_items)
        {
            Puts++;
            _items[subjectKey] = _items.TryGetValue(subjectKey, out var old)
                ? new PendingIdentity(subjectKey, identity, old.LastSeen > seenUtc ? old.LastSeen : seenUtc, old.Version + 1)
                : new PendingIdentity(subjectKey, identity, seenUtc, 1);
        }
        return Task.CompletedTask;
    }

    public Task<IReadOnlyList<PendingIdentity>> ReadBatchAsync(int max, CancellationToken ct)
    {
        lock (_items)
            return Task.FromResult<IReadOnlyList<PendingIdentity>>(_items.Values.Take(max).ToList());
    }

    public Task RemoveAsync(PendingIdentity identity, CancellationToken ct)
    {
        lock (_items)
        {
            if (_items.TryGetValue(identity.SubjectKey, out var current) && current.Version == identity.Version)
                _items.Remove(identity.SubjectKey);
        }
        return Task.CompletedTask;
    }
}

/// <summary>
/// In-Memory-Ersatz für <c>DataSubjects</c> mit der Semantik von <c>SqlDataSubjectStore</c>:
/// geschredderte Subjekte erhalten ihre Identität nie zurück. <see cref="Fail"/> simuliert einen SQL-Ausfall.
/// </summary>
internal sealed class InMemoryDataSubjectStore : IDataSubjectStore
{
    public const long UnknownId = 1;
    private long _nextId = 100;

    public InMemoryDataSubjectStore(bool seedUnknown = true)
    {
        if (seedUnknown)
            Rows[UnknownId] = new Row(SubjectPseudonymizer.UnknownSubjectKey, null, DateTime.MinValue, Erased: false);
    }

    public volatile bool Fail;

    /// <summary>Wirft diese Ausnahme bei Suche und Upsert, solange gesetzt.</summary>
    public volatile Exception? FailWith;

    public Dictionary<long, Row> Rows { get; } = [];

    /// <summary>Schlüssel, für die der Upsert einen Sid-Konflikt meldet (Pseudonym existiert mit anderer Sid).</summary>
    public HashSet<string> Conflicts { get; } = [];

    public int Upserts { get; private set; }

    public int Finds { get; private set; }

    public long? IdOf(string subjectKey)
    {
        lock (Rows)
            return Rows.FirstOrDefault(r => r.Value.SubjectKey == subjectKey).Key is var id && id != 0 ? id : null;
    }

    public Task<long?> FindIdAsync(string subjectKey, CancellationToken ct)
    {
        if (FailWith is { } failure)
            throw failure;
        if (Fail)
            throw new TimeoutException("DataSubjects nicht erreichbar");
        lock (Rows)
            Finds++;
        return Task.FromResult(IdOf(subjectKey));
    }

    public Task<long> UpsertAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct)
    {
        if (FailWith is { } failure)
            throw failure;
        if (Fail)
            throw new TimeoutException("DataSubjects nicht erreichbar");
        if (Conflicts.Contains(subjectKey))
            throw new SubjectIdentityConflictException(subjectKey);
        lock (Rows)
        {
            Upserts++;
            if (IdOf(subjectKey) is not { } id)
            {
                id = _nextId++;
                Rows[id] = new Row(subjectKey, identity, seenUtc, Erased: false);
                return Task.FromResult(id);
            }

            var row = Rows[id];
            var lastSeen = row.LastSeen > seenUtc ? row.LastSeen : seenUtc;
            Rows[id] = row with { Identity = row.Erased ? row.Identity : identity, LastSeen = lastSeen };
            return Task.FromResult(id);
        }
    }

    /// <summary>Crypto-Shred: Identität entfernen, Zeile (und Id) bleibt erhalten.</summary>
    public void Shred(long id)
    {
        lock (Rows)
            Rows[id] = Rows[id] with { Identity = null, Erased = true };
    }

    internal sealed record Row(string SubjectKey, SubjectIdentity? Identity, DateTime LastSeen, bool Erased);
}

/// <summary>
/// Absichtlich unwirksamer Schutz (Klartext mit Präfix) – nur als Negativkontrolle, dass die
/// Leak-Tests einen ungeschützten Puffer tatsächlich erkennen.
/// </summary>
internal sealed class PlainTextProtector : IIdentityProtector
{
    private static readonly byte[] Prefix = Encoding.ASCII.GetBytes("PLAIN:");

    public byte[] Protect(ReadOnlySpan<byte> plaintext, ReadOnlySpan<byte> associatedData) => [.. Prefix, .. plaintext];

    public byte[] Unprotect(ReadOnlySpan<byte> protectedData, ReadOnlySpan<byte> associatedData) =>
        protectedData[Prefix.Length..].ToArray();
}
