using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Löst die Klaridentität eines korrelierten Ereignisses in das Pseudonym <c>SubjectId</c> auf.
/// </summary>
public interface ISubjectResolver
{
    /// <summary><c>null</c> ergibt das reservierte Subjekt „UNKNOWN“.</summary>
    Task<long> ResolveAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct);
}

/// <summary>
/// Upsert in <c>DataSubjects</c> mit LRU-Cache; <c>LastSeen</c> wird höchstens einmal je
/// <c>refreshInterval</c> fortgeschrieben, um den Hot-Path nicht mit DB-Zugriffen zu belasten.
/// Identität wird nie geloggt.
/// </summary>
public sealed class SubjectResolver(
    ISubjectKeyHasher hasher,
    IDataSubjectStore store,
    TimeProvider clock,
    TimeSpan refreshInterval,
    int cacheSize = 10_000) : ISubjectResolver
{
    /// <summary>Reservierter Schlüssel aus <c>init-database.sql</c> für nicht zuordenbare Ereignisse.</summary>
    public const string UnknownSubjectKey = "UNKNOWN";

    private readonly LruCache<string, (long Id, DateTime Refreshed)> _cache = new(cacheSize, StringComparer.Ordinal);
    private readonly Lock _lock = new();
    private long? _unknownId;

    /// <inheritdoc />
    public async Task<long> ResolveAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct)
    {
        if (subject is null)
            return _unknownId ??= await store.FindIdAsync(UnknownSubjectKey, ct).ConfigureAwait(false)
                ?? throw new InvalidOperationException("Reserviertes Subjekt UNKNOWN fehlt in DataSubjects.");

        var key = hasher.ComputeKey(subject.Sid);
        var now = clock.GetUtcNow().UtcDateTime;
        lock (_lock)
        {
            if (_cache.TryGet(key, out var hit) && now - hit.Refreshed < refreshInterval)
                return hit.Id;
        }

        var id = await store.UpsertAsync(key, subject, seenUtc, ct).ConfigureAwait(false);
        lock (_lock)
            _cache.Set(key, (id, now));
        return id;
    }
}
