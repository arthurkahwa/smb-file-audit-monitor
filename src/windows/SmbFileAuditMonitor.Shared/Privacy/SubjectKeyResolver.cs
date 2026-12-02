using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Drain-Seite der Pseudonymisierung (#40): überträgt ausstehende Identitäten nach <c>DataSubjects</c> und
/// löst <c>SubjectKey</c> → <c>SubjectId</c> auf.
/// </summary>
public interface ISubjectKeyResolver
{
    /// <summary>
    /// Upsert aller ausstehenden Identitäten nach <c>DataSubjects</c>; jeder Eintrag wird erst nach erfolgreichem
    /// Upsert aus dem Puffer gelöscht. Geschredderte Subjekte erhalten dabei keine Identität zurück.
    /// </summary>
    /// <returns>Anzahl übertragener Identitäten.</returns>
    Task<int> FlushPendingIdentitiesAsync(CancellationToken ct);

    /// <summary>Löst Schlüssel auf; Schlüssel ohne <c>DataSubjects</c>-Eintrag fehlen im Ergebnis.</summary>
    Task<IReadOnlyDictionary<string, long>> ResolveAsync(IReadOnlyCollection<string> subjectKeys, CancellationToken ct);
}

/// <summary>
/// Standardimplementierung mit LRU-Cache: Ids in <c>DataSubjects</c> ändern sich nie (auch nicht beim Shred),
/// daher ist der Cache ohne Ablauf gültig.
/// </summary>
public sealed class SubjectKeyResolver(
    IPendingIdentityStore pending,
    IDataSubjectStore store,
    int batchSize = 500,
    int cacheSize = 10_000) : ISubjectKeyResolver
{
    private readonly LruCache<string, long> _ids = new(cacheSize, StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <inheritdoc />
    public async Task<int> FlushPendingIdentitiesAsync(CancellationToken ct)
    {
        var flushed = 0;
        while (true)
        {
            var batch = await pending.ReadBatchAsync(batchSize, ct).ConfigureAwait(false);
            foreach (var p in batch)
            {
                try
                {
                    var id = await store.UpsertAsync(p.SubjectKey, p.Identity, p.LastSeen, ct).ConfigureAwait(false);
                    Remember(p.SubjectKey, id);
                    flushed++;
                }
                catch (SubjectIdentityConflictException)
                {
                    // Dauerhaft unzulässig (DB hat den Vorfall im AppAuditLog vermerkt): verwerfen statt den Puffer zu blockieren.
                }
                await pending.RemoveAsync(p, ct).ConfigureAwait(false);
            }
            if (batch.Count < batchSize)
                return flushed;
        }
    }

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<string, long>> ResolveAsync(IReadOnlyCollection<string> subjectKeys, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subjectKeys);
        var result = new Dictionary<string, long>(StringComparer.Ordinal);
        foreach (var key in subjectKeys)
        {
            if (result.ContainsKey(key))
                continue;
            long cached;
            bool hit;
            lock (_lock)
                hit = _ids.TryGet(key, out cached);
            if (hit)
            {
                result[key] = cached;
                continue;
            }

            if (await store.FindIdAsync(key, ct).ConfigureAwait(false) is { } id)
            {
                Remember(key, id);
                result[key] = id;
            }
        }
        return result;
    }

    private void Remember(string key, long id)
    {
        lock (_lock)
            _ids.Set(key, id);
    }
}
