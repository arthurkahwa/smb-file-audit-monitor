using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>
/// Pseudonymisierung im Erfassungspfad: Klaridentität → <c>SubjectKey</c> (HMAC), ohne SQL-Zugriff (#40).
/// </summary>
public interface ISubjectPseudonymizer
{
    /// <summary>
    /// Liefert den <c>SubjectKey</c> und legt die Identität zuvor im lokalen Identitätspuffer ab;
    /// <c>null</c> ergibt das reservierte Subjekt „UNKNOWN“.
    /// </summary>
    Task<string> PseudonymizeAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct);
}

/// <summary>
/// Berechnet den HMAC-<c>SubjectKey</c> und puffert die Identität verschlüsselt in
/// <see cref="IPendingIdentityStore"/>. Je Schlüssel wird höchstens einmal je <c>refreshInterval</c> geschrieben
/// (<c>LastSeen</c>-Fortschreibung), um den Hot-Path zu entlasten. Identität wird nie geloggt.
/// </summary>
public sealed class SubjectPseudonymizer(
    ISubjectKeyHasher hasher,
    IPendingIdentityStore pending,
    TimeProvider clock,
    TimeSpan refreshInterval,
    int cacheSize = 10_000) : ISubjectPseudonymizer
{
    /// <summary>Reservierter Schlüssel aus <c>init-database.sql</c> für nicht zuordenbare Ereignisse.</summary>
    public const string UnknownSubjectKey = "UNKNOWN";

    private readonly LruCache<string, DateTime> _written = new(cacheSize, StringComparer.Ordinal);
    private readonly Lock _lock = new();

    /// <inheritdoc />
    public async Task<string> PseudonymizeAsync(SubjectIdentity? subject, DateTime seenUtc, CancellationToken ct)
    {
        if (subject is null)
            return UnknownSubjectKey;

        var key = hasher.ComputeKey(subject.Sid);
        var now = clock.GetUtcNow().UtcDateTime;
        lock (_lock)
        {
            if (_written.TryGet(key, out var written) && now - written < refreshInterval)
                return key;
        }

        // Erst nach dauerhaftem Schreiben darf ein Ereignis mit diesem Schlüssel gespoolt werden
        await pending.PutAsync(key, subject, seenUtc, ct).ConfigureAwait(false);
        lock (_lock)
            _written.Set(key, now);
        return key;
    }
}
