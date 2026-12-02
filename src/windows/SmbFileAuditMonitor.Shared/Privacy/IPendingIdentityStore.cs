using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Privacy;

/// <summary>Ausstehende Identität im lokalen Puffer.</summary>
/// <param name="Version">Änderungszähler je Schlüssel; <see cref="IPendingIdentityStore.RemoveAsync"/> löscht nur unveränderte Einträge.</param>
public sealed record PendingIdentity(string SubjectKey, SubjectIdentity Identity, DateTime LastSeen, long Version);

/// <summary>
/// Lokaler, verschlüsselter Identitätspuffer (#40): Der Erfassungspfad legt die Klaridentität hier ab, statt
/// <c>DataSubjects</c> direkt zu schreiben, damit die Erfassung bei SQL-Ausfall weiterläuft (Spec 7.3).
/// Der Drain überträgt die Einträge per Upsert nach <c>DataSubjects</c> und löscht sie danach.
/// </summary>
public interface IPendingIdentityStore
{
    /// <summary>
    /// Legt die Identität dauerhaft ab bzw. aktualisiert sie; <c>LastSeen</c> läuft nie rückwärts.
    /// Muss abgeschlossen sein, bevor ein Ereignis mit diesem Schlüssel gespoolt wird.
    /// </summary>
    Task PutAsync(string subjectKey, SubjectIdentity identity, DateTime seenUtc, CancellationToken ct);

    /// <summary>Liest höchstens <paramref name="max"/> Einträge, ohne sie zu entfernen.</summary>
    Task<IReadOnlyList<PendingIdentity>> ReadBatchAsync(int max, CancellationToken ct);

    /// <summary>Entfernt den Eintrag, sofern er seit dem Lesen nicht erneut geschrieben wurde.</summary>
    Task RemoveAsync(PendingIdentity identity, CancellationToken ct);

    /// <summary>Anzahl ausstehender Identitäten.</summary>
    long Count { get; }
}
