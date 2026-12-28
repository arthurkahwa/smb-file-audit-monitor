using System.Globalization;
using System.Security.Claims;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.WebApp.Privacy;

/// <summary>Anzeigeregeln für Klarnamen (Nutzerentscheidung 2026-12-04, Issue #85).</summary>
public static class SubjectNames
{
    /// <summary>Neutraler Platzhalter für geschredderte oder unbekannte Identitäten.</summary>
    public const string ErasedPlaceholder = "gelöschte Identität";

    /// <summary>Anzeigename, sonst Konto (DOMÄNE\Konto); geschreddert oder ohne Angaben ⇒ Platzhalter.</summary>
    public static string Label(SubjectRecord? subject)
    {
        if (subject is null || subject.ErasedOn is not null)
        {
            return ErasedPlaceholder;
        }

        if (!string.IsNullOrWhiteSpace(subject.DisplayName))
        {
            return subject.DisplayName;
        }

        return string.IsNullOrWhiteSpace(subject.UserName) ? ErasedPlaceholder : subject.UserName;
    }
}

/// <summary>Löst Pseudonyme zu Klarnamen auf (Lesezeit; das Ledger bleibt pseudonymisiert).</summary>
public interface ISubjectNameLookup
{
    /// <summary>Liefert zu jeder Id einen Anzeigenamen (nie <c>null</c>; Platzhalter für Unbekannte).</summary>
    Task<IReadOnlyDictionary<long, string>> GetAsync(IEnumerable<long> subjectIds, CancellationToken ct);
}

/// <summary>
/// Batch-Auflösung mit Cache je Instanz (registriert als Scoped, also je Anfrage bzw. je Tail-Lauf): eine Abfrage für
/// alle noch unbekannten Ids. Schreibt weder Namen ins Log noch ins Audit; das Audit steht beim Aufrufer
/// (<see cref="SubjectNameDisclosure"/>).
/// </summary>
public sealed class SubjectNameLookup(IDataSubjectAdminStore store) : ISubjectNameLookup
{
    private readonly Dictionary<long, string> _cache = [];

    /// <inheritdoc />
    public async Task<IReadOnlyDictionary<long, string>> GetAsync(IEnumerable<long> subjectIds, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(subjectIds);
        var wanted = subjectIds.Distinct().ToList();
        var missing = wanted.Where(id => !_cache.ContainsKey(id)).ToList();
        if (missing.Count > 0)
        {
            var found = await store.GetManyAsync(missing, ct).ConfigureAwait(false);
            foreach (var id in missing)
            {
                _cache[id] = SubjectNames.Label(found.GetValueOrDefault(id));
            }
        }

        return wanted.ToDictionary(id => id, id => _cache[id]);
    }
}

/// <summary>
/// Protokolliert die Herausgabe von Klarnamen als <b>ein</b> Sammeleintrag je Anfrage (nicht je Zeile) im
/// <c>AppAuditLog</c>. Der Eintrag nennt Kontext und Anzahl, nie Namen. Geschrieben wird vor der Herausgabe; scheitert das
/// Protokoll, gibt es keine Namen (wie bei <see cref="SubjectIdentityResolver"/>).
/// </summary>
public static class SubjectNameDisclosure
{
    /// <summary>Aktionsname im AppAuditLog.</summary>
    public const string Action = "IdentitiesDisclosed";

    /// <summary>Schreibt den Sammeleintrag; bei <paramref name="count"/> 0 entfällt er.</summary>
    public static Task AuditAsync(IAppAuditLog audit, ClaimsPrincipal? user, string context, int count, string? sourceIp, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(audit);
        if (count <= 0)
        {
            return Task.CompletedTask;
        }

        var actor = user?.FindFirstValue("sub") ?? user?.Identity?.Name ?? "unbekannt";
        var detail = string.Create(CultureInfo.InvariantCulture, $"{count} Subjekte");
        return audit.WriteAsync(new AppAuditEntry(actor, Action, "Subjects", context, detail, "Success", sourceIp), ct);
    }

    /// <summary>Verbindungsaufbau des Live-Feeds: der Feed liefert Namen, die Zahl steht erst im Betrieb fest.</summary>
    public static Task AuditFeedConnectAsync(IAppAuditLog audit, ClaimsPrincipal? user, string? sourceIp, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(audit);
        var actor = user?.FindFirstValue("sub") ?? user?.Identity?.Name ?? "unbekannt";
        return audit.WriteAsync(
            new AppAuditEntry(actor, Action, "Subjects", "feed-connect", "Live-Feed mit Klarnamen", "Success", sourceIp), ct);
    }
}
