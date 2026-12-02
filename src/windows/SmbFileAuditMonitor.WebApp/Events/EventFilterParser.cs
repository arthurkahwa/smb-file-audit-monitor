using System.Globalization;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Validiert die Abfrageparameter des Ereignisprotokolls strikt gegen Whitelists und Grenzen.
/// Fehlertexte nennen nur den Parameternamen, nie den übergebenen Wert.
/// </summary>
public static class EventFilterParser
{
    /// <summary>Standard-Seitengröße.</summary>
    public const int DefaultPageSize = 50;

    /// <summary>Harte Obergrenze der Seitengröße; größere Werte werden gekappt.</summary>
    public const int MaxPageSize = 200;

    private const int MaxValueLength = 64;

    /// <summary>Erlaubte Aktionen (Ledger-Spalte <c>Action</c>).</summary>
    public static readonly IReadOnlySet<string> Actions =
        new HashSet<string>(["Create", "Update", "Delete", "Rename", "PermissionChange", "Move"], StringComparer.Ordinal);

    /// <summary>Erlaubte Zuordnungszustände (Spec 3b).</summary>
    public static readonly IReadOnlySet<string> AttributionStates =
        new HashSet<string>(["Matched", "Inferred", "NoSubject", "NoFsEvent", "Ambiguous", "Reconciled"], StringComparer.Ordinal);

    /// <summary>Liest und prüft den Filter; bei <c>false</c> ist <paramref name="error"/> gesetzt.</summary>
    public static bool TryParse(IQueryCollection query, out EventFilter? filter, out string? error)
    {
        ArgumentNullException.ThrowIfNull(query);
        filter = null;
        error = null;

        if (!TryPositiveInt(query, "serverId", out var serverId, out error)
            || !TryPositiveInt(query, "shareId", out var shareId, out error)
            || !TryPositiveLong(query, "subjectId", out var subjectId, out error)
            || !TryPositiveLong(query, "before", out var before, out error)
            || !TryWhitelist(query, "action", Actions, out var action, out error)
            || !TryWhitelist(query, "attribution", AttributionStates, out var attribution, out error)
            || !TryTime(query, "from", out var from, out error)
            || !TryTime(query, "to", out var to, out error)
            || !TryPageSize(query, out var pageSize, out error))
        {
            return false;
        }

        if (from is not null && to is not null && from > to)
        {
            error = "Der Zeitraum ist ungültig: 'from' liegt nach 'to'.";
            return false;
        }

        filter = new EventFilter(serverId, shareId, action, attribution, from, to, subjectId, before, pageSize);
        return true;
    }

    private static bool TryRaw(IQueryCollection query, string name, out string? value, out string? error)
    {
        value = null;
        error = null;
        if (!query.TryGetValue(name, out var values) || values.Count == 0)
        {
            return true;
        }

        var raw = values.Count == 1 ? values[0] : null;
        if (raw is null || raw.Length > MaxValueLength)
        {
            error = Invalid(name);
            return false;
        }

        value = string.IsNullOrWhiteSpace(raw) ? null : raw.Trim();
        return true;
    }

    private static bool TryPositiveInt(IQueryCollection query, string name, out int? result, out string? error)
    {
        result = null;
        if (!TryRaw(query, name, out var raw, out error) || raw is null)
        {
            return error is null;
        }

        if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n < 1)
        {
            error = Invalid(name);
            return false;
        }

        result = n;
        return true;
    }

    private static bool TryPositiveLong(IQueryCollection query, string name, out long? result, out string? error)
    {
        result = null;
        if (!TryRaw(query, name, out var raw, out error) || raw is null)
        {
            return error is null;
        }

        if (!long.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var n) || n < 1)
        {
            error = Invalid(name);
            return false;
        }

        result = n;
        return true;
    }

    private static bool TryWhitelist(IQueryCollection query, string name, IReadOnlySet<string> allowed, out string? result, out string? error)
    {
        result = null;
        if (!TryRaw(query, name, out var raw, out error) || raw is null)
        {
            return error is null;
        }

        if (!allowed.Contains(raw))
        {
            error = Invalid(name);
            return false;
        }

        result = raw;
        return true;
    }

    private static bool TryTime(IQueryCollection query, string name, out DateTime? result, out string? error)
    {
        result = null;
        if (!TryRaw(query, name, out var raw, out error) || raw is null)
        {
            return error is null;
        }

        if (!DateTimeOffset.TryParse(raw, CultureInfo.InvariantCulture, DateTimeStyles.AssumeUniversal, out var parsed))
        {
            error = Invalid(name);
            return false;
        }

        result = DateTime.SpecifyKind(parsed.UtcDateTime, DateTimeKind.Utc);
        return true;
    }

    private static bool TryPageSize(IQueryCollection query, out int result, out string? error)
    {
        result = DefaultPageSize;
        if (!TryRaw(query, "pageSize", out var raw, out error) || raw is null)
        {
            return error is null;
        }

        // Überlauf (zu viele Ziffern) gilt als „sehr groß“ und wird gekappt, nicht als Fehler
        if (!long.TryParse(raw, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out var n) || n < 1)
        {
            error = Invalid("pageSize");
            return false;
        }

        result = (int)Math.Min(n, MaxPageSize);
        return true;
    }

    private static string Invalid(string name) => $"Ungültiger Wert für den Parameter '{name}'.";
}
