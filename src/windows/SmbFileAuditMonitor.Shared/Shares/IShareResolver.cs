namespace SmbFileAuditMonitor.Shared.Shares;

/// <summary>
/// Löst einen Freigabenamen auf dem lokalen Server in den lokalen Pfad auf (Spec 0.5, 3b.1).
/// Unter Windows über <c>NetShareGetInfo</c>, auf dem Mac über <see cref="StaticMapShareResolver"/>.
/// </summary>
public interface IShareResolver
{
    /// <summary>Löst <paramref name="shareName"/> (z. B. <c>Finance</c>) auf; wirft nie für unbekannte Freigaben.</summary>
    ShareResolution Resolve(string shareName);
}

/// <summary>
/// Ergebnis einer Freigabeauflösung. Nicht aufgelöste Freigaben werden als <c>Unresolved</c> markiert und
/// nicht überwacht (Spec 3b.1) – <see cref="Error"/> beschreibt den Grund (deutsch).
/// </summary>
public sealed record ShareResolution
{
    private ShareResolution(string? localPath, string? error)
    {
        LocalPath = localPath;
        Error = error;
    }

    /// <summary>Lokaler Pfad, z. B. <c>D:\Shares\Finance</c>; <c>null</c>, wenn nicht aufgelöst.</summary>
    public string? LocalPath { get; }

    /// <summary>Fehlerbeschreibung; <c>null</c>, wenn aufgelöst.</summary>
    public string? Error { get; }

    /// <summary>Ob die Freigabe aufgelöst wurde.</summary>
    public bool IsResolved => LocalPath is not null;

    /// <summary>Erfolgreiche Auflösung.</summary>
    public static ShareResolution Resolved(string localPath)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(localPath);
        return new ShareResolution(localPath, null);
    }

    /// <summary>Gescheiterte Auflösung.</summary>
    public static ShareResolution Unresolved(string error)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(error);
        return new ShareResolution(null, error);
    }
}

/// <summary>Freigabezuordnung aus der Konfiguration (LocalDev-Profil auf dem Mac, Spec 0.5).</summary>
public sealed class StaticMapShareResolver : IShareResolver
{
    private readonly Dictionary<string, string> _map;

    /// <summary>Erzeugt den Resolver aus Freigabename → lokaler Pfad.</summary>
    public StaticMapShareResolver(IEnumerable<KeyValuePair<string, string>> map)
    {
        ArgumentNullException.ThrowIfNull(map);
        _map = new Dictionary<string, string>(map, StringComparer.OrdinalIgnoreCase);
    }

    /// <inheritdoc />
    public ShareResolution Resolve(string shareName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shareName);
        return _map.TryGetValue(shareName, out var path)
            ? ShareResolution.Resolved(path)
            : ShareResolution.Unresolved($"Freigabe „{shareName}“ ist in der statischen Zuordnung nicht konfiguriert.");
    }
}
