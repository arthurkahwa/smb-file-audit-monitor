using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Pipeline;

/// <summary>Ordnet einem kanonischen Pfad die überwachte Freigabe (Server, Share) zu.</summary>
public interface IEventOriginResolver
{
    /// <summary>Liefert <c>false</c> für Pfade außerhalb aller überwachten Freigaben.</summary>
    bool TryResolve(string canonicalPath, out EventOrigin origin);
}

/// <summary>Hilfsfunktionen auf <see cref="IEventOriginResolver"/>.</summary>
public static class EventOriginResolverExtensions
{
    /// <summary>
    /// Beide kanonischen Pfade liegen in derselben überwachten Freigabe; Pfade außerhalb aller Freigaben nie.
    /// Grundlage der Move-Paarung im Coalescer (#49), die zwischen Freigaben nicht greifen darf (Spec 3b.10).
    /// </summary>
    public static bool SameShare(this IEventOriginResolver resolver, string canonicalA, string canonicalB)
    {
        ArgumentNullException.ThrowIfNull(resolver);
        return resolver.TryResolve(canonicalA, out var a)
               && resolver.TryResolve(canonicalB, out var b)
               && a.MonitoredServerId == b.MonitoredServerId
               && a.MonitoredShareId == b.MonitoredShareId;
    }
}

/// <summary>
/// Zuordnung über die lokalen Freigabewurzeln (<c>MonitoredShare.LocalPath</c>) per längstem Präfix,
/// nur an Segmentgrenzen (<c>d:\shares\financeold</c> gehört nicht zu <c>d:\shares\finance</c>).
/// </summary>
public sealed class ShareOriginResolver : IEventOriginResolver
{
    private readonly KeyValuePair<string, EventOrigin>[] _roots;

    /// <summary>Erzeugt den Resolver.</summary>
    /// <param name="normalizer">Normalisiert die Wurzeln auf dieselbe Form wie die Ereignispfade.</param>
    /// <param name="shares">Lokale Freigabewurzel → Herkunft.</param>
    public ShareOriginResolver(IPathNormalizer normalizer, IEnumerable<KeyValuePair<string, EventOrigin>> shares)
    {
        ArgumentNullException.ThrowIfNull(normalizer);
        ArgumentNullException.ThrowIfNull(shares);
        _roots = shares
            .Select(s => KeyValuePair.Create(normalizer.Canonical(s.Key), s.Value))
            .OrderByDescending(s => s.Key.Length)
            .ToArray();
    }

    /// <inheritdoc />
    public bool TryResolve(string canonicalPath, out EventOrigin origin)
    {
        ArgumentNullException.ThrowIfNull(canonicalPath);
        foreach (var (root, candidate) in _roots)
        {
            if (!canonicalPath.StartsWith(root, StringComparison.Ordinal))
                continue;
            if (canonicalPath.Length == root.Length || root.EndsWith('\\') || canonicalPath[root.Length] == '\\')
            {
                origin = candidate;
                return true;
            }
        }
        origin = null!;
        return false;
    }
}
