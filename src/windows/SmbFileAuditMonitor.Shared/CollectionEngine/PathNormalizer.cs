using System.Text;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Plattformneutrale Pfadnormalisierung; Kurznamen-Expansion ist über <see cref="ILongPathResolver"/> austauschbar.
/// </summary>
/// <param name="shareMap">Zuordnung UNC-Freigabewurzel (z. B. <c>\\FS01\Finance</c>) → lokale Wurzel.</param>
/// <param name="resolver">Optionaler Auflöser für 8.3-Kurznamen.</param>
public sealed class PathNormalizer(IReadOnlyDictionary<string, string> shareMap, ILongPathResolver? resolver = null)
    : IPathNormalizer
{
    private const string UncLongPrefix = @"\\?\UNC\";
    private const string LongPrefix = @"\\?\";

    private readonly KeyValuePair<string, string>[] _shares = shareMap
        .Select(s => KeyValuePair.Create(s.Key.TrimEnd('\\'), s.Value.TrimEnd('\\')))
        .ToArray();

    private readonly ILongPathResolver _resolver = resolver ?? new IdentityLongPathResolver();

    /// <inheritdoc />
    public string Canonical(string raw)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(raw);

        var path = StripLongPrefix(raw.Replace('/', '\\'));
        path = CollapseSeparators(path);

        if (path.StartsWith(@"\\", StringComparison.Ordinal) && TryResolveLocalPath(path, out var local))
            path = local;

        path = _resolver.Expand(path).Normalize(NormalizationForm.FormC);
        return TrimTrailingSeparator(path).ToLowerInvariant();
    }

    /// <inheritdoc />
    public bool TryResolveLocalPath(string uncPath, out string localPath)
    {
        localPath = string.Empty;
        if (string.IsNullOrWhiteSpace(uncPath))
            return false;

        var path = CollapseSeparators(StripLongPrefix(uncPath.Replace('/', '\\'))).TrimEnd('\\');
        foreach (var (root, localRoot) in _shares)
        {
            if (!path.StartsWith(root, StringComparison.OrdinalIgnoreCase))
                continue;
            if (path.Length == root.Length)
            {
                localPath = localRoot;
                return true;
            }
            // Nur an Segmentgrenze abbilden, damit \\FS01\FinanceOld nicht als \\FS01\Finance gilt
            if (path[root.Length] == '\\')
            {
                localPath = localRoot + path[root.Length..];
                return true;
            }
        }
        return false;
    }

    private static string StripLongPrefix(string path)
    {
        if (path.StartsWith(UncLongPrefix, StringComparison.OrdinalIgnoreCase))
            return @"\\" + path[UncLongPrefix.Length..];
        if (path.StartsWith(LongPrefix, StringComparison.Ordinal))
            return path[LongPrefix.Length..];
        return path;
    }

    /// <summary>Fasst doppelte Trenner zusammen; das führende <c>\\</c> eines UNC-Pfads bleibt erhalten.</summary>
    private static string CollapseSeparators(string path)
    {
        var isUnc = path.StartsWith(@"\\", StringComparison.Ordinal);
        var sb = new StringBuilder(path.Length);
        if (isUnc)
            sb.Append('\\');

        var previousWasSeparator = false;
        foreach (var ch in isUnc ? path.AsSpan(1) : path.AsSpan())
        {
            if (ch == '\\' && previousWasSeparator)
                continue;
            sb.Append(ch);
            previousWasSeparator = ch == '\\';
        }
        return sb.ToString();
    }

    /// <summary>Entfernt den abschließenden Trenner, außer bei einer Laufwerkswurzel wie <c>d:\</c>.</summary>
    private static string TrimTrailingSeparator(string path)
    {
        if (path.Length == 3 && path[1] == ':' && path[2] == '\\')
            return path;
        return path.TrimEnd('\\');
    }
}
