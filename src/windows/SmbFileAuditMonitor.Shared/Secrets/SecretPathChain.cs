namespace SmbFileAuditMonitor.Shared.Secrets;

/// <summary>Ein Glied der Pfadkette (Ordner) als reine Daten: Reparse-Point-Kennzeichen und ACL.</summary>
/// <param name="Path">Pfad des Ordners.</param>
/// <param name="IsReparsePoint">Ob der Ordner ein Reparse-Point (Symlink, Junction, Mount-Punkt) ist.</param>
/// <param name="Acl">Besitzer und Zugriffseinträge.</param>
public sealed record SecretPathNode(string Path, bool IsReparsePoint, SecretDirectoryAcl Acl);

/// <summary>Rolle eines Ordners in der Pfadkette zum Secret-Verzeichnis.</summary>
public enum SecretPathRole
{
    /// <summary>Vertrauenswurzel (z. B. <c>C:\ProgramData</c>): Besitzer und Reparse-Point werden geprüft, nicht die ACEs.</summary>
    Root,
    /// <summary>Ordner zwischen Wurzel und Secret-Verzeichnis: Besitzer, Reparse-Point, keine fremden Schreibrechte.</summary>
    Intermediate,
    /// <summary>Das Secret-Verzeichnis selbst: vollständige Richtlinie.</summary>
    Leaf,
}

/// <summary>Zugriff auf das Dateisystem für die Kettenprüfung; unter Windows über Attribute und <c>DirectorySecurity</c>.</summary>
public interface ISecretPathInspector
{
    /// <summary>Liest einen Ordner; <c>null</c>, wenn er nicht existiert.</summary>
    SecretPathNode? Inspect(string path);

    /// <summary>Legt einen Ordner mit geschützter DACL an (Vererbung aus, nur berechtigte Konten).</summary>
    void CreateProtected(string path);
}

/// <summary>Berechnet die Pfadkette von der Vertrauenswurzel zum Secret-Verzeichnis (reine Zeichenkettenlogik).</summary>
public static class SecretPathChain
{
    private static readonly char[] Separators = ['\\', '/'];

    /// <summary>Liefert Wurzel, alle Zwischenordner und <paramref name="directory"/> in dieser Reihenfolge.</summary>
    /// <exception cref="ArgumentException"><paramref name="directory"/> liegt nicht echt unterhalb der Wurzel oder enthält <c>.</c>/<c>..</c>.</exception>
    public static IReadOnlyList<string> PathsFromRoot(string root, string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);

        var r = root.TrimEnd(Separators);
        var d = directory.TrimEnd(Separators);
        if (d.Length <= r.Length
            || !d.StartsWith(r, StringComparison.OrdinalIgnoreCase)
            || Array.IndexOf(Separators, d[r.Length]) < 0)
            throw new ArgumentException($"„{directory}“ liegt nicht unterhalb der Vertrauenswurzel „{root}“.", nameof(directory));

        var separator = r.Contains('\\', StringComparison.Ordinal) ? '\\' : '/';
        List<string> paths = [r];
        var current = r;
        foreach (var segment in d[(r.Length + 1)..].Split(Separators))
        {
            if (segment is "" or "." or "..")
                throw new ArgumentException($"Pfad „{directory}“ enthält unzulässige Segmente (leer, „.“ oder „..“).", nameof(directory));
            current = current + separator + segment;
            paths.Add(current);
        }
        return paths;
    }
}

/// <summary>
/// <see cref="ISecretDirectoryGuard"/> über die gesamte Pfadkette: fehlende Glieder werden von oben nach unten
/// geschützt angelegt, jedes Glied wird <b>vor</b> dem Abstieg geprüft (Reparse-Point, Besitzer, ACEs), sodass nie
/// unterhalb eines unsicheren Ordners angelegt wird. Platformneutral; die Dateisystemzugriffe liefert der Inspektor.
/// </summary>
public sealed class ChainValidatingSecretDirectoryGuard : ISecretDirectoryGuard
{
    private readonly string _root;
    private readonly SecretDirectoryPolicy _policy;
    private readonly ISecretPathInspector _inspector;

    /// <summary>Erzeugt den Wächter.</summary>
    /// <param name="root">Vertrauenswurzel, muss existieren (z. B. <c>%ProgramData%</c>).</param>
    /// <param name="policy">Richtlinie.</param>
    /// <param name="inspector">Dateisystemzugriff.</param>
    public ChainValidatingSecretDirectoryGuard(string root, SecretDirectoryPolicy policy, ISecretPathInspector inspector)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(root);
        _root = root;
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));
        _inspector = inspector ?? throw new ArgumentNullException(nameof(inspector));
    }

    /// <inheritdoc />
    public void EnsureSecure(string directory)
    {
        IReadOnlyList<string> paths;
        try
        {
            paths = SecretPathChain.PathsFromRoot(_root, directory);
        }
        catch (ArgumentException ex)
        {
            throw new InvalidOperationException($"Secret-Verzeichnis „{directory}“ wird nicht verwendet: {ex.Message}", ex);
        }

        for (var i = 0; i < paths.Count; i++)
        {
            var node = _inspector.Inspect(paths[i]);
            if (node is null)
            {
                if (i == 0)
                    throw new InvalidOperationException($"Secret-Verzeichnis „{directory}“ wird nicht verwendet: Vertrauenswurzel „{paths[0]}“ existiert nicht.");
                _inspector.CreateProtected(paths[i]);
                node = _inspector.Inspect(paths[i])
                    ?? throw new InvalidOperationException($"Secret-Verzeichnis „{directory}“: „{paths[i]}“ konnte nicht angelegt werden.");
            }

            var role = i == 0 ? SecretPathRole.Root : i == paths.Count - 1 ? SecretPathRole.Leaf : SecretPathRole.Intermediate;
            _policy.ThrowIfInvalidNode(node, role, directory);
        }
    }
}
