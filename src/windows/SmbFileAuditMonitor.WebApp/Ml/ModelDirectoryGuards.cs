using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>
/// Schutz des Modellverzeichnisses (Sicherheitsbefund zu #70): dieselbe Richtlinie wie das Secret-Verzeichnis
/// (<see cref="SecretDirectoryPolicy"/>): Vollzugriff nur für SYSTEM, Administratoren und die Identität des
/// App-Pools, Besitzer Administratoren, Vererbung aus, Pfadkette ab <c>%ProgramData%</c> geprüft (keine Reparse-Points,
/// keine fremden Schreibrechte). Fehlende Glieder werden geschützt angelegt; ein vorhandenes, zu offenes Verzeichnis wird
/// abgelehnt (dann kein Training und kein Laden, die Basislinie bewertet weiter).
/// </summary>
public static class ModelDirectoryGuards
{
    /// <summary>Wächter für die aktuelle Plattform.</summary>
    public static ISecretDirectoryGuard ForCurrentPlatform() =>
        OperatingSystem.IsWindows() ? Windows() : new PosixModelDirectoryGuard();

    /// <summary>Windows: Kettenprüfung ab <c>%ProgramData%</c> für die Identität des laufenden Prozesses.</summary>
    [SupportedOSPlatform("windows")]
    public static ISecretDirectoryGuard Windows(string? trustRoot = null)
    {
        var policy = new SecretDirectoryPolicy(WindowsIdentity.GetCurrent().User!.Value);
        return new ChainValidatingSecretDirectoryGuard(
            trustRoot ?? Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), policy, new WindowsAclPathInspector(policy));
    }
}

/// <summary>
/// Andere Plattformen (Mac-Workstation, LocalDev): Verzeichnis mit Modus 0700 anlegen; ein vorhandenes Verzeichnis mit
/// Schreib- oder Leserechten für Gruppe/andere oder ein symbolischer Link wird abgelehnt.
/// </summary>
public sealed class PosixModelDirectoryGuard : ISecretDirectoryGuard
{
    private const UnixFileMode Forbidden =
        UnixFileMode.GroupRead | UnixFileMode.GroupWrite | UnixFileMode.GroupExecute |
        UnixFileMode.OtherRead | UnixFileMode.OtherWrite | UnixFileMode.OtherExecute;

    /// <inheritdoc />
    public void EnsureSecure(string directory)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(directory);
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException("Unter Windows gilt der ACL-Wächter.");

        var info = new DirectoryInfo(directory);
        if (!info.Exists)
        {
            Directory.CreateDirectory(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            info.Refresh();
        }

        if (info.LinkTarget is not null)
            throw new InvalidOperationException($"Modellverzeichnis „{directory}“ ist ein symbolischer Link und wird nicht verwendet.");
        if ((info.UnixFileMode & Forbidden) != 0)
            throw new InvalidOperationException($"Modellverzeichnis „{directory}“ ist für Gruppe/andere zugänglich und wird nicht verwendet (erwartet 0700).");
    }
}

/// <summary>
/// Dateisystemzugriff der Kettenprüfung unter Windows (gleichwertig zum Watcher-Inspektor): liest Reparse-Kennzeichen,
/// Besitzer und ACEs; legt fehlende Ordner direkt mit geschützter DACL an (kein Zeitfenster mit geerbten Rechten).
/// Dateien darin erben die Einträge (<c>ContainerInherit | ObjectInherit</c>).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsAclPathInspector(SecretDirectoryPolicy policy) : ISecretPathInspector
{
    /// <inheritdoc />
    public SecretPathNode? Inspect(string path)
    {
        var info = new DirectoryInfo(path);
        if (!info.Exists)
            return null;

        var security = info.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var aces = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => new SecretAce(r.IdentityReference.Value, r.AccessControlType == AccessControlType.Allow, r.IsInherited, (int)r.FileSystemRights))
            .ToArray();
        var acl = new SecretDirectoryAcl(security.GetOwner(typeof(SecurityIdentifier))?.Value, security.AreAccessRulesProtected, aces);
        return new SecretPathNode(path, info.Attributes.HasFlag(FileAttributes.ReparsePoint), acl);
    }

    /// <inheritdoc />
    public void CreateProtected(string path)
    {
        ArgumentNullException.ThrowIfNull(policy);
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in policy.AllowedSids)
        {
            security.AddAccessRule(new FileSystemAccessRule(
                new SecurityIdentifier(sid), FileSystemRights.FullControl,
                InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit,
                PropagationFlags.None, AccessControlType.Allow));
        }

        security.SetOwner(new SecurityIdentifier(SecretDirectoryPolicy.AdministratorsSid));
        new DirectoryInfo(path).Create(security);
    }
}
