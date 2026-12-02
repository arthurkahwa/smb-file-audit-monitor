using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// DPAPI-Schutz über <see cref="ProtectedData"/> (Spec 0.4, 9.1). Standard ist <see cref="DataProtectionScope.CurrentUser"/>:
/// nur das Dienstkonto, das die Geheimnisse geschrieben hat, kann sie entschlüsseln. Der Maschinenbereich
/// (<see cref="DataProtectionScope.LocalMachine"/>) erlaubt jedem lokalen Benutzer mit Dateizugriff das Entschlüsseln
/// und ist daher nur auf ausdrücklichen Wunsch zu verwenden. Die pro Geheimnis abgeleitete Entropie bleibt in beiden Fällen.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiBlobProtector : IBlobProtector
{
    private readonly DataProtectionScope _scope;

    /// <summary>Erzeugt den Protector.</summary>
    /// <param name="scope">Standard: aktueller Benutzer (Dienstkonto). <c>LocalMachine</c> nur als bewusste Ausnahme.</param>
    public DpapiBlobProtector(DataProtectionScope scope = DataProtectionScope.CurrentUser) => _scope = scope;

    /// <inheritdoc />
    public byte[] Protect(byte[] plaintext, byte[] entropy) => ProtectedData.Protect(plaintext, entropy, _scope);

    /// <inheritdoc />
    public byte[] Unprotect(byte[] blob, byte[] entropy) => ProtectedData.Unprotect(blob, entropy, _scope);
}

/// <summary>
/// Dateisystemzugriff der Pfadkettenprüfung unter Windows: liest Reparse-Point-Kennzeichen, Besitzer und ACEs
/// und legt fehlende Ordner mit geschützter DACL an (Vererbung aus, Vollzugriff nur SYSTEM, Administratoren und
/// Dienstkonto, Besitzer Administratoren). Dateien darin erben die Einträge (<c>ContainerInherit | ObjectInherit</c>),
/// auch die temporäre Datei des atomaren Schreibens. Die Entscheidungen trifft <see cref="SecretDirectoryPolicy"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsSecretPathInspector : ISecretPathInspector
{
    private readonly SecretDirectoryPolicy _policy;

    /// <summary>Erzeugt den Inspektor.</summary>
    public WindowsSecretPathInspector(SecretDirectoryPolicy policy) =>
        _policy = policy ?? throw new ArgumentNullException(nameof(policy));

    /// <inheritdoc />
    public SecretPathNode? Inspect(string path)
    {
        var info = new DirectoryInfo(path);
        if (!info.Exists)
            return null;

        var security = info.GetAccessControl(AccessControlSections.Access | AccessControlSections.Owner);
        var aces = security.GetAccessRules(includeExplicit: true, includeInherited: true, typeof(SecurityIdentifier))
            .Cast<FileSystemAccessRule>()
            .Select(r => new SecretAce(
                r.IdentityReference.Value,
                r.AccessControlType == AccessControlType.Allow,
                r.IsInherited,
                (int)r.FileSystemRights)) // rohe Maske; die Klassifikation (fail-closed) liegt in SecretAccessMask
            .ToArray();
        var acl = new SecretDirectoryAcl(
            security.GetOwner(typeof(SecurityIdentifier))?.Value,
            security.AreAccessRulesProtected,
            aces);
        return new SecretPathNode(path, info.Attributes.HasFlag(FileAttributes.ReparsePoint), acl);
    }

    /// <inheritdoc />
    public void CreateProtected(string path)
    {
        // Direkt mit geschützter DACL anlegen, nie erst mit geerbten Rechten (kein offenes Zeitfenster)
        var security = new DirectorySecurity();
        security.SetAccessRuleProtection(isProtected: true, preserveInheritance: false);
        foreach (var sid in _policy.AllowedSids)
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

/// <summary>
/// <see cref="ISecretStore"/> für Windows: eine DPAPI-geschützte Datei je Geheimnis (HMAC-Schlüssel für
/// <c>SubjectKey</c>, Verbindungsdaten, <c>NotifyApiKey</c>) in einem per DACL gesperrten Verzeichnis. Vor jedem Zugriff
/// wird die gesamte Pfadkette von <c>%ProgramData%</c> bis zum Verzeichnis geprüft (keine Reparse-Points, Besitzer,
/// ACEs); Dateien werden exklusiv und ohne Links geöffnet. Der Schutzbereich steht zusätzlich als Header im
/// geschützten Payload (keine Herabstufung auf <c>LocalMachine</c>). Geschrieben und gelesen wird unter dem
/// Dienstkonto (DPAPI <c>CurrentUser</c>).
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiSecretStore : ISecretStore
{
    private readonly FileSecretStore _inner;

    /// <summary>Erzeugt den Store.</summary>
    /// <param name="directory">Secret-Verzeichnis unterhalb von <paramref name="trustRoot"/>, z. B. <c>%ProgramData%\SmbFileAuditMonitor\secrets</c>.</param>
    /// <param name="serviceAccountSid">SID des Dienstkontos; Standard der aktuelle Prozess-Benutzer.</param>
    /// <param name="scope">DPAPI-Bereich; Standard <c>CurrentUser</c>, <c>LocalMachine</c> nur als ausdrückliche Ausnahme.</param>
    /// <param name="trustRoot">Vertrauenswurzel der Pfadkette; Standard <c>%ProgramData%</c>.</param>
    public DpapiSecretStore(
        string directory,
        string? serviceAccountSid = null,
        DataProtectionScope scope = DataProtectionScope.CurrentUser,
        string? trustRoot = null)
    {
        var policy = new SecretDirectoryPolicy(serviceAccountSid ?? WindowsIdentity.GetCurrent().User!.Value);
        var guard = new ChainValidatingSecretDirectoryGuard(trustRoot ?? DefaultTrustRoot, policy, new WindowsSecretPathInspector(policy));
        var secretScope = scope == DataProtectionScope.LocalMachine ? SecretScope.LocalMachine : SecretScope.CurrentUser;
        _inner = new FileSecretStore(directory, new DpapiBlobProtector(scope), guard, secretScope);
    }

    /// <summary>Vertrauenswurzel der Pfadkette: <c>%ProgramData%</c>.</summary>
    public static string DefaultTrustRoot { get; } = Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData);

    /// <summary>Standardverzeichnis unter <c>%ProgramData%</c>.</summary>
    public static string DefaultDirectory { get; } = Path.Combine(DefaultTrustRoot, "SmbFileAuditMonitor", "secrets");

    /// <inheritdoc />
    public byte[]? Get(string name) => _inner.Get(name);

    /// <inheritdoc />
    public void Set(string name, byte[] value) => _inner.Set(name, value);

    /// <inheritdoc />
    public bool Remove(string name) => _inner.Remove(name);
}
