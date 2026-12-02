using System.Runtime.Versioning;
using System.Security.Principal;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WatcherService.Adapters;

namespace SmbFileAuditMonitor.WatcherService.Hosting;

/// <summary>
/// Schutz des Datenverzeichnisses (Spool, Scrub-Journal, Identitätspuffer, InstanceId) mit derselben Richtlinie wie das
/// Secret-Verzeichnis: Vollzugriff nur für SYSTEM, Administratoren und das Dienstkonto, Vererbung aus, Pfadkette ab
/// <c>%ProgramData%</c> geprüft. Fehlende Glieder werden geschützt angelegt; ein bestehendes, zu offenes Verzeichnis
/// verhindert den Start.
/// </summary>
[SupportedOSPlatform("windows")]
public static class WindowsDataDirectoryGuard
{
    /// <summary>Wächter für das Dienstkonto des laufenden Prozesses.</summary>
    /// <param name="trustRoot">Vertrauenswurzel; Standard <c>%ProgramData%</c>.</param>
    public static ISecretDirectoryGuard Create(string? trustRoot = null)
    {
        var policy = new SecretDirectoryPolicy(WindowsIdentity.GetCurrent().User!.Value);
        return new ChainValidatingSecretDirectoryGuard(trustRoot ?? DpapiSecretStore.DefaultTrustRoot, policy,
            new WindowsSecretPathInspector(policy));
    }
}
