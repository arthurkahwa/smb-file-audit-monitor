using System.Runtime.Versioning;
using System.Security;
using System.Security.AccessControl;
using System.Security.Principal;
using SmbFileAuditMonitor.Shared.Auditing;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Liest die SACL eines lokalen Ordners über <c>DirectoryInfo.GetAccessControl(Audit)</c>. Das Lesen verlangt
/// <c>SeSecurityPrivilege</c> (Dienstkonto in der Gruppe der lokalen Administratoren); .NET aktiviert das Privileg
/// dafür selbst. Es wird nur gelesen, nie geschrieben. Die Bewertung liegt plattformneutral in <see cref="SaclVerifier"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class FileSecuritySaclReader : ISaclReader
{
    /// <inheritdoc />
    public Task<SaclReadResult> ReadAsync(string localPath, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(localPath);
        ct.ThrowIfCancellationRequested();
        return Task.Run(() => Read(localPath), ct);
    }

    private static SaclReadResult Read(string localPath)
    {
        if (!Path.IsPathFullyQualified(localPath))
            return SaclReadResult.Unreachable("Lokaler Pfad ist nicht vollständig qualifiziert.");

        try
        {
            var directory = new DirectoryInfo(localPath);
            if (!directory.Exists)
                return SaclReadResult.Unreachable("Ordner nicht vorhanden.");

            var security = directory.GetAccessControl(AccessControlSections.Audit);
            var rules = new List<SaclAuditRule>();
            foreach (var item in security.GetAuditRules(true, true, typeof(SecurityIdentifier)))
            {
                if (item is not FileSystemAuditRule rule)
                    continue;
                // Eine Zeile über der Obergrenze genügt dem Verifier, um die SACL als unplausibel abzulehnen
                if (rules.Count > SaclVerifier.MaxRules)
                    break;
                rules.Add(new SaclAuditRule(
                    rule.IdentityReference.Value,
                    unchecked((uint)(int)rule.FileSystemRights),
                    rule.AuditFlags.HasFlag(AuditFlags.Success),
                    rule.AuditFlags.HasFlag(AuditFlags.Failure),
                    rule.PropagationFlags.HasFlag(PropagationFlags.InheritOnly),
                    rule.InheritanceFlags.HasFlag(InheritanceFlags.ContainerInherit),
                    rule.InheritanceFlags.HasFlag(InheritanceFlags.ObjectInherit),
                    rule.PropagationFlags.HasFlag(PropagationFlags.NoPropagateInherit)));
            }

            return SaclReadResult.Ok(rules);
        }
        catch (Exception ex) when (ex is DirectoryNotFoundException or FileNotFoundException)
        {
            return SaclReadResult.Unreachable("Ordner nicht vorhanden.");
        }
        catch (Exception ex) when (ex is UnauthorizedAccessException or PrivilegeNotHeldException or SecurityException)
        {
            return SaclReadResult.Failed("SACL nicht lesbar: Zugriff verweigert oder SeSecurityPrivilege fehlt.");
        }
        catch (IOException)
        {
            return SaclReadResult.Unreachable("Ordner nicht lesbar (E/A-Fehler).");
        }
    }
}
