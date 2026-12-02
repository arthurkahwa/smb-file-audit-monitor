using System.Runtime.Versioning;
using System.Security.Cryptography;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Security;

/// <summary>DPAPI-Schutz (Maschinenbereich) für <see cref="FileSecretStore"/> der WebApp unter Windows/IIS (Spec 9.1).</summary>
[SupportedOSPlatform("windows")]
public sealed class DpapiBlobProtector : IBlobProtector
{
    /// <inheritdoc />
    public byte[] Protect(byte[] plaintext, byte[] entropy) => ProtectedData.Protect(plaintext, entropy, DataProtectionScope.LocalMachine);

    /// <inheritdoc />
    public byte[] Unprotect(byte[] blob, byte[] entropy) => ProtectedData.Unprotect(blob, entropy, DataProtectionScope.LocalMachine);
}
