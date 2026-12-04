using System.ComponentModel;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Microsoft.Win32.SafeHandles;

namespace SmbFileAuditMonitor.LoadTests.Throughput;

/// <summary>
/// Netzwerkanmeldung für die Dateioperationen des Generators (Windows): <c>LogonUser</c> mit
/// <c>LOGON32_LOGON_NEW_CREDENTIALS</c>. Lokal bleibt der Prozess unter seinem Konto (z. B. SYSTEM für Ledger und Probe);
/// Zugriffe über SMB (UNC-Pfad) authentifizieren sich als der angegebene Domänenbenutzer, wie ein normaler Mitarbeiter.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed partial class ShareLogon : IDisposable
{
    private const int LogonNewCredentials = 9;
    private const int ProviderWinNt50 = 3;
    private readonly SafeAccessTokenHandle _token;

    private ShareLogon(SafeAccessTokenHandle token) => _token = token;

    /// <summary>Meldet <paramref name="user"/> (<c>name@domäne</c> oder <c>DOMÄNE\name</c>) für Netzwerkzugriffe an.</summary>
    public static ShareLogon Create(string user, string password)
    {
        ArgumentException.ThrowIfNullOrEmpty(user);
        string? domain = null;
        var name = user;
        if (user.Contains('\\', StringComparison.Ordinal))
        {
            domain = user[..user.IndexOf('\\', StringComparison.Ordinal)];
            name = user[(user.IndexOf('\\', StringComparison.Ordinal) + 1)..];
        }

        if (!LogonUser(name, domain, password, LogonNewCredentials, ProviderWinNt50, out var token))
        {
            throw new Win32Exception(Marshal.GetLastPInvokeError(), "Netzwerkanmeldung für die Freigabe fehlgeschlagen.");
        }

        return new ShareLogon(token);
    }

    /// <summary>Führt <paramref name="action"/> mit den Netzwerk-Anmeldedaten aus.</summary>
    public void Run(Action action) => WindowsIdentity.RunImpersonated(_token, action);

    /// <inheritdoc />
    public void Dispose() => _token.Dispose();

    [LibraryImport("advapi32.dll", EntryPoint = "LogonUserW", SetLastError = true, StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool LogonUser(string user, string? domain, string password, int logonType, int provider, out SafeAccessTokenHandle token);
}
