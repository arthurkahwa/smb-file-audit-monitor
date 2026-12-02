using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.Shares;
using SmbFileAuditMonitor.WatcherService.Interop;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Löst Freigabenamen über den lokalen Server-Dienst auf (<c>NetShareGetInfo</c>, Level 2; Spec 3b.1).
/// Level 2 erfordert lokale Administratorrechte des Dienstkontos. Die Auswertung der Antwort liegt in
/// <see cref="ShareInfoInterpreter"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class NetShareResolver : IShareResolver
{
    private const uint Level = 2;

    /// <inheritdoc />
    public ShareResolution Resolve(string shareName)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(shareName);

        var buffer = IntPtr.Zero;
        try
        {
            // serverName null = lokaler Server; der Watcher läuft immer auf dem Dateiserver selbst
            var status = NativeMethods.NetShareGetInfo(null, shareName, Level, out buffer);
            if (status != NativeMethods.NerrSuccess || buffer == IntPtr.Zero)
                return ShareInfoInterpreter.Interpret(shareName, status, 0, null);

            var info = Marshal.PtrToStructure<NativeMethods.ShareInfo2>(buffer);
            var path = info.Path == IntPtr.Zero ? null : Marshal.PtrToStringUni(info.Path);
            return ShareInfoInterpreter.Interpret(shareName, status, info.Type, path);
        }
        finally
        {
            if (buffer != IntPtr.Zero)
                _ = NativeMethods.NetApiBufferFree(buffer);
        }
    }
}
