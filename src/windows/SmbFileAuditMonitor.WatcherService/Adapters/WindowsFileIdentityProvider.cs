using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.WatcherService.Interop;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Liest Volume-Seriennummer und File-ID über <c>GetFileInformationByHandleEx(FileIdInfo)</c> (#49). Das Handle wird
/// nur mit <c>FILE_READ_ATTRIBUTES</c> und voller Freigabe geöffnet, damit Benutzer nie behindert werden; Ordner über
/// <c>FILE_FLAG_BACKUP_SEMANTICS</c>, Links ohne Verfolgung. Fehler (Datei weg, kein Zugriff) liefern <c>false</c>.
/// Die Hardlink-Anzahl stammt aus <c>FileStandardInfo</c>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsFileIdentityProvider : IFileIdentityProvider
{
    /// <inheritdoc />
    public unsafe bool TryGetIdentity(string path, out FileIdentity identity)
    {
        identity = default;
        if (string.IsNullOrEmpty(path))
            return false;
        try
        {
            using var handle = NativeMethods.CreateFile(LongPathExpansion.ToExtended(path), NativeMethods.FileReadAttributes,
                NativeMethods.FileShareAll, IntPtr.Zero, NativeMethods.OpenExisting,
                NativeMethods.FileFlagBackupSemantics | NativeMethods.FileFlagOpenReparsePoint, IntPtr.Zero);
            if (handle.IsInvalid)
                return false;

            NativeMethods.FileIdInfo info;
            if (!NativeMethods.GetFileInformationByHandleEx(handle, NativeMethods.FileIdInfoClass, &info,
                    (uint)sizeof(NativeMethods.FileIdInfo)))
                return false;

            // Hardlinks teilen die File-ID; die Anzahl entscheidet im Coalescer, ob die ID als Beweis taugt
            NativeMethods.FileStandardInfo standard;
            if (!NativeMethods.GetFileInformationByHandleEx(handle, NativeMethods.FileStandardInfoClass, &standard,
                    (uint)sizeof(NativeMethods.FileStandardInfo)))
                return false;

            identity = new FileIdentity(info.VolumeSerialNumber, new UInt128(info.FileIdHigh, info.FileIdLow),
                standard.NumberOfLinks);
            return true;
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return false;
        }
    }
}
