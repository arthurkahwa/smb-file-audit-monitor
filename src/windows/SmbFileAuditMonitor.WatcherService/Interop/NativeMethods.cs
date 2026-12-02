using System.Runtime.InteropServices;
using System.Runtime.Versioning;

namespace SmbFileAuditMonitor.WatcherService.Interop;

/// <summary>P/Invoke-Deklarationen (netapi32, kernel32).</summary>
[SupportedOSPlatform("windows")]
internal static unsafe partial class NativeMethods
{
    /// <summary>Erfolg für Netzwerk-API-Aufrufe.</summary>
    internal const uint NerrSuccess = 0;

    /// <summary>
    /// <c>SHARE_INFO_2</c> in nativer Feldreihenfolge; Zeichenketten als Zeiger, damit die Struktur blittable bleibt.
    /// </summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct ShareInfo2
    {
        internal IntPtr NetName;
        internal uint Type;
        internal IntPtr Remark;
        internal uint Permissions;
        internal uint MaxUses;
        internal uint CurrentUses;
        internal IntPtr Path;
        internal IntPtr Password;
    }

    /// <summary><c>NetShareGetInfo</c>; Puffer mit <see cref="NetApiBufferFree"/> freigeben.</summary>
    [LibraryImport("netapi32.dll", StringMarshalling = StringMarshalling.Utf16)]
    internal static partial uint NetShareGetInfo(string? serverName, string netName, uint level, out IntPtr bufPtr);

    /// <summary>Gibt einen von der Netzwerk-API allozierten Puffer frei.</summary>
    [LibraryImport("netapi32.dll")]
    internal static partial uint NetApiBufferFree(IntPtr buffer);

    /// <summary>
    /// <c>GetLongPathNameW</c>: Rückgabe 0 = Fehler, größer als <paramref name="bufferLength"/> = benötigte
    /// Puffergröße inkl. Nullterminator, sonst Länge ohne Nullterminator.
    /// </summary>
    [LibraryImport("kernel32.dll", EntryPoint = "GetLongPathNameW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    internal static partial uint GetLongPathName(string shortPath, char* buffer, uint bufferLength);

    /// <summary><c>FILE_READ_ATTRIBUTES</c>: genügt für Identitätsabfragen, sperrt die Datei nicht.</summary>
    internal const uint FileReadAttributes = 0x80;

    /// <summary><c>FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE</c>.</summary>
    internal const uint FileShareAll = 0x7;

    /// <summary><c>OPEN_EXISTING</c>.</summary>
    internal const uint OpenExisting = 3;

    /// <summary><c>FILE_FLAG_BACKUP_SEMANTICS</c>: nötig, um Ordner zu öffnen.</summary>
    internal const uint FileFlagBackupSemantics = 0x02000000;

    /// <summary><c>FILE_FLAG_OPEN_REPARSE_POINT</c>: Links nicht verfolgen (Identität des Links selbst).</summary>
    internal const uint FileFlagOpenReparsePoint = 0x00200000;

    /// <summary><c>FILE_INFO_BY_HANDLE_CLASS.FileStandardInfo</c>.</summary>
    internal const int FileStandardInfoClass = 1;

    /// <summary><c>FILE_INFO_BY_HANDLE_CLASS.FileIdInfo</c>.</summary>
    internal const int FileIdInfoClass = 18;

    /// <summary><c>FILE_STANDARD_INFO</c>; benötigt wird <see cref="NumberOfLinks"/> (Hardlinks).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct FileStandardInfo
    {
        internal long AllocationSize;
        internal long EndOfFile;
        internal uint NumberOfLinks;
        internal byte DeletePending;
        internal byte Directory;
    }

    /// <summary><c>FILE_ID_INFO</c>: Volume-Seriennummer und 128-Bit-File-ID (NTFS und ReFS).</summary>
    [StructLayout(LayoutKind.Sequential)]
    internal struct FileIdInfo
    {
        internal ulong VolumeSerialNumber;
        internal ulong FileIdLow;
        internal ulong FileIdHigh;
    }

    /// <summary><c>CreateFileW</c>; das Handle mit <see cref="Microsoft.Win32.SafeHandles.SafeFileHandle"/> schließen.</summary>
    [LibraryImport("kernel32.dll", EntryPoint = "CreateFileW", StringMarshalling = StringMarshalling.Utf16, SetLastError = true)]
    internal static partial Microsoft.Win32.SafeHandles.SafeFileHandle CreateFile(string fileName, uint desiredAccess,
        uint shareMode, IntPtr securityAttributes, uint creationDisposition, uint flagsAndAttributes, IntPtr templateFile);

    /// <summary><c>GetFileInformationByHandleEx</c>.</summary>
    [LibraryImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    internal static partial bool GetFileInformationByHandleEx(Microsoft.Win32.SafeHandles.SafeFileHandle file,
        int infoClass, void* info, uint bufferSize);
}
