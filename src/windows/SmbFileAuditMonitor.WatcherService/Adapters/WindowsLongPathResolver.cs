using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.WatcherService.Interop;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// Expandiert 8.3-Kurznamen über <c>GetLongPathNameW</c> (Spec 3b.1). Aufrufe erfolgen mit <c>\\?\</c>-Präfix,
/// damit auch Pfade über 260 Zeichen ohne App-Manifest funktionieren. Die Logik für gelöschte Blätter und
/// Präfixe liegt in <see cref="LongPathExpansion"/>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsLongPathResolver : ILongPathResolver
{
    private const int StackBufferChars = 520;

    /// <inheritdoc />
    public string Expand(string path) => LongPathExpansion.Expand(path, NativeLongName);

    private static string? NativeLongName(string path)
    {
        var wasExtended = path.StartsWith(@"\\?\", StringComparison.Ordinal);
        var result = Call(LongPathExpansion.ToExtended(path));
        if (result is null)
            return null;
        return wasExtended ? result : LongPathExpansion.FromExtended(result);
    }

    private static unsafe string? Call(string extendedPath)
    {
        uint capacity = StackBufferChars;
        while (true)
        {
            var buffer = new char[capacity];
            uint length;
            fixed (char* p = buffer)
                length = NativeMethods.GetLongPathName(extendedPath, p, capacity);

            if (length == 0)
                return null; // Pfad existiert nicht (mehr) oder kein Zugriff – Aufrufer weicht auf den Elternpfad aus
            if (length < capacity)
                return new string(buffer, 0, (int)length);
            capacity = length; // Puffer zu klein: length enthält die benötigte Größe inkl. Nullterminator
        }
    }
}
