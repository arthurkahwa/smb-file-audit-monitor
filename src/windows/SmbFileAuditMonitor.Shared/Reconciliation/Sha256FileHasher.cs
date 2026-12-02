using System.Buffers;
using System.Security.Cryptography;

namespace SmbFileAuditMonitor.Shared.Reconciliation;

/// <summary>
/// SHA-256 über den Inhalt kleiner Dateien. Liest höchstens die aufgelistete Länge (wächst die Datei, gilt sie als
/// geändert und erhält keinen Hash), folgt dem Pfad nur für reguläre Dateien und wirft außer bei Abbruch nie.
/// </summary>
public sealed class Sha256FileHasher : IFileHasher
{
    private const int BufferSize = 64 * 1024;

    /// <inheritdoc />
    public string? Hash(string path, long length, CancellationToken ct)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(path);
        ArgumentOutOfRangeException.ThrowIfNegative(length);
        var buffer = ArrayPool<byte>.Shared.Rent(BufferSize);
        try
        {
            var attributes = File.GetAttributes(path);
            if ((attributes & (FileAttributes.Directory | FileAttributes.ReparsePoint)) != 0)
                return null;

            using var stream = new FileStream(path, new FileStreamOptions
            {
                Mode = FileMode.Open,
                Access = FileAccess.Read,
                Share = FileShare.ReadWrite | FileShare.Delete,
                Options = FileOptions.SequentialScan,
            });
            using var hash = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            long total = 0;
            int read;
            while ((read = stream.Read(buffer, 0, BufferSize)) > 0)
            {
                ct.ThrowIfCancellationRequested();
                total += read;
                if (total > length)
                    return null;
                hash.AppendData(buffer, 0, read);
            }
            return Convert.ToHexStringLower(hash.GetHashAndReset());
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or NotSupportedException or ArgumentException)
        {
            return null;
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(buffer);
        }
    }
}
