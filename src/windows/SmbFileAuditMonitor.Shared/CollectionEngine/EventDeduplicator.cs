using System.Globalization;
using System.Security.Cryptography;
using System.Text;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Berechnet den deterministischen <c>EventKey</c> für die Deduplizierung vor dem Ledger-Insert (Spec 3b.9).
/// </summary>
public interface IEventDeduplicator
{
    /// <summary>HMAC-SHA256 (hex, klein) über Server, Pfad, Aktion, Zeit-Bucket und Subjekt-SID.</summary>
    string ComputeKey(string machineName, CorrelatedEvent e);
}

/// <summary>
/// Standardimplementierung; der Zeit-Bucket entspricht dem Coalescing-Fenster. Geschlüsselt, weil SIDs
/// wenig Entropie haben: ein ungeschlüsselter Hash im Ledger wäre per Durchprobieren re-identifizierbar.
/// </summary>
public sealed class EventDeduplicator : IEventDeduplicator
{
    private const int MinKeyBytes = 32;
    private readonly byte[] _key;
    private readonly long _bucketTicks;

    /// <summary>Erzeugt den Deduplikator.</summary>
    /// <param name="key">HMAC-Schlüssel aus dem Secret-Store, mindestens 32 Byte.</param>
    /// <param name="coalesceWindowMs">Breite des Zeit-Buckets in Millisekunden.</param>
    public EventDeduplicator(byte[] key, int coalesceWindowMs)
    {
        ArgumentNullException.ThrowIfNull(key);
        if (key.Length < MinKeyBytes)
            throw new ArgumentException($"HMAC-Schlüssel muss mindestens {MinKeyBytes} Byte lang sein.", nameof(key));
        ArgumentOutOfRangeException.ThrowIfNegativeOrZero(coalesceWindowMs);
        _key = (byte[])key.Clone();
        _bucketTicks = TimeSpan.FromMilliseconds(coalesceWindowMs).Ticks;
    }

    /// <inheritdoc />
    public string ComputeKey(string machineName, CorrelatedEvent e)
    {
        ArgumentException.ThrowIfNullOrWhiteSpace(machineName);
        ArgumentNullException.ThrowIfNull(e);

        var bucket = e.Timestamp.Ticks / _bucketTicks;
        var input = string.Join('|',
            machineName.ToUpperInvariant(),
            e.CanonicalPath,
            e.Action.ToString(),
            bucket.ToString(CultureInfo.InvariantCulture),
            e.Subject?.Sid.ToUpperInvariant() ?? "UNKNOWN");

        return Convert.ToHexStringLower(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(input)));
    }
}
