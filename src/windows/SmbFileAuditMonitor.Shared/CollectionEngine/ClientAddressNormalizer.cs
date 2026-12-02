using System.Net;
using System.Net.Sockets;

namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Prüft und vereinheitlicht die Client-Adresse aus Ereignis 5145 (Feld <c>IpAddress</c>) für
/// <c>FileAuditEvents.ClientIpAddress</c> (<c>nvarchar(45)</c>, Spec 3b.4 Punkt 7).
/// </summary>
public static class ClientAddressNormalizer
{
    /// <summary>Maximale Länge einer IPv6-Textform (inkl. eingebettetem IPv4-Teil).</summary>
    public const int MaxLength = 45;

    /// <summary>
    /// Liefert die kanonische Textform: IPv6-Zonenkennung (<c>%12</c>) entfernt, IPv4-gemappte Adressen
    /// (<c>::ffff:a.b.c.d</c>) als IPv4, IPv6 komprimiert in Kleinbuchstaben. Loopback bleibt gültig.
    /// Platzhalter (<c>-</c>), nicht spezifizierte Adressen, Hostnamen und Kurzformen wie <c>10.1.2</c> werden abgelehnt.
    /// </summary>
    public static bool TryNormalize(string? raw, out string normalized)
    {
        normalized = string.Empty;
        if (string.IsNullOrWhiteSpace(raw))
            return false;

        var text = raw.Trim();
        var zone = text.IndexOf('%', StringComparison.Ordinal);
        if (zone >= 0)
        {
            if (zone == text.Length - 1)
                return false;
            text = text[..zone];
        }

        var isV6 = text.Contains(':', StringComparison.Ordinal);
        // IPAddress akzeptiert Kurzformen ("1" = 0.0.0.1); Windows protokolliert immer die volle Punktschreibweise
        if (!isV6 && text.Count(c => c == '.') != 3)
            return false;
        if (!IPAddress.TryParse(text, out var address))
            return false;

        if (address.IsIPv4MappedToIPv6)
            address = address.MapToIPv4();
        if (address.Equals(IPAddress.Any) || address.Equals(IPAddress.IPv6Any))
            return false;
        if (address.AddressFamily is not (AddressFamily.InterNetwork or AddressFamily.InterNetworkV6))
            return false;

        var result = address.ToString();
        if (result.Length > MaxLength)
            return false;
        normalized = result;
        return true;
    }
}
