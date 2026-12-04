using System.Net;
using System.Net.Sockets;

namespace SmbFileAuditMonitor.LoadTests.Api;

/// <summary>
/// Feste Zuordnung Hostname → IP für Testclients ohne passenden DNS (z. B. Mac außerhalb der Lab-Domäne), Format
/// <c>host=ip[,host=ip]</c> aus <c>--host-map</c> bzw. <c>E2E_HOST_MAP</c>. Hostname, SNI und Host-Header bleiben
/// unverändert; nur die TCP-Verbindung geht an die angegebene Adresse.
/// </summary>
public sealed class HostMap
{
    private readonly Dictionary<string, IPAddress> _map = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>Leere Zuordnung (normaler DNS).</summary>
    public static HostMap None { get; } = new();

    /// <summary>Einträge.</summary>
    public IReadOnlyDictionary<string, IPAddress> Entries => _map;

    /// <summary>Liest <c>host=ip[,host=ip]</c>; leer oder <c>null</c> ergibt <see cref="None"/>.</summary>
    public static HostMap Parse(string? text)
    {
        var map = new HostMap();
        foreach (var part in (text ?? string.Empty).Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries))
        {
            var kv = part.Split('=', 2, StringSplitOptions.TrimEntries);
            if (kv.Length != 2 || !IPAddress.TryParse(kv[1], out var ip))
            {
                throw new ArgumentException($"Ungültiger Eintrag '{part}' (erwartet host=ip).");
            }

            map._map[kv[0]] = ip;
        }

        return map;
    }

    /// <summary>HTTP-Handler mit Zuordnung (und optional ohne Zertifikatsprüfung, nur Lab).</summary>
    public SocketsHttpHandler CreateHandler(bool ignoreTlsErrors, int maxConnections = 64)
    {
        var handler = new SocketsHttpHandler
        {
            MaxConnectionsPerServer = maxConnections,
            PooledConnectionLifetime = TimeSpan.FromMinutes(5),
        };
        if (ignoreTlsErrors)
        {
#pragma warning disable CA5359 // Nur Lab mit eigener CA, ausdrücklich per --insecure eingeschaltet
            handler.SslOptions.RemoteCertificateValidationCallback = (_, _, _, _) => true;
#pragma warning restore CA5359
        }

        if (_map.Count > 0)
        {
            handler.ConnectCallback = ConnectAsync;
        }

        return handler;
    }

    private async ValueTask<Stream> ConnectAsync(SocketsHttpConnectionContext context, CancellationToken ct)
    {
        var socket = new Socket(SocketType.Stream, ProtocolType.Tcp) { NoDelay = true };
        try
        {
            if (_map.TryGetValue(context.DnsEndPoint.Host, out var ip))
            {
                await socket.ConnectAsync(new IPEndPoint(ip, context.DnsEndPoint.Port), ct).ConfigureAwait(false);
            }
            else
            {
                await socket.ConnectAsync(context.DnsEndPoint, ct).ConfigureAwait(false);
            }

            return new NetworkStream(socket, ownsSocket: true);
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }
}
