using System.Collections.Concurrent;
using Microsoft.AspNetCore.SignalR.Client;
using SmbFileAuditMonitor.LoadTests.Reporting;

namespace SmbFileAuditMonitor.LoadTests.Api;

/// <summary>Live-Ereignis, wie es der Hub sendet (nur die benötigten Felder).</summary>
public sealed record LiveEvent(long Id, DateTimeOffset Timestamp, string Action, string FilePath);

/// <summary>Ergebnis der Zustellmessung.</summary>
public sealed record HubResult(int Clients, int Sent, long Delivered, long Lost, long Duplicates, double? P50Ms, double? P95Ms, double? P99Ms);

/// <summary>
/// Hält <c>clients</c> SignalR-Verbindungen (SubscribeToAll) und misst je Client die Zustellung markierter Ereignisse:
/// Latenz = Empfang minus Zeitpunkt, an dem der Sender das Ereignis geschrieben hat (gleiche Uhr, kein Versatz).
/// </summary>
public sealed class HubFanout : IAsyncDisposable
{
    private readonly List<HubConnection> _connections = [];
    private readonly ConcurrentDictionary<(int Client, string Key), ConcurrentBag<DateTimeOffset>> _received = new();
    private readonly Func<LiveEvent, string?> _key;

    private HubFanout(Func<LiveEvent, string?> key) => _key = key;

    /// <summary>Baut die Verbindungen auf; <paramref name="key"/> liefert die Markierung eines Ereignisses oder <c>null</c>.</summary>
    public static async Task<HubFanout> StartAsync(ConsoleApi api, string token, int clients, Func<LiveEvent, string?> key, CancellationToken ct = default)
    {
        ArgumentNullException.ThrowIfNull(api);
        var fanout = new HubFanout(key);
        for (var i = 0; i < clients; i++)
        {
            var client = i;
            var connection = new HubConnectionBuilder()
                .WithUrl(new Uri(api.BaseUrl, "hubs/audit"), o => api.ConfigureHub(o, token))
                .WithAutomaticReconnect()
                .Build();
            connection.On<LiveEvent>("ReceiveAuditEvent", ev =>
            {
                var now = DateTimeOffset.UtcNow;
                if (fanout._key(ev) is { } k)
                {
                    fanout._received.GetOrAdd((client, k), _ => []).Add(now);
                }
            });
            await connection.StartAsync(ct).ConfigureAwait(false);
            await connection.InvokeAsync("SubscribeToAll", ct).ConfigureAwait(false);
            fanout._connections.Add(connection);
        }

        return fanout;
    }

    /// <summary>Wertet die Zustellung der gesendeten Ereignisse (Markierung → Sendezeit) aus.</summary>
    public HubResult Evaluate(IReadOnlyDictionary<string, DateTimeOffset> sent)
    {
        ArgumentNullException.ThrowIfNull(sent);
        var latencies = new List<double>();
        long delivered = 0, lost = 0, duplicates = 0;
        for (var c = 0; c < _connections.Count; c++)
        {
            foreach (var (key, sentOn) in sent)
            {
                if (!_received.TryGetValue((c, key), out var times) || times.IsEmpty)
                {
                    lost++;
                    continue;
                }

                delivered++;
                duplicates += times.Count - 1;
                latencies.Add((times.Min() - sentOn).TotalMilliseconds);
            }
        }

        return new HubResult(_connections.Count, sent.Count, delivered, lost, duplicates,
            Stats.Percentile(latencies, 50), Stats.Percentile(latencies, 95), Stats.Percentile(latencies, 99));
    }

    /// <summary>Wartet, bis alle Clients alle Ereignisse erhalten haben, höchstens <paramref name="timeout"/>.</summary>
    public async Task WaitForAsync(IReadOnlyCollection<string> keys, TimeSpan timeout)
    {
        ArgumentNullException.ThrowIfNull(keys);
        var until = DateTimeOffset.UtcNow + timeout;
        while (DateTimeOffset.UtcNow < until)
        {
            var missing = false;
            for (var c = 0; c < _connections.Count && !missing; c++)
            {
                missing = keys.Any(k => !_received.ContainsKey((c, k)));
            }

            if (!missing)
            {
                return;
            }

            await Task.Delay(250).ConfigureAwait(false);
        }
    }

    /// <inheritdoc />
    public async ValueTask DisposeAsync()
    {
        foreach (var c in _connections)
        {
            await c.DisposeAsync().ConfigureAwait(false);
        }
    }
}
