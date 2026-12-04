using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Net.WebSockets;
using Microsoft.AspNetCore.Http.Connections.Client;

namespace SmbFileAuditMonitor.LoadTests.Api;

/// <summary>
/// Zugang zur REST-API und zum Hub der Konsole: Login per <c>/api/auth/login</c> (JWT wie iPad/Mac), vorkonfigurierte
/// HTTP-Clients und SignalR-Verbindungsoptionen; beides mit optionaler <see cref="HostMap"/> und Lab-TLS.
/// </summary>
public sealed class ConsoleApi(Uri baseUrl, bool ignoreTlsErrors = false, HostMap? hostMap = null)
{
    /// <summary>Basis-URL mit abschließendem Schrägstrich.</summary>
    public Uri BaseUrl { get; } = new(baseUrl.ToString().TrimEnd('/') + "/");

    /// <summary>Zertifikatsfehler ignorieren (nur Lab).</summary>
    public bool IgnoreTlsErrors { get; } = ignoreTlsErrors;

    /// <summary>Hostname-Zuordnung.</summary>
    public HostMap HostMap { get; } = hostMap ?? HostMap.None;

    /// <summary>Holt ein Token.</summary>
    public async Task<string> LoginAsync(string user, string password, CancellationToken ct = default)
    {
        using var http = CreateClient(null);
        using var response = await http.PostAsJsonAsync(new Uri("api/auth/login", UriKind.Relative), new { username = user, password }, ct).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new InvalidOperationException($"Anmeldung an {BaseUrl} fehlgeschlagen: HTTP {(int)response.StatusCode}.");
        }

        var body = await response.Content.ReadFromJsonAsync<LoginBody>(ct).ConfigureAwait(false);
        return body?.Token ?? throw new InvalidOperationException("Antwort ohne Token.");
    }

    /// <summary>HTTP-Client mit Bearer-Token (oder ohne).</summary>
    public HttpClient CreateClient(string? token, int maxConnections = 64)
    {
        var client = new HttpClient(HostMap.CreateHandler(IgnoreTlsErrors, maxConnections)) { BaseAddress = BaseUrl, Timeout = TimeSpan.FromSeconds(30) };
        client.DefaultRequestHeaders.Accept.Add(new MediaTypeWithQualityHeaderValue("application/json"));
        if (token is not null)
        {
            client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        }

        return client;
    }

    /// <summary>SignalR-Optionen: Token, gleicher Handler für negotiate/SSE/Long Polling und WebSockets.</summary>
    public void ConfigureHub(HttpConnectionOptions options, string token)
    {
        ArgumentNullException.ThrowIfNull(options);
        options.AccessTokenProvider = () => Task.FromResult<string?>(token);
        if (HostMap.Entries.Count == 0 && !IgnoreTlsErrors)
        {
            return;
        }

        options.HttpMessageHandlerFactory = _ => HostMap.CreateHandler(IgnoreTlsErrors);
        options.WebSocketFactory = async (context, ct) =>
        {
            var ws = new ClientWebSocket();
            ws.Options.SetRequestHeader("Authorization", "Bearer " + token);
            // Der Invoker dient nur dem Verbindungsaufbau; nach dem Upgrade gehört die Verbindung dem WebSocket
            var invoker = new HttpMessageInvoker(HostMap.CreateHandler(IgnoreTlsErrors));
            await ws.ConnectAsync(context.Uri, invoker, ct).ConfigureAwait(false);
            return ws;
        };
    }

    private sealed record LoginBody(string Token);
}
