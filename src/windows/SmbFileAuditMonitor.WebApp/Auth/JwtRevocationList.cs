using System.Collections.Concurrent;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Serverseitige Sperrliste für JWTs (Spec 9.4).</summary>
public interface IJwtRevocationList
{
    /// <summary>Sperrt ein einzelnes Token (<c>jti</c>) bis zu dessen Ablauf; wirkt sofort und wird dauerhaft gespeichert.</summary>
    Task RevokeAsync(string jti, DateTimeOffset expiresOn, CancellationToken cancellationToken);

    /// <summary>Sperrt alle bis jetzt ausgestellten Token des Benutzers (z. B. bei Offboarding).</summary>
    Task RevokeUserAsync(string userName, CancellationToken cancellationToken);

    /// <summary>Prüft, ob ein Token gesperrt ist. Ist die gespeicherte Liste nicht ladbar, gilt jedes Token als gesperrt.</summary>
    ValueTask<bool> IsRevokedAsync(string? jti, string? userName, DateTimeOffset? issuedOn, CancellationToken cancellationToken);

    /// <summary>Lädt die gespeicherten Sperren (einmalig; bei Fehlern beim nächsten Aufruf erneut).</summary>
    Task EnsureLoadedAsync(CancellationToken cancellationToken);
}

/// <summary>
/// Sperrliste mit Speicher-Cache und dauerhafter Ablage (<see cref="IJwtRevocationStore"/>, in Produktion
/// <c>dbo.JwtRevocations</c>, Issue #71). Sperren wirken sofort im Speicher und werden zugleich gespeichert; nach einem
/// Neustart werden alle noch gültigen Sperren geladen, bevor ein Token akzeptiert wird (fail closed). Token-Sperren
/// verfallen mit dem Token, Benutzersperren nach 24 h (länger als jede Sitzung, <c>Auth:Jwt:MaxSessionHours</c>).
/// </summary>
public sealed partial class JwtRevocationList(IJwtRevocationStore store, TimeProvider time, ILogger<JwtRevocationList> logger)
    : IJwtRevocationList, IDisposable
{
    /// <summary>Aufbewahrung einer Benutzersperre.</summary>
    public static readonly TimeSpan UserRevocationRetention = TimeSpan.FromHours(24);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _users = new(StringComparer.OrdinalIgnoreCase);
    private readonly SemaphoreSlim _loadGate = new(1, 1);
    private volatile bool _loaded;

    /// <inheritdoc />
    public async Task RevokeAsync(string jti, DateTimeOffset expiresOn, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(jti);
        Prune();
        _tokens[jti] = expiresOn;
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.Token, jti, time.GetUtcNow(), expiresOn), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async Task RevokeUserAsync(string userName, CancellationToken cancellationToken)
    {
        ArgumentException.ThrowIfNullOrEmpty(userName);
        Prune();
        var now = time.GetUtcNow();
        _users[userName] = now;
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.User, userName, now, now + UserRevocationRetention), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <inheritdoc />
    public async ValueTask<bool> IsRevokedAsync(string? jti, string? userName, DateTimeOffset? issuedOn, CancellationToken cancellationToken)
    {
        if (!_loaded)
        {
            try
            {
                await EnsureLoadedAsync(cancellationToken).ConfigureAwait(false);
            }
#pragma warning disable CA1031 // Jeder Ladefehler führt zur sicheren Ablehnung
            catch (Exception ex) when (ex is not OperationCanceledException)
#pragma warning restore CA1031
            {
                LogLoadFailed(logger, ex);
                return true;
            }
        }

        if (jti is not null && _tokens.TryGetValue(jti, out var expires) && expires > time.GetUtcNow())
        {
            return true;
        }

        return userName is not null && _users.TryGetValue(userName, out var cutoff) && (issuedOn is null || issuedOn.Value <= cutoff);
    }

    /// <inheritdoc />
    public async Task EnsureLoadedAsync(CancellationToken cancellationToken)
    {
        if (_loaded)
        {
            return;
        }

        await _loadGate.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_loaded)
            {
                return;
            }

            foreach (var r in await store.LoadActiveAsync(time.GetUtcNow(), cancellationToken).ConfigureAwait(false))
            {
                // Bereits im Speicher eingetragene (neuere) Sperren haben Vorrang
                if (r.Kind == JwtRevocationKind.Token)
                {
                    _tokens.AddOrUpdate(r.Key, r.ExpiresOn, (_, existing) => existing > r.ExpiresOn ? existing : r.ExpiresOn);
                }
                else
                {
                    _users.AddOrUpdate(r.Key, r.RevokedOn, (_, existing) => existing > r.RevokedOn ? existing : r.RevokedOn);
                }
            }

            _loaded = true;
        }
        finally
        {
            _loadGate.Release();
        }
    }

    /// <inheritdoc />
    public void Dispose() => _loadGate.Dispose();

    [LoggerMessage(EventId = 7101, Level = LogLevel.Error,
        Message = "JWT-Sperrliste nicht ladbar; Token werden abgelehnt, bis die Ablage wieder erreichbar ist.")]
    private static partial void LogLoadFailed(ILogger logger, Exception exception);

    private void Prune()
    {
        var now = time.GetUtcNow();
        foreach (var (jti, expires) in _tokens)
        {
            if (expires <= now)
            {
                _tokens.TryRemove(jti, out _);
            }
        }

        foreach (var (user, cutoff) in _users)
        {
            if (cutoff + UserRevocationRetention <= now)
            {
                _users.TryRemove(user, out _);
            }
        }
    }
}
