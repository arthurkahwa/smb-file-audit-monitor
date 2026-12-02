using System.Collections.Concurrent;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Serverseitige Sperrliste für JWTs (Spec 9.4).</summary>
public interface IJwtRevocationList
{
    /// <summary>Sperrt ein einzelnes Token (<c>jti</c>) bis zu dessen Ablauf.</summary>
    void Revoke(string jti, DateTimeOffset expiresOn);

    /// <summary>Sperrt alle bis jetzt ausgestellten Token des Benutzers (z. B. bei Offboarding).</summary>
    void RevokeUser(string userName);

    /// <summary>Prüft, ob ein Token gesperrt ist.</summary>
    bool IsRevoked(string? jti, string? userName, DateTimeOffset? issuedOn);
}

/// <summary>
/// Sperrliste im Speicher. Einträge verfallen mit der Token-Lebensdauer; Benutzersperren werden nach 24 h entfernt
/// (länger als jede Sitzung). Nach einem Neustart ist die Liste leer; Token leben aber höchstens <c>Auth:Jwt:LifetimeMinutes</c>.
/// </summary>
public sealed class JwtRevocationList(TimeProvider time) : IJwtRevocationList
{
    private static readonly TimeSpan UserRevocationRetention = TimeSpan.FromHours(24);

    private readonly ConcurrentDictionary<string, DateTimeOffset> _tokens = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<string, DateTimeOffset> _users = new(StringComparer.OrdinalIgnoreCase);

    /// <inheritdoc />
    public void Revoke(string jti, DateTimeOffset expiresOn)
    {
        Prune();
        _tokens[jti] = expiresOn;
    }

    /// <inheritdoc />
    public void RevokeUser(string userName)
    {
        Prune();
        _users[userName] = time.GetUtcNow();
    }

    /// <inheritdoc />
    public bool IsRevoked(string? jti, string? userName, DateTimeOffset? issuedOn)
    {
        if (jti is not null && _tokens.TryGetValue(jti, out var expires) && expires > time.GetUtcNow())
        {
            return true;
        }

        return userName is not null && _users.TryGetValue(userName, out var cutoff) && (issuedOn is null || issuedOn.Value <= cutoff);
    }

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
