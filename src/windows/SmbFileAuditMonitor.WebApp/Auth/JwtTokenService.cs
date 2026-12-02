using System.Globalization;
using System.Security.Claims;
using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.JsonWebTokens;
using Microsoft.IdentityModel.Tokens;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>Ein ausgestelltes Token.</summary>
/// <param name="Token">Kompaktes JWT.</param>
/// <param name="ExpiresOn">Ablaufzeitpunkt (UTC).</param>
public sealed record IssuedToken(string Token, DateTimeOffset ExpiresOn);

/// <summary>Stellt JWTs aus.</summary>
public interface ITokenService
{
    /// <summary>Signiert ein Token. <paramref name="authTime"/> ist der Zeitpunkt der ursprünglichen Anmeldung (bei Refresh übernommen).</summary>
    IssuedToken Issue(string userName, string displayName, IReadOnlyCollection<string> roles, DateTimeOffset? authTime = null);

    /// <summary>Ende der Sitzung (<c>authTime</c> + maximale Sitzungsdauer).</summary>
    DateTimeOffset SessionEnd(DateTimeOffset authTime);
}

/// <summary>HS256-Signierung mit Schlüssel aus dem Secret-Store.</summary>
public sealed class JwtTokenService(JwtKeyProvider keys, IOptions<AuthOptions> options, TimeProvider time) : ITokenService
{
    /// <summary>Name des Claims mit dem Zeitpunkt der ursprünglichen Anmeldung (Unix-Sekunden).</summary>
    public const string AuthTimeClaim = "auth_time";

    /// <inheritdoc />
    public IssuedToken Issue(string userName, string displayName, IReadOnlyCollection<string> roles, DateTimeOffset? authTime = null)
    {
        var jwt = options.Value.Jwt;
        var now = time.GetUtcNow();
        var origin = authTime ?? now;
        var expires = Min(now.AddMinutes(jwt.LifetimeMinutes), SessionEnd(origin));

        var claims = new List<Claim>
        {
            new("sub", userName),
            new("name", displayName),
            new("jti", Guid.NewGuid().ToString("N")),
            new(AuthTimeClaim, origin.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture), ClaimValueTypes.Integer64),
        };
        claims.AddRange(roles.Select(r => new Claim("role", r)));

        var descriptor = new SecurityTokenDescriptor
        {
            Subject = new ClaimsIdentity(claims),
            Issuer = jwt.Issuer,
            Audience = jwt.Audience,
            IssuedAt = now.UtcDateTime,
            NotBefore = now.UtcDateTime,
            Expires = expires.UtcDateTime,
            SigningCredentials = new SigningCredentials(keys.SigningKey(), SecurityAlgorithms.HmacSha256),
        };
        return new IssuedToken(new JsonWebTokenHandler().CreateToken(descriptor), expires);
    }

    /// <inheritdoc />
    public DateTimeOffset SessionEnd(DateTimeOffset authTime) => authTime.AddHours(options.Value.Jwt.MaxSessionHours);

    private static DateTimeOffset Min(DateTimeOffset a, DateTimeOffset b) => a < b ? a : b;
}
