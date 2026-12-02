using Microsoft.Extensions.Options;
using Microsoft.IdentityModel.Tokens;
using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>
/// Liefert Signaturschlüssel aus dem <see cref="ISecretStore"/>; unterstützt Schlüsselwechsel mit zwei gültigen Schlüsseln (Spec 9.1).
/// Die Schlüssel bleiben kurz im Speicher (<c>Auth:Jwt:KeyCacheSeconds</c>), damit parallele Requests nicht
/// jeweils die Platte öffnen und DPAPI aufrufen. Schlägt das Lesen fehl, gilt weiter der zuletzt gültige Stand.
/// </summary>
public sealed class JwtKeyProvider(ISecretStore secrets, IOptions<AuthOptions> options, TimeProvider time)
{
    private const int MinKeyBytes = 32;
    private static readonly TimeSpan StaleRetry = TimeSpan.FromSeconds(5);

    private readonly object _gate = new();
    private Snapshot? _snapshot;

    /// <summary>Aktueller Schlüssel zum Signieren.</summary>
    /// <exception cref="InvalidOperationException">Schlüssel fehlt oder ist zu kurz.</exception>
    public SymmetricSecurityKey SigningKey() => Current().Signing
        ?? throw new InvalidOperationException($"Geheimnis '{options.Value.Jwt.SigningKeySecret}' fehlt oder ist zu kurz (mindestens {MinKeyBytes} Byte).");

    /// <summary>Alle zur Validierung zulässigen Schlüssel (aktuell und vorherig); leer, wenn keiner konfiguriert ist.</summary>
    public IReadOnlyList<SecurityKey> ValidationKeys() => Current().Validation;

    private Snapshot Current()
    {
        lock (_gate)
        {
            var now = time.GetUtcNow();
            if (_snapshot is { } cached && cached.ExpiresOn > now)
            {
                return cached;
            }

            try
            {
                var fresh = Load();
                // Ohne Signaturschlüssel nicht cachen, damit ein nachgetragener Schlüssel sofort wirkt.
                if (fresh.Signing is not null)
                {
                    _snapshot = fresh with { ExpiresOn = now.AddSeconds(options.Value.Jwt.KeyCacheSeconds) };
                }

                return fresh;
            }
#pragma warning disable CA1031 // Lesefehler (z. B. gesperrte Datei): letzten guten Stand weiterverwenden.
            catch (Exception) when (_snapshot is not null)
#pragma warning restore CA1031
            {
                _snapshot = _snapshot with { ExpiresOn = now.Add(StaleRetry) };
                return _snapshot;
            }
        }
    }

    private Snapshot Load()
    {
        var jwt = options.Value.Jwt;
        SymmetricSecurityKey? signing = null;
        var all = new List<SecurityKey>();
        foreach (var name in new[] { jwt.SigningKeySecret, jwt.PreviousSigningKeySecret })
        {
            if (secrets.Get(name) is { Length: >= MinKeyBytes } bytes)
            {
                var key = new SymmetricSecurityKey(bytes);
                if (name == jwt.SigningKeySecret)
                {
                    signing = key;
                }

                all.Add(key);
            }
        }

        return new Snapshot(DateTimeOffset.MinValue, signing, all);
    }

    private sealed record Snapshot(DateTimeOffset ExpiresOn, SymmetricSecurityKey? Signing, IReadOnlyList<SecurityKey> Validation);
}
