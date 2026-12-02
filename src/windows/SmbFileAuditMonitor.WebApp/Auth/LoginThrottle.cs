using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Auth;

/// <summary>
/// Begrenzt Anmeldeversuche je Konto, bevor das AD erreicht wird (Schutz vor AD-Kontosperrung, Spec 9.5).
/// Ein Versuch wird atomar <em>vor</em> dem LDAP-Aufruf reserviert (zählt sofort als Fehlversuch);
/// nur ein Erfolg setzt den Zähler zurück. Damit können parallele Anfragen das Limit nicht überschreiten.
/// Zustand liegt im Arbeitsspeicher und gilt je Prozess.
/// </summary>
public sealed class LoginThrottle(IOptions<AuthOptions> options, TimeProvider time)
{
    private const int PruneThreshold = 10_000;

    private readonly object _gate = new();
    private readonly Dictionary<string, (int Attempts, DateTimeOffset WindowStart)> _state = new(StringComparer.OrdinalIgnoreCase);

    private TimeSpan Window => TimeSpan.FromMinutes(options.Value.Throttle.WindowMinutes);

    /// <summary>Reserviert einen Versuch; <c>false</c>, wenn das Limit im laufenden Fenster erreicht ist.</summary>
    public bool TryReserve(string userName)
    {
        var now = time.GetUtcNow();
        lock (_gate)
        {
            if (_state.Count > PruneThreshold)
            {
                foreach (var key in _state.Where(kv => now - kv.Value.WindowStart >= Window).Select(kv => kv.Key).ToList())
                {
                    _state.Remove(key);
                }
            }

            if (!_state.TryGetValue(userName, out var s) || now - s.WindowStart >= Window)
            {
                s = (0, now);
            }

            if (s.Attempts >= options.Value.Throttle.MaxFailures)
            {
                return false;
            }

            _state[userName] = (s.Attempts + 1, s.WindowStart);
            return true;
        }
    }

    /// <summary>Setzt den Zähler nach erfolgreicher Anmeldung zurück.</summary>
    public void Reset(string userName)
    {
        lock (_gate)
        {
            _state.Remove(userName);
        }
    }
}
