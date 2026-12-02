using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Watcher;

/// <summary>Grenze der Uhrabweichung (Spec 3b.11, <c>MaxClockSkewMs</c>).</summary>
public sealed record ClockSkewOptions
{
    /// <summary>Erzeugt die Optionen.</summary>
    public ClockSkewOptions(int maxClockSkewMs = 2000)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxClockSkewMs);
        MaxClockSkewMs = maxClockSkewMs;
    }

    /// <summary>Größte tolerierte Abweichung in Millisekunden.</summary>
    public int MaxClockSkewMs { get; }
}

/// <summary>Ergebnis der Uhrprüfung.</summary>
/// <param name="Skew">Lokale Uhr minus SQL-Uhr.</param>
/// <param name="ExceedsLimit">Abweichung größer als <c>MaxClockSkewMs</c>.</param>
/// <param name="Warning">Warnungstext (deutsch) bei Überschreitung, sonst <c>null</c>.</param>
public sealed record ClockSkewResult(TimeSpan Skew, bool ExceedsLimit, string? Warning)
{
    /// <summary>
    /// Erweitert bei Überschreitung das Korrelationsfenster um die Abweichung (defensiv, Spec 3b.11);
    /// die Grace-Zeit wird mindestens auf die Fensterbreite angehoben.
    /// </summary>
    public CorrelatorOptions Widen(CorrelatorOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        if (!ExceedsLimit)
            return options;
        var window = options.CorrelationWindowMs + (int)Math.Ceiling(Math.Abs(Skew.TotalMilliseconds));
        return options with { CorrelationWindowMs = window, CorrelationGraceMs = Math.Max(options.CorrelationGraceMs, window) };
    }
}

/// <summary>Vergleicht die lokale Uhr mit <c>SELECT SYSUTCDATETIME()</c> (Spec 3b.11).</summary>
public sealed class ClockSkewChecker(IServerClock serverClock, TimeProvider clock, ClockSkewOptions options)
{
    /// <summary>Misst die Abweichung; die lokale Zeit ist der Mittelpunkt des Abfragezeitraums.</summary>
    public async Task<ClockSkewResult> CheckAsync(CancellationToken ct)
    {
        var before = clock.GetUtcNow();
        var sqlNow = await serverClock.GetUtcNowAsync(ct).ConfigureAwait(false);
        var after = clock.GetUtcNow();

        var local = before + (after - before) / 2;
        var skew = local.UtcDateTime - DateTime.SpecifyKind(sqlNow, DateTimeKind.Utc);
        var exceeds = Math.Abs(skew.TotalMilliseconds) > options.MaxClockSkewMs;
        var warning = exceeds
            ? FormattableString.Invariant(
                $"Uhrabweichung zum SQL-Server beträgt {skew.TotalMilliseconds:F0} ms (Grenze {options.MaxClockSkewMs} ms); Korrelationsfenster wird erweitert.")
            : null;
        return new ClockSkewResult(skew, exceeds, warning);
    }
}
