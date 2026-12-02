using Microsoft.Extensions.Options;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>Laufzeitzustand der Ledger-Verifikation: ob aktiv und wann die nächste geplante Prüfung ansteht.</summary>
public sealed class LedgerState(IOptions<LedgerOptions> options)
{
    private long _nextTicks;

    /// <summary>Ob Digest-Erzeugung und Verifikation konfiguriert und eingeschaltet sind.</summary>
    public bool Enabled { get; } = options.Value.Enabled == true;

    /// <summary>Zeitpunkt (UTC) der nächsten geplanten Verifikation; <c>null</c>, solange nichts geplant ist.</summary>
    public DateTime? NextVerificationOn
    {
        get
        {
            var ticks = Interlocked.Read(ref _nextTicks);
            return ticks == 0 ? null : new DateTime(ticks, DateTimeKind.Utc);
        }
        set => Interlocked.Exchange(ref _nextTicks, value?.ToUniversalTime().Ticks ?? 0);
    }
}
