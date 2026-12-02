namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>Letztes Ergebnis der SACL-/Audit-Policy-Prüfung einer Freigabe (Auszug aus <c>AuditConfigCheckRecords</c>).</summary>
/// <param name="AuditPolicyOk">„Objektzugriff überwachen“ aktiv.</param>
/// <param name="SaclPresent">SACL auf Wurzel und Stichproben vorhanden.</param>
/// <param name="Reachable">Freigabe war für die Prüfung erreichbar.</param>
/// <param name="FileShareAuditPolicyOk"><c>null</c> = nicht anwendbar.</param>
public sealed record ShareCheck(bool AuditPolicyOk, bool SaclPresent, bool Reachable, bool? FileShareAuditPolicyOk);

/// <summary>Reine Ableitung von Server-Status und Audit-Konfigurationsstatus (Spec „Monitored servers“, Component 8).</summary>
public static class ServerHealth
{
    /// <summary>Server ist erreichbar und überwacht.</summary>
    public const string Online = "Online";

    /// <summary>Kein aktueller Herzschlag.</summary>
    public const string Offline = "Offline";

    /// <summary>Vom Administrator deaktiviert.</summary>
    public const string Disabled = "Disabled";

    /// <summary>Schwere ohne Handlungsbedarf.</summary>
    public const string SeverityNone = "None";

    /// <summary>Gelbe Warnung.</summary>
    public const string SeverityWarning = "Warning";

    /// <summary>Rote Warnung.</summary>
    public const string SeverityCritical = "Critical";

    /// <summary>
    /// <c>Disabled</c>, wenn deaktiviert; <c>Online</c>, wenn der letzte Herzschlag höchstens 2 x Intervall zurückliegt
    /// (ein Herzschlag in der Zukunft durch Uhrabweichung zählt als online); sonst <c>Offline</c>.
    /// </summary>
    public static string ServerStatus(bool isEnabled, DateTime? lastHeartbeatOn, DateTime nowUtc, TimeSpan heartbeatInterval)
    {
        if (!isEnabled)
        {
            return Disabled;
        }

        return lastHeartbeatOn is { } beat && nowUtc - beat <= heartbeatInterval * 2 ? Online : Offline;
    }

    /// <summary>
    /// Audit-Zustand einer Freigabe. Rangfolge: Disabled, Unresolved, Unreachable, AuditingNotConfigured (alle rot),
    /// FileShareAuditPolicyMissing, NotChecked (gelb), sonst Ok.
    /// </summary>
    public static (string State, string Severity) AuditState(bool isEnabled, bool unresolved, ShareCheck? check)
    {
        if (!isEnabled)
        {
            return ("Disabled", SeverityNone);
        }

        if (unresolved)
        {
            return ("Unresolved", SeverityCritical);
        }

        if (check is null)
        {
            return ("NotChecked", SeverityWarning);
        }

        if (!check.Reachable)
        {
            return ("Unreachable", SeverityCritical);
        }

        if (!check.AuditPolicyOk || !check.SaclPresent)
        {
            return ("AuditingNotConfigured", SeverityCritical);
        }

        return check.FileShareAuditPolicyOk == false ? ("FileShareAuditPolicyMissing", SeverityWarning) : ("Ok", SeverityNone);
    }
}
