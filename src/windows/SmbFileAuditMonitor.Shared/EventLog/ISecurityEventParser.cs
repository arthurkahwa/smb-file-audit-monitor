namespace SmbFileAuditMonitor.Shared.EventLog;

/// <summary>
/// Wandelt das XML eines Windows-Security-Events (<c>EventRecord.ToXml()</c>) in ein typisiertes
/// Ergebnis um. Reine Funktion ohne Windows-API, daher auf jeder Plattform testbar.
/// </summary>
public interface ISecurityEventParser
{
    /// <summary>Liest ein Ereignis; wirft nie, Fehler werden als <see cref="ParseFailed"/> gemeldet.</summary>
    SecurityEventParseResult Parse(string eventXml);
}
