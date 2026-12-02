using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.EventLog;

/// <summary>
/// Ergebnis von <see cref="ISecurityEventParser.Parse"/>. Genau einer von drei Fällen:
/// <see cref="FileAccessParsed"/> (4656/4660/4663/4670), <see cref="ShareAccessParsed"/> (5145)
/// oder <see cref="ParseFailed"/>. Der Parser wirft nie und verwirft nie still (Spec 3b.4 Punkt 4).
/// </summary>
public abstract record SecurityEventParseResult;

/// <summary>
/// Erfolgreich gelesenes Dateisystem-Ereignis. <see cref="SecurityAuditEvent"/> bleibt unverändert,
/// die zusätzlichen Felder werden für Lückenerkennung (3b.7) und Handle-Zuordnung mitgeführt.
/// </summary>
/// <param name="Event">Ereignis für die Correlation-Engine. Bei 4660 ist <c>ObjectName</c> leer,
/// weil Windows dort keinen Pfad protokolliert – die Zuordnung erfolgt über <paramref name="HandleId"/>.</param>
/// <param name="RecordId">EventRecordID aus dem Security-Log (monoton, Basis der Lückenerkennung).</param>
/// <param name="HandleId">Handle (z. B. <c>0x4ac</c>), verbindet 4656/4663 mit dem zugehörigen 4660.</param>
/// <param name="ObjectType">z. B. <c>File</c>; bei 4660 nicht protokolliert und daher <c>null</c>.</param>
/// <param name="ProcessName">Ausführender Prozess, falls protokolliert.</param>
/// <param name="OldSd">Nur 4670: alter Security Descriptor (SDDL).</param>
/// <param name="NewSd">Nur 4670: neuer Security Descriptor (SDDL).</param>
/// <param name="ProcessId">Ausführender Prozess (Feld <c>ProcessId</c>, Hex); trennt gleichnamige Prozesse,
/// die dieselbe HandleId vergeben können. <c>null</c>, wenn nicht oder ungültig protokolliert.</param>
public sealed record FileAccessParsed(
    SecurityAuditEvent Event,
    long RecordId,
    string HandleId,
    string? ObjectType,
    string? ProcessName,
    string? OldSd = null,
    string? NewSd = null,
    ulong? ProcessId = null) : SecurityEventParseResult;

/// <summary>
/// Erfolgreich gelesenes 5145-Ereignis (detaillierte Dateifreigabe-Prüfung) zur optionalen
/// Client-IP-Anreicherung (Spec 3b.4 Punkt 7).
/// </summary>
/// <param name="ClientAddress">Client-IP-Adresse (Feld <c>IpAddress</c>).</param>
/// <param name="ClientPort">Client-Port, falls numerisch protokolliert.</param>
/// <param name="ShareName">Freigabename, z. B. <c>\\*\folderwatcher</c>.</param>
/// <param name="ShareLocalPath">Lokaler Freigabepfad, z. B. <c>\??\C:\Shares\folderwatcher</c>.</param>
/// <param name="RelativeTargetName">Pfad relativ zur Freigabe.</param>
public sealed record ShareAccessParsed(
    string ClientAddress,
    int? ClientPort,
    string ShareName,
    string? ShareLocalPath,
    string RelativeTargetName,
    uint AccessMask,
    SubjectIdentity Subject,
    DateTime Timestamp,
    long RecordId) : SecurityEventParseResult;

/// <summary>
/// Nicht verwertbares Ereignis. Enthält bewusst kein Roh-XML und keine Identität (DSGVO: Dead-Letter
/// und Logs dürfen keine Klaridentität enthalten), nur was zur Diagnose nötig ist.
/// </summary>
/// <param name="EventId">EventID, falls lesbar.</param>
/// <param name="RecordId">EventRecordID, falls lesbar.</param>
/// <param name="Reason">Deutsche Fehlerbeschreibung inkl. betroffenem Feld.</param>
public sealed record ParseFailed(int? EventId, long? RecordId, string Reason) : SecurityEventParseResult;
