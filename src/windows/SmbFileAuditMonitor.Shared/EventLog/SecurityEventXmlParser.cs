using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.EventLog;

/// <summary>
/// Liest Security-Events 4656/4660/4663/4670 (Dateisystem) und 5145 (Dateifreigabe) aus ihrer
/// XML-Darstellung. Reines .NET (System.Xml.Linq), keine Windows-API.
/// </summary>
/// <remarks>
/// Jede Abweichung vom erwarteten Schema führt zu <see cref="ParseFailed"/> statt zu einer Exception
/// oder einem stillen Verwerfen; der Aufrufer leitet solche Ergebnisse in die Dead-Letter-Queue.
/// Fehlertexte nennen nur Feldnamen, nie Feldwerte, damit keine Klaridentität abfließt.
/// </remarks>
public sealed class SecurityEventXmlParser : ISecurityEventParser
{
    private static readonly XNamespace Ns = "http://schemas.microsoft.com/win/2004/08/events/event";

    private static readonly XmlReaderSettings ReaderSettings = new()
    {
        DtdProcessing = DtdProcessing.Prohibit,
        XmlResolver = null,
    };

    /// <inheritdoc />
    public SecurityEventParseResult Parse(string eventXml)
    {
        if (string.IsNullOrWhiteSpace(eventXml))
            return new ParseFailed(null, null, "Ereignis-XML ist leer");

        XElement root;
        try
        {
            using var reader = XmlReader.Create(new StringReader(eventXml), ReaderSettings);
            root = XElement.Load(reader);
        }
        catch (XmlException ex)
        {
            return new ParseFailed(null, null, $"Ereignis-XML ist nicht wohlgeformt (Zeile {ex.LineNumber}, Spalte {ex.LinePosition})");
        }

        if (root.Name != Ns + "Event")
            return new ParseFailed(null, null, "Wurzelelement 'Event' im Event-Namespace fehlt");

        var system = root.Element(Ns + "System");
        if (system is null)
            return new ParseFailed(null, null, "Element 'System' fehlt");

        var eventId = ReadEventId(system);
        var recordId = ReadRecordId(system);

        if (eventId is null)
            return new ParseFailed(null, recordId, "Pflichtfeld 'EventID' fehlt oder ist ungültig");
        if (recordId is null)
            return new ParseFailed(eventId, null, "Pflichtfeld 'EventRecordID' fehlt oder ist ungültig");

        var ctx = new Context(eventId.Value, recordId.Value, ReadData(root));
        try
        {
            if (!TryReadTimestamp(system, out var timestamp))
                return ctx.Fail("Pflichtfeld 'TimeCreated/@SystemTime' fehlt oder ist ungültig");

            var subject = ReadSubject(ctx);

            return eventId.Value switch
            {
                4656 or 4663 => new FileAccessParsed(
                    new SecurityAuditEvent(eventId.Value, ctx.Required("ObjectName"), ctx.Mask("AccessMask"), subject, timestamp, ctx.RecordId),
                    recordId.Value,
                    ctx.Required("HandleId"),
                    ctx.Optional("ObjectType"),
                    ctx.Optional("ProcessName"),
                    ProcessId: ctx.Hex("ProcessId")),

                // 4660 protokolliert keinen Pfad; Zuordnung zum Objekt nur über HandleId des vorausgehenden 4656/4663.
                4660 => new FileAccessParsed(
                    new SecurityAuditEvent(eventId.Value, string.Empty, (uint)AccessMaskFlags.Delete, subject, timestamp, ctx.RecordId),
                    recordId.Value,
                    ctx.Required("HandleId"),
                    null,
                    ctx.Optional("ProcessName"),
                    ProcessId: ctx.Hex("ProcessId")),

                // 4670 hat keine AccessMask; WRITE_DAC wird gesetzt, damit der Decoder PermissionChange liefert (3b.10).
                4670 => new FileAccessParsed(
                    new SecurityAuditEvent(eventId.Value, ctx.Required("ObjectName"), (uint)AccessMaskFlags.WriteDac, subject, timestamp, ctx.RecordId),
                    recordId.Value,
                    ctx.Required("HandleId"),
                    ctx.Optional("ObjectType"),
                    ctx.Optional("ProcessName"),
                    ctx.Optional("OldSd"),
                    ctx.Optional("NewSd"),
                    ctx.Hex("ProcessId")),

                5145 => new ShareAccessParsed(
                    ctx.Required("IpAddress"),
                    int.TryParse(ctx.Optional("IpPort"), NumberStyles.None, CultureInfo.InvariantCulture, out var port) ? port : null,
                    ctx.Required("ShareName"),
                    ctx.Optional("ShareLocalPath"),
                    ctx.Required("RelativeTargetName"),
                    ctx.Mask("AccessMask"),
                    subject,
                    timestamp,
                    recordId.Value),

                _ => ctx.Fail($"EventID {eventId.Value} wird nicht unterstützt"),
            };
        }
        catch (FieldException ex)
        {
            return ctx.Fail(ex.Message);
        }
    }

    private static SubjectIdentity ReadSubject(Context ctx)
    {
        var sid = ctx.Required("SubjectUserSid");
        var user = ctx.Required("SubjectUserName");
        var domain = ctx.Optional("SubjectDomainName");
        return new SubjectIdentity(sid, domain is null ? user : $@"{domain}\{user}");
    }

    private static int? ReadEventId(XElement system) =>
        int.TryParse(system.Element(Ns + "EventID")?.Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? id
            : null;

    private static long? ReadRecordId(XElement system) =>
        long.TryParse(system.Element(Ns + "EventRecordID")?.Value.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var id)
            ? id
            : null;

    /// <summary>
    /// Liest <c>SystemTime</c> als UTC. Windows liefert bis zu 9 Nachkommastellen, .NET verarbeitet
    /// höchstens 7 (100-ns-Ticks) – überzählige Stellen werden abgeschnitten.
    /// </summary>
    private static bool TryReadTimestamp(XElement system, out DateTime timestamp)
    {
        timestamp = default;
        var raw = system.Element(Ns + "TimeCreated")?.Attribute("SystemTime")?.Value.Trim();
        if (string.IsNullOrEmpty(raw) || !raw.EndsWith('Z'))
            return false;

        var dot = raw.IndexOf('.', StringComparison.Ordinal);
        if (dot >= 0)
        {
            var fraction = raw[(dot + 1)..^1];
            if (fraction.Length > 7)
                raw = string.Concat(raw.AsSpan(0, dot + 8), "Z");
        }

        if (!DateTime.TryParse(raw, CultureInfo.InvariantCulture,
                DateTimeStyles.AdjustToUniversal | DateTimeStyles.AssumeUniversal, out var parsed))
            return false;

        timestamp = DateTime.SpecifyKind(parsed, DateTimeKind.Utc);
        return true;
    }

    private static Dictionary<string, string> ReadData(XElement root)
    {
        var data = new Dictionary<string, string>(StringComparer.Ordinal);
        foreach (var d in root.Element(Ns + "EventData")?.Elements(Ns + "Data") ?? [])
        {
            var name = (string?)d.Attribute("Name");
            if (!string.IsNullOrEmpty(name))
                data[name] = d.Value;
        }
        return data;
    }

    /// <summary>Feldfehler innerhalb eines Ereignisses; wird in <see cref="Parse"/> zu <see cref="ParseFailed"/>.</summary>
    private sealed class FieldException(string message) : Exception(message);

    private sealed record Context(int EventId, long RecordId, Dictionary<string, string> Data)
    {
        public ParseFailed Fail(string reason) => new(EventId, RecordId, reason);

        /// <summary>Windows schreibt für „kein Wert“ leer oder „-“.</summary>
        public string? Optional(string name)
        {
            if (!Data.TryGetValue(name, out var value))
                return null;
            value = value.Trim();
            return value.Length == 0 || value == "-" ? null : value;
        }

        public string Required(string name) =>
            Optional(name) ?? throw new FieldException($"Pflichtfeld '{name}' fehlt oder ist leer");

        /// <summary>Optionaler Hexwert <c>0x…</c> (64 Bit); fehlend oder ungültig → <c>null</c>.</summary>
        public ulong? Hex(string name)
        {
            var raw = Optional(name);
            return raw is { Length: > 2 } && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')
                && ulong.TryParse(raw.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var value)
                ? value
                : null;
        }

        /// <summary>AccessMask im Format <c>0x…</c> (Hex, 32 Bit).</summary>
        public uint Mask(string name)
        {
            var raw = Required(name);
            if (raw.Length > 2 && raw[0] == '0' && (raw[1] == 'x' || raw[1] == 'X')
                && uint.TryParse(raw.AsSpan(2), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var mask))
                return mask;
            throw new FieldException($"Feld '{name}' ist keine gültige 32-Bit-Hexmaske");
        }
    }
}
