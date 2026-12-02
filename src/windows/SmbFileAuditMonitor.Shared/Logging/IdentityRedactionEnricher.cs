using System.Globalization;
using Serilog.Core;
using Serilog.Events;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Logging;

/// <summary>
/// Letzte Verteidigungslinie vor allen Sinks: schwärzt Identitätstypen, identitätsbenannte Properties, SIDs,
/// UPNs und <c>DOMÄNE\benutzer</c>-Token in sämtlichen Properties, rekursiv über Strukturen, Sequenzen und
/// Dictionaries. Schlägt die Schwärzung fehl, werden alle Properties ersetzt (fail closed) – Serilog würde
/// das Ereignis sonst ungeschwärzt an die Sinks weiterreichen.
/// </summary>
internal sealed class IdentityRedactionEnricher : ILogEventEnricher
{
    private static readonly ScalarValue Redacted = new(IdentityRedaction.Placeholder);

    /// <inheritdoc />
    public void Enrich(LogEvent logEvent, ILogEventPropertyFactory propertyFactory)
    {
        ArgumentNullException.ThrowIfNull(logEvent);
        try
        {
            foreach (var (name, value) in logEvent.Properties.ToList())
            {
                var redacted = RedactNamed(name, value);
                if (!ReferenceEquals(redacted, value))
                    logEvent.AddOrUpdateProperty(new LogEventProperty(name, redacted));
            }
        }
#pragma warning disable CA1031 // Fail closed: jeder Fehler führt zur vollständigen Schwärzung
        catch (Exception)
#pragma warning restore CA1031
        {
            foreach (var name in logEvent.Properties.Keys.ToList())
                logEvent.AddOrUpdateProperty(new LogEventProperty(name, Redacted));
        }
    }

    /// <summary>
    /// Werte unter identitätsbenannten Namen werden unabhängig von Inhalt und Form (Skalar, Sequenz, Struktur,
    /// Dictionary) vollständig ersetzt; nur <c>null</c> bleibt erhalten, da es nichts preisgibt.
    /// </summary>
    private static LogEventPropertyValue RedactNamed(string name, LogEventPropertyValue value) =>
        IdentityRedaction.IdentityPropertyNames.Contains(name)
            ? value is ScalarValue { Value: null } ? value : Redacted
            : Redact(value);

    /// <summary>Liefert dieselbe Instanz zurück, wenn nichts zu schwärzen war.</summary>
    private static LogEventPropertyValue Redact(LogEventPropertyValue value) => value switch
    {
        ScalarValue s => RedactScalar(s),
        SequenceValue seq => RedactSequence(seq),
        StructureValue st => RedactStructure(st),
        DictionaryValue d => RedactDictionary(d),
        // Unbekannter Werttyp: gerenderte Darstellung prüfen; Fehler beim Rendern lösen fail closed aus
        _ => RedactRendered(value),
    };

    private static ScalarValue RedactScalar(ScalarValue s) => s.Value switch
    {
        null => s,
        // Bei {…} ohne @ hält Serilog das Objekt und rendert später ToString() – samt Klaridentität
        SubjectIdentity or CorrelatedEvent or SecurityAuditEvent => Redacted,
        string text => RedactString(s, text),
        var v when IsSafeScalar(v) => s,
        var v => RedactOpaque(v),
    };

    private static ScalarValue RedactString(ScalarValue original, string text)
    {
        var redacted = IdentityRedaction.RedactText(text);
        return redacted == text ? original : new ScalarValue(redacted);
    }

    /// <summary>Typen, deren Darstellung keine Identität enthalten kann; sie bleiben typisiert erhalten.</summary>
    private static bool IsSafeScalar(object v) =>
        v.GetType().IsPrimitive
        || v is decimal or DateTime or DateTimeOffset or TimeSpan or DateOnly or TimeOnly or Guid or Enum;

    /// <summary>Fremde Objekte werden in ihre geschwärzte Textdarstellung überführt.</summary>
    private static ScalarValue RedactOpaque(object v)
    {
        try
        {
            return new ScalarValue(IdentityRedaction.RedactText(Convert.ToString(v, CultureInfo.InvariantCulture) ?? string.Empty));
        }
#pragma warning disable CA1031 // ToString() fremder Typen darf beliebig scheitern – dann Platzhalter
        catch (Exception)
#pragma warning restore CA1031
        {
            return Redacted;
        }
    }

    private static ScalarValue RedactRendered(LogEventPropertyValue value)
    {
        using var writer = new StringWriter(CultureInfo.InvariantCulture);
        value.Render(writer, null, CultureInfo.InvariantCulture);
        return new ScalarValue(IdentityRedaction.RedactText(writer.ToString()));
    }

    private static SequenceValue RedactSequence(SequenceValue seq)
    {
        var elements = seq.Elements.Select(Redact).ToList();
        return Changed(seq.Elements, elements) ? new SequenceValue(elements) : seq;
    }

    private static StructureValue RedactStructure(StructureValue st)
    {
        var values = st.Properties.Select(p => RedactNamed(p.Name, p.Value)).ToList();
        if (!Changed(st.Properties.Select(p => p.Value).ToList(), values))
            return st;
        return new StructureValue(st.Properties.Select((p, i) => new LogEventProperty(p.Name, values[i])), st.TypeTag);
    }

    private static DictionaryValue RedactDictionary(DictionaryValue d)
    {
        var changed = false;
        var result = new Dictionary<ScalarValue, LogEventPropertyValue>();
        foreach (var (key, value) in d.Elements)
        {
            var newKey = RedactScalar(key);
            // Schlüssel wirkt wie ein Property-Name: identitätsbenannte Einträge vollständig schwärzen
            var newValue = key.Value is string keyName ? RedactNamed(keyName, value) : Redact(value);
            changed |= !ReferenceEquals(newKey, key) || !ReferenceEquals(newValue, value);
            if (result.TryAdd(newKey, newValue))
                continue;

            // Geschwärzte Schlüssel können kollidieren – auch mit vorhandenen „[geschwärzt]#n“-Schlüsseln
            changed = true;
            for (var n = result.Count; !result.TryAdd(new ScalarValue($"{IdentityRedaction.Placeholder}#{n}"), newValue); n++)
            {
            }
        }
        return changed ? new DictionaryValue(result) : d;
    }

    private static bool Changed(IReadOnlyList<LogEventPropertyValue> before, List<LogEventPropertyValue> after)
    {
        for (var i = 0; i < before.Count; i++)
        {
            if (!ReferenceEquals(before[i], after[i]))
                return true;
        }
        return false;
    }
}
