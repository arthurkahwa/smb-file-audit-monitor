using System.Diagnostics.CodeAnalysis;
using Serilog.Core;
using Serilog.Events;
using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Logging;

/// <summary>
/// Destrukturiert Identitätsträger bei <c>{@…}</c> ohne Benutzername und SID (Spec 10.9).
/// </summary>
internal sealed class IdentityDestructuringPolicy : IDestructuringPolicy
{
    private static readonly ScalarValue Redacted = new(IdentityRedaction.Placeholder);

    /// <inheritdoc />
    public bool TryDestructure(
        object value,
        ILogEventPropertyValueFactory propertyValueFactory,
        [NotNullWhen(true)] out LogEventPropertyValue? result)
    {
        result = value switch
        {
            SubjectIdentity => Redacted,
            CorrelatedEvent e => new StructureValue(
            [
                new LogEventProperty(nameof(e.CanonicalPath), new ScalarValue(e.CanonicalPath)),
                new LogEventProperty(nameof(e.DisplayPath), new ScalarValue(e.DisplayPath)),
                new LogEventProperty(nameof(e.Action), new ScalarValue(e.Action.ToString())),
                new LogEventProperty(nameof(e.Timestamp), new ScalarValue(e.Timestamp)),
                new LogEventProperty(nameof(e.OldPath), new ScalarValue(e.OldPath)),
                new LogEventProperty(nameof(e.Subject), e.Subject is null ? new ScalarValue(null) : Redacted),
                new LogEventProperty(nameof(e.AttributionState), new ScalarValue(e.AttributionState.ToString())),
                new LogEventProperty(nameof(e.CorrelationConfidence), new ScalarValue(e.CorrelationConfidence)),
                // Nur die Anzahl – die Kandidaten selbst sind Klaridentitäten
                new LogEventProperty("AmbiguousCandidateCount", new ScalarValue(e.AmbiguousCandidates.Count)),
            ], nameof(CorrelatedEvent)),
            SecurityAuditEvent s => new StructureValue(
            [
                new LogEventProperty(nameof(s.EventId), new ScalarValue(s.EventId)),
                new LogEventProperty(nameof(s.ObjectName), new ScalarValue(s.ObjectName)),
                new LogEventProperty(nameof(s.AccessMask), new ScalarValue(s.AccessMask)),
                new LogEventProperty(nameof(s.Subject), Redacted),
                new LogEventProperty(nameof(s.Timestamp), new ScalarValue(s.Timestamp)),
            ], nameof(SecurityAuditEvent)),
            _ => null,
        };
        return result is not null;
    }
}
