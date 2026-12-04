namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>
/// Entscheidet, ob ein 1102-Ereignis („Protokoll gelöscht“) einen Neustart des Abonnements verlangt (#64). Maßgeblich ist
/// die Ereigniszeit, nicht die RecordId: nach einem Löschen beginnen die Ids neu, ein späteres 1102 kann also eine
/// kleinere Id tragen als die gemerkte Grenze. Bereits behandelte und vor dem Abonnement geschriebene Ereignisse lösen
/// nichts aus. Thread-sicher.
/// </summary>
public sealed class LogClearGuard(DateTime since)
{
    private readonly Lock _lock = new();
    private DateTime _handledThrough = since;

    /// <summary><c>true</c>, wenn das Ereignis neu ist; merkt es als behandelt.</summary>
    public bool ShouldReset(DateTime timeCreatedUtc)
    {
        lock (_lock)
        {
            if (timeCreatedUtc <= _handledThrough)
                return false;
            _handledThrough = timeCreatedUtc;
            return true;
        }
    }
}
