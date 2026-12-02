namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>Ursache eines möglichen Ereignisverlusts an einer FileSystemWatcher-Quelle (Spec 3b.7).</summary>
public enum FsOverflowReason
{
    /// <summary>Interner Puffer des Watchers übergelaufen (<c>ERROR_NOTIFY_ENUM_DIR</c>).</summary>
    BufferOverflow,
    /// <summary>Begrenzter Puffer zur Pipeline voll; Ereignisse wurden verworfen, um den Callback nicht zu blockieren.</summary>
    QueueFull,
    /// <summary>Watcher ausgefallen; bis zum Neustart können Änderungen fehlen.</summary>
    WatcherFailed,
}

/// <summary>
/// Signal „Änderungen unter <paramref name="RootPath"/> können fehlen“ – Auslöser für den gezielten
/// Rescan des Teilbaums (#19). Enthält bewusst keine Datei- oder Benutzerdaten.
/// </summary>
/// <param name="RootPath">Überwachte Freigabewurzel (lokaler Pfad).</param>
/// <param name="Reason">Ursache.</param>
/// <param name="Timestamp">Zeitpunkt der Erkennung (UTC).</param>
public sealed record FsOverflowSignal(string RootPath, FsOverflowReason Reason, DateTime Timestamp);

/// <summary>Empfänger für Überlaufsignale (Metrik <c>WatcherOverflow</c> und Rescan, #19).</summary>
/// <remarks>Wird synchron im Callback-Thread des Watchers aufgerufen; Implementierungen müssen schnell sein und dürfen nicht werfen.</remarks>
public interface IFsOverflowObserver
{
    /// <summary>Meldet einen möglichen Ereignisverlust.</summary>
    void OnOverflow(FsOverflowSignal signal);
}
