using SmbFileAuditMonitor.Shared.EventLog;

namespace SmbFileAuditMonitor.Shared.Sources;

/// <summary>Art einer Live-Quelle.</summary>
public enum CaptureSourceKind
{
    /// <summary>FileSystemWatcher je Freigabewurzel.</summary>
    FileSystem,

    /// <summary>Abonnement auf das lokale Security-Log.</summary>
    Security,
}

/// <summary>
/// Meldung einer Quelle, dass ihr Live-Abonnement steht (unter Windows nach <c>EnableRaisingEvents</c> bzw.
/// <c>EventLogWatcher.Enabled</c>). Wird bei jedem (Neu-)Start der Quelle aufgerufen; darf nicht werfen.
/// </summary>
public interface ISourceStartObserver
{
    /// <summary>Die Quelle <paramref name="key"/> liefert ab jetzt live.</summary>
    /// <param name="resumed">Das Abonnement setzt an einer gespeicherten Leseposition (Bookmark) fort.</param>
    void OnStarted(CaptureSourceKind kind, string key, bool resumed);

    /// <summary>
    /// Die Security-Quelle liefert live jeden Eintrag mit <c>RecordId &gt; <paramref name="recordId"/></c> (#64). Wird vor
    /// <see cref="OnStarted"/> gemeldet, nur beim ersten Abonnement ohne Bookmark.
    /// </summary>
    void OnLiveBoundary(long recordId)
    {
    }
}

/// <summary>
/// Wartet, bis alle erwarteten Quellen ihr Live-Abonnement gemeldet haben. Erst danach darf die Reconciliation
/// laufen, damit zwischen Nachspielen und Live-Beginn keine Lücke bleibt (Spec 3b.6).
/// </summary>
public sealed class LiveSubscriptionMonitor : ISourceStartObserver
{
    private readonly HashSet<string> _pending;
    private readonly Lock _lock = new();
    private readonly TaskCompletionSource _active = new(TaskCreationOptions.RunContinuationsAsynchronously);

    /// <summary>Erzeugt den Monitor für die angegebenen Quellenschlüssel.</summary>
    public LiveSubscriptionMonitor(IEnumerable<string> expectedKeys)
    {
        ArgumentNullException.ThrowIfNull(expectedKeys);
        _pending = new HashSet<string>(expectedKeys, StringComparer.Ordinal);
        if (_pending.Count == 0)
            _active.TrySetResult();
    }

    /// <summary>Alle erwarteten Quellen sind live.</summary>
    public bool IsActive => _active.Task.IsCompletedSuccessfully;

    /// <inheritdoc />
    public void OnStarted(CaptureSourceKind kind, string key, bool resumed)
    {
        lock (_lock)
        {
            if (_pending.Remove(key) && _pending.Count == 0)
                _active.TrySetResult();
        }
    }

    /// <summary>Wartet, bis alle Quellen live sind.</summary>
    public Task WhenAllActiveAsync(CancellationToken ct) => _active.Task.WaitAsync(ct);
}

/// <summary>Verteilt jedes Parse-Ergebnis an mehrere Beobachter (Lücken, Coverage, Scrub-Journal).</summary>
public sealed class SecurityEventObserverFanOut(params ISecurityEventObserver[] observers) : ISecurityEventObserver
{
    private readonly ISecurityEventObserver[] _observers = observers ?? throw new ArgumentNullException(nameof(observers));

    /// <inheritdoc />
    public void OnParsed(SecurityEventParseResult result)
    {
        foreach (var observer in _observers)
            observer.OnParsed(result);
    }
}
