using System.Runtime.CompilerServices;
using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Adapters;

/// <summary>
/// <see cref="IRawFsEventSource"/> über einen <see cref="FileSystemWatcher"/> je Freigabewurzel (Spec Component 3,
/// 3b.7). Jeder Aufruf von <see cref="ReadAsync"/> erzeugt einen frischen Watcher – so entspricht der
/// überwachte Neustart der Pipeline dem in der Spec geforderten „dispose, wait, re-create“.
/// </summary>
/// <remarks>
/// <para>Pufferüberlauf (<see cref="InternalBufferOverflowException"/>) wird als
/// <see cref="FsOverflowReason.BufferOverflow"/> gemeldet, der Watcher läuft weiter; jeder andere Fehler beendet
/// <see cref="ReadAsync"/> mit der Ausnahme (Signal <see cref="FsOverflowReason.WatcherFailed"/>).</para>
/// <para>Die Callbacks blockieren nie; Pufferung und Verlustmeldung übernimmt <see cref="RawFsEventQueue"/>.</para>
/// </remarks>
[SupportedOSPlatform("windows")]
public sealed class FileSystemWatcherEventSource : IRawFsEventSource
{
    /// <summary>Interner Watcher-Puffer: 64 KB (Maximum für Netzwerkpfade, Spec 3b.7).</summary>
    public const int InternalBufferSize = 64 * 1024;

    /// <summary>Standardkapazität des Puffers zur Pipeline.</summary>
    public const int DefaultQueueCapacity = 10_000;

    private const NotifyFilters Filters =
        NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite |
        NotifyFilters.Size | NotifyFilters.Attributes | NotifyFilters.Security;

    private readonly string _rootPath;
    private readonly IFsOverflowObserver _observer;
    private readonly TimeProvider _clock;
    private readonly int _queueCapacity;
    private readonly ISourceStartObserver? _started;
    private readonly string _key;

    /// <summary>Erzeugt die Quelle; der Watcher entsteht erst beim Lesen.</summary>
    /// <param name="rootPath">Lokale Freigabewurzel (<c>MonitoredShare.LocalPath</c>).</param>
    /// <param name="observer">Empfänger für Überlauf- und Ausfallsignale (#19).</param>
    /// <param name="clock">Zeitquelle für Ereignis-Zeitstempel.</param>
    /// <param name="queueCapacity">Kapazität des Puffers zur Pipeline.</param>
    /// <param name="started">Erhält nach jedem <c>EnableRaisingEvents</c> die Meldung, dass die Quelle live ist (#42).</param>
    /// <param name="key">Schlüssel der Quelle für <paramref name="started"/>.</param>
    public FileSystemWatcherEventSource(string rootPath, IFsOverflowObserver observer, TimeProvider clock, int queueCapacity = DefaultQueueCapacity,
        ISourceStartObserver? started = null, string? key = null)
    {
        _started = started;
        _key = key ?? rootPath;
        ArgumentException.ThrowIfNullOrWhiteSpace(rootPath);
        ArgumentOutOfRangeException.ThrowIfLessThan(queueCapacity, 1);
        _rootPath = rootPath;
        _observer = observer ?? throw new ArgumentNullException(nameof(observer));
        _clock = clock ?? throw new ArgumentNullException(nameof(clock));
        _queueCapacity = queueCapacity;
    }

    /// <inheritdoc />
    public async IAsyncEnumerable<RawFsEvent> ReadAsync([EnumeratorCancellation] CancellationToken ct)
    {
        var queue = new RawFsEventQueue(_rootPath, _queueCapacity, _observer, _clock);

        void Post(WatcherChangeTypes type, string fullPath, string? oldFullPath)
        {
            try
            {
                queue.Post(FsEventMapper.Map(type, fullPath, oldFullPath, _clock.GetUtcNow().UtcDateTime));
            }
            catch (Exception ex)
            {
                // Nie aus dem Callback werfen (würde den Prozess beenden); Neustart über die Pipeline
                queue.Fail(ex);
            }
        }

        void OnChanged(object sender, FileSystemEventArgs e) => Post(e.ChangeType, e.FullPath, null);
        void OnRenamed(object sender, RenamedEventArgs e) => Post(WatcherChangeTypes.Renamed, e.FullPath, e.OldFullPath);
        void OnError(object sender, ErrorEventArgs e)
        {
            var error = e.GetException();
            if (error is InternalBufferOverflowException)
                queue.ReportBufferOverflow();
            else
                queue.Fail(error);
        }

        using var watcher = new FileSystemWatcher(_rootPath)
        {
            IncludeSubdirectories = true,
            InternalBufferSize = InternalBufferSize,
            NotifyFilter = Filters,
        };
        watcher.Created += OnChanged;
        watcher.Changed += OnChanged;
        watcher.Deleted += OnChanged;
        watcher.Renamed += OnRenamed;
        watcher.Error += OnError;
        try
        {
            watcher.EnableRaisingEvents = true;
            _started?.OnStarted(CaptureSourceKind.FileSystem, _key, resumed: false);
            await foreach (var e in queue.ReadAllAsync(ct).ConfigureAwait(false))
                yield return e;
        }
        finally
        {
            watcher.EnableRaisingEvents = false;
            watcher.Created -= OnChanged;
            watcher.Changed -= OnChanged;
            watcher.Deleted -= OnChanged;
            watcher.Renamed -= OnRenamed;
            watcher.Error -= OnError;
            queue.Complete();
        }
    }
}
