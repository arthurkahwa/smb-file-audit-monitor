using System.Runtime.Versioning;
using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.EventLog;
using SmbFileAuditMonitor.Shared.Pipeline;
using SmbFileAuditMonitor.Shared.Reconciliation;
using SmbFileAuditMonitor.Shared.Scrubbing;
using SmbFileAuditMonitor.Shared.Sources;
using SmbFileAuditMonitor.Shared.Watcher.Hosting;
using SmbFileAuditMonitor.WatcherService.Adapters;

namespace SmbFileAuditMonitor.WatcherService.Hosting;

/// <summary>
/// <see cref="ICapturePlatform"/> mit den Windows-Adaptern: <c>FileSystemWatcher</c> je Freigabe, <c>EventLogWatcher</c>
/// und <c>EventLogReader</c> auf das lokale Security-Log, <c>wevtutil</c>, <c>GetLongPathName</c>.
/// Die Ablauflogik liegt plattformneutral in Shared und ist dort mit Fakes getestet.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class WindowsCapturePlatform(TimeProvider clock, bool includeShareAccess, string? archiveTrustRoot = null) : ICapturePlatform
{
    private readonly SecurityEventXmlParser _parser = new();

    /// <inheritdoc />
    public IRawFsEventSource CreateFileSystemSource(string rootPath, IFsOverflowObserver overflow, ISourceStartObserver started, string key) =>
        new FileSystemWatcherEventSource(rootPath, overflow, clock, started: started, key: key);

    /// <inheritdoc />
    public ISecurityEventSource CreateSecuritySource(ISecurityEventObserver observer, ISourceStartObserver started, string key) =>
        new EventLogSecurityEventSource(_parser, observer, includeShareAccess, started: started, key: key);

    /// <inheritdoc />
    public ISecurityLogBackfillSource CreateBackfillSource() => new EventLogSecurityBackfillSource(_parser);

    /// <inheritdoc />
    public IRecordRangeProbe? CreateRecordRangeProbe() => SecurityLogRecordCounter.CreateProbe();

    /// <inheritdoc />
    public IFileSystemRecordCounter? FileSystemRecordCounter { get; } = new CountingFileSystemRecordCounter(SecurityLogRecordCounter.Count);

    /// <inheritdoc />
    public ILongPathResolver? LongPathResolver { get; } = new WindowsLongPathResolver();

    /// <inheritdoc />
    public IPathExistence PathExistence { get; } = new FileSystemPathExistence();

    /// <inheritdoc />
    public IFileIdentityProvider? FileIdentityProvider { get; } = new WindowsFileIdentityProvider();

    /// <inheritdoc />
    public IDirectoryScanner DirectoryScanner { get; } = new FileSystemDirectoryScanner();

    /// <inheritdoc />
    public IEventLogMaintenance EventLogMaintenance { get; } = new WevtutilEventLogMaintenance(archiveTrustRoot);
}
