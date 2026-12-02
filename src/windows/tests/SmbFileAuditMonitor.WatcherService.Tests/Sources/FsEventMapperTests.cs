using SmbFileAuditMonitor.Shared.CollectionEngine;
using SmbFileAuditMonitor.Shared.Sources;

namespace SmbFileAuditMonitor.WatcherService.Tests.Sources;

/// <summary>Abbildung der <c>FileSystemWatcher</c>-Argumente auf <see cref="RawFsEvent"/> (ohne echten Watcher).</summary>
public class FsEventMapperTests
{
    private static readonly DateTime Now = new(2026, 10, 19, 8, 0, 0, DateTimeKind.Utc);

    [Theory]
    [InlineData(WatcherChangeTypes.Created, FsChangeKind.Created)]
    [InlineData(WatcherChangeTypes.Changed, FsChangeKind.Changed)]
    [InlineData(WatcherChangeTypes.Deleted, FsChangeKind.Deleted)]
    public void Einfache_Änderungen(WatcherChangeTypes type, FsChangeKind expected)
    {
        var e = FsEventMapper.Map(type, @"D:\Shares\Finance\a.txt", null, Now);

        Assert.Equal(new RawFsEvent(@"D:\Shares\Finance\a.txt", expected, Now), e);
    }

    [Fact]
    public void Umbenennung_trägt_den_alten_Pfad()
    {
        var e = FsEventMapper.Map(WatcherChangeTypes.Renamed, @"D:\s\neu.docx", @"D:\s\~WRL0001.tmp", Now);

        Assert.Equal(new RawFsEvent(@"D:\s\neu.docx", FsChangeKind.Renamed, Now, @"D:\s\~WRL0001.tmp"), e);
    }

    [Fact]
    public void Umbenennung_ohne_alten_Pfad_wirft()
    {
        Assert.Throws<ArgumentException>(() => FsEventMapper.Map(WatcherChangeTypes.Renamed, @"D:\s\neu", null, Now));
    }

    [Fact]
    public void Kombinierte_Änderungsarten_werfen()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => FsEventMapper.Map(WatcherChangeTypes.All, @"D:\s\a", null, Now));
    }

    [Fact]
    public void Zeitstempel_muss_UTC_sein()
    {
        Assert.Throws<ArgumentException>(() =>
            FsEventMapper.Map(WatcherChangeTypes.Created, @"D:\s\a", null, DateTime.SpecifyKind(Now, DateTimeKind.Local)));
    }
}
