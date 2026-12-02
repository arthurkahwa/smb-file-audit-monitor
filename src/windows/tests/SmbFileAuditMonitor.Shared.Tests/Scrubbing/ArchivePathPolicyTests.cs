using SmbFileAuditMonitor.Shared.Scrubbing;

namespace SmbFileAuditMonitor.Shared.Tests.Scrubbing;

/// <summary>Das Archivverzeichnis des Scrubbers muss ein lokaler, absoluter, unverdächtiger Pfad sein.</summary>
public class ArchivePathPolicyTests
{
    private static readonly DateTime T0 = new(2026, 3, 4, 5, 6, 7, DateTimeKind.Utc);

    [Theory]
    [InlineData(@"D:\SecurityArchive")]
    [InlineData(@"C:\ProgramData\SmbFileAuditMonitor\Archive")]
    [InlineData(@"E:\Sicherung Audit\evtx")]
    public void GueltigeLokalePfade_WerdenAkzeptiert(string dir) => Assert.True(ArchivePathPolicy.IsValidDirectory(dir));

    [Theory]
    [InlineData(null)]
    [InlineData("")]
    [InlineData("   ")]
    [InlineData(@"archive")]
    [InlineData(@"\archive")]
    [InlineData(@"C:archive")]
    [InlineData(@"\\server\share\archive")]
    [InlineData(@"\\?\C:\archive")]
    [InlineData(@"\\.\C:\archive")]
    [InlineData(@"C:\archive\..\windows")]
    [InlineData(@"C:\archive\.\x")]
    [InlineData(@"C:\archive;calc")]
    [InlineData("C:\\archive\"x")]
    [InlineData("C:\\archive|x")]
    [InlineData("C:\\archive&x")]
    [InlineData("C:\\archive\nx")]
    [InlineData("C:\\archive\n")]
    [InlineData("C:\\archive ")]
    [InlineData("C:\\archive.")]
    [InlineData(@"C:\arch%ive")]
    [InlineData(@"/tmp/archive")]
    [InlineData(@"C:\archive\file.evtx:stream")]
    public void UnzulaessigePfade_WerdenAbgelehnt(string? dir) => Assert.False(ArchivePathPolicy.IsValidDirectory(dir));

    [Fact]
    public void Dateiname_IstDeterministisch_OhneNutzereingabe() =>
        Assert.Equal(@"D:\Archiv\Security-20260304T050607Z-bis-4711.evtx", ArchivePathPolicy.BuildFilePath(@"D:\Archiv", T0, 4711));

    [Fact]
    public void Dateiname_Restsicherung_TraegtSuffix() =>
        Assert.Equal(@"D:\Archiv\Security-20260304T050607Z-bis-4711-rest.evtx",
            ArchivePathPolicy.BuildFilePath(@"D:\Archiv", T0, 4711, rest: true));

    [Fact]
    public void Dateiname_MitEndendemTrennzeichen_KeineDoppeltenTrenner() =>
        Assert.Equal(@"D:\Archiv\Security-20260304T050607Z-bis-1.evtx", ArchivePathPolicy.BuildFilePath(@"D:\Archiv\", T0, 1));

    [Fact]
    public void Dateiname_UngueltigesVerzeichnis_Ausnahme() =>
        Assert.Throws<ArgumentException>(() => ArchivePathPolicy.BuildFilePath(@"\\x\y", T0, 1));

    [Theory]
    [InlineData("Security-20260304T050607Z-bis-4711.evtx", true)]
    [InlineData("Security-20260304T050607Z-bis-4711-rest.evtx", true)]
    [InlineData("Security-20260304T050607Z-bis-4711.evtx.bak", false)]
    [InlineData("security-20260304T050607Z-bis-4711.evtx", false)]
    [InlineData("Security-20260304T050607Z-bis-4711.evtx\n", false)]
    [InlineData("Backup.evtx", false)]
    [InlineData("..\\Security-20260304T050607Z-bis-4711.evtx", false)]
    [InlineData("", false)]
    public void Dateinamenmuster_NurVomScrubberErzeugteDateien(string name, bool expected) =>
        Assert.Equal(expected, ArchivePathPolicy.IsScrubberFileName(name));

    [Fact]
    public void ExportMuster_LehntRestdateienAb()
    {
        Assert.True(ArchivePathPolicy.IsScrubberFileName("Security-20260304T050607Z-bis-1.evtx", allowRest: false));
        Assert.False(ArchivePathPolicy.IsScrubberFileName("Security-20260304T050607Z-bis-1-rest.evtx", allowRest: false));
    }

    [Fact]
    public void Aufbewahrung_WaehltNurAlteScrubberDateien()
    {
        var cutoff = new DateTime(2026, 3, 1, 0, 0, 0, DateTimeKind.Utc);
        (string, DateTime)[] files =
        [
            ("Security-20260101T000000Z-bis-1.evtx", cutoff.AddDays(-1)),
            ("Security-20260101T000000Z-bis-2-rest.evtx", cutoff.AddDays(-40)),
            ("Security-20260301T000000Z-bis-3.evtx", cutoff.AddSeconds(1)),
            ("Security-20260301T000000Z-bis-4.evtx", cutoff),
            ("wichtig.evtx", cutoff.AddDays(-400)),
            ("Security-20260101T000000Z-bis-5.evtx.txt", cutoff.AddDays(-400)),
        ];

        var expired = ArchivePathPolicy.SelectExpired(files, cutoff);

        Assert.Equal(["Security-20260101T000000Z-bis-1.evtx", "Security-20260101T000000Z-bis-2-rest.evtx"], expired);
    }
}
