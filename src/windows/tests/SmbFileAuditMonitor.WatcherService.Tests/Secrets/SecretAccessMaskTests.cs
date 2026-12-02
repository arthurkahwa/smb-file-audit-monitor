using SmbFileAuditMonitor.Shared.Secrets;

namespace SmbFileAuditMonitor.WatcherService.Tests.Secrets;

/// <summary>
/// Klassifikation roher ACE-Zugriffsmasken, fail-closed: nur ausdrücklich bekannte Lese-, Ausführ- und
/// Synchronisierungsbits gelten als „nur lesend“; alles andere (auch unbekannte oder generische Bits) als Schreibzugriff.
/// </summary>
public class SecretAccessMaskTests
{
    [Theory]
    [InlineData(0x120089, false)] // FILE_GENERIC_READ ohne EA-Sync: READ_CONTROL | SYNCHRONIZE | READ_ATTRIBUTES | READ_DATA
    [InlineData(0x1200A9, false)] // Lesen und Ausführen
    [InlineData(0x100000, false)] // nur SYNCHRONIZE
    [InlineData(0x000001, false)] // FILE_READ_DATA / LIST_DIRECTORY
    [InlineData(0x000008, false)] // FILE_READ_EA
    [InlineData(0x000020, false)] // FILE_EXECUTE / TRAVERSE
    [InlineData(0x000080, false)] // FILE_READ_ATTRIBUTES
    [InlineData(0x020000, false)] // READ_CONTROL
    [InlineData(unchecked((int)0x80000000), false)] // GENERIC_READ allein
    [InlineData(0x20000000, false)] // GENERIC_EXECUTE bildet nur auf Lese-/Ausführrechte ab
    [InlineData(unchecked((int)0xA0000000), false)] // GENERIC_READ | GENERIC_EXECUTE
    [InlineData(0, false)] // keine Rechte
    public void Nur_lesende_Masken(int mask, bool expected) =>
        Assert.Equal(expected, SecretAccessMask.GrantsWrite(mask));

    [Theory]
    [InlineData(0x1F01FF)] // FILE_ALL_ACCESS
    [InlineData(0x10000000)] // GENERIC_ALL
    [InlineData(0x40000000)] // GENERIC_WRITE
    [InlineData(0x02000000)] // MAXIMUM_ALLOWED
    [InlineData(0x01000000)] // ACCESS_SYSTEM_SECURITY
    [InlineData(unchecked((int)0xC0000000))] // GENERIC_READ | GENERIC_WRITE
    [InlineData(unchecked((int)0x90000000))] // GENERIC_READ | GENERIC_ALL
    [InlineData(0x000002)] // FILE_WRITE_DATA / ADD_FILE
    [InlineData(0x000004)] // FILE_APPEND_DATA / ADD_SUBDIRECTORY
    [InlineData(0x000010)] // FILE_WRITE_EA
    [InlineData(0x000040)] // FILE_DELETE_CHILD
    [InlineData(0x000100)] // FILE_WRITE_ATTRIBUTES
    [InlineData(0x010000)] // DELETE
    [InlineData(0x040000)] // WRITE_DAC
    [InlineData(0x080000)] // WRITE_OWNER
    [InlineData(0x1201BF)] // FILE_GENERIC_WRITE | FILE_GENERIC_READ-Anteile
    [InlineData(0x120089 | 0x000002)] // Lesen plus ein Schreibbit
    [InlineData(0x0000200)] // unbekanntes Bit (fail-closed)
    [InlineData(0x08000000)] // reserviertes Bit (fail-closed)
    public void Alles_andere_gilt_als_Schreibzugriff(int mask) =>
        Assert.True(SecretAccessMask.GrantsWrite(mask));

    [Fact]
    public void Ein_Eintrag_ohne_Angabe_gilt_als_Vollzugriff_und_damit_schreibend()
    {
        var ace = new SecretAce("S-1-5-32-545", IsAllow: true, IsInherited: false);

        Assert.True(ace.GrantsWrite);
        Assert.Equal(SecretAccessMask.FullControl, ace.AccessMask);
    }

    [Fact]
    public void Der_Eintrag_leitet_GrantsWrite_aus_der_rohen_Maske_ab()
    {
        Assert.False(new SecretAce("S-1-5-32-545", true, true, 0x1200A9).GrantsWrite);
        Assert.True(new SecretAce("S-1-5-32-545", true, true, 0x40000000).GrantsWrite);
    }
}
