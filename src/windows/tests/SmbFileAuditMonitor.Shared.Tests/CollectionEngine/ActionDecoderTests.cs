using SmbFileAuditMonitor.Shared.CollectionEngine;

namespace SmbFileAuditMonitor.Shared.Tests.CollectionEngine;

/// <summary>
/// Tabellentests für die AccessMask→Aktion-Dekodierung (Spec 3b.2).
/// </summary>
public class ActionDecoderTests
{
    private readonly ActionDecoder _decoder = new();

    [Theory]
    // Zeile 1: DELETE-Bit oder Event 4660 → Delete (höchste Priorität)
    [InlineData(0x10000u, true, false, FileAction.Delete)]
    [InlineData(0x0u, true, true, FileAction.Delete)]
    [InlineData(0x10002u, false, false, FileAction.Delete)]
    // Zeile 2: Datenschreiben auf neues Objekt → Create
    [InlineData(0x2u, false, false, FileAction.Create)]
    [InlineData(0x4u, false, false, FileAction.Create)]
    [InlineData(0x6u, false, false, FileAction.Create)]
    // Zeile 3: Schreiben auf bestehendes Objekt → Update
    [InlineData(0x2u, true, false, FileAction.Update)]
    [InlineData(0x4u, true, false, FileAction.Update)]
    [InlineData(0x102u, true, false, FileAction.Update)]
    // Zeile 4: nur WriteAttributes → Update (Metadaten)
    [InlineData(0x100u, true, false, FileAction.Update)]
    [InlineData(0x100u, false, false, FileAction.Update)]
    // Zeile 5: nur Lesen → Read
    [InlineData(0x1u, true, false, FileAction.Read)]
    [InlineData(0x80u, true, false, FileAction.Read)]
    [InlineData(0x81u, true, false, FileAction.Read)]
    [InlineData(0x8u, true, false, FileAction.Read)]
    // WriteEA → Update
    [InlineData(0x10u, true, false, FileAction.Update)]
    // WRITE_DAC / WRITE_OWNER → Berechtigungsänderung, vor Schreib-/Lesebits
    [InlineData(0x40000u, true, false, FileAction.PermissionChange)]
    [InlineData(0x80000u, true, false, FileAction.PermissionChange)]
    // Datenschreiben hat Vorrang vor ACL-Bits, sonst würde ein Create/Update verdeckt
    [InlineData(0x40002u, true, false, FileAction.Update)]
    [InlineData(0x40002u, false, false, FileAction.Create)]
    [InlineData(0x40001u, true, false, FileAction.PermissionChange)]
    [InlineData(0x50000u, true, false, FileAction.Delete)]
    // Nicht auswertbar → Other, nie Exception (kein stiller Verlust)
    [InlineData(0x0u, true, false, FileAction.Other)]
    [InlineData(0x20000u, true, false, FileAction.Other)]
    public void Map_DekodiertAccessMask(uint mask, bool existedBefore, bool isDeleteEvent, FileAction expected)
    {
        Assert.Equal(expected, _decoder.Map(mask, existedBefore, isDeleteEvent));
    }

}
