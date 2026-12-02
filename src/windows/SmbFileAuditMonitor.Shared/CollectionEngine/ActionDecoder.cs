namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Reine Funktion gemäß Tabelle in Spec 3b.2; Regeln werden in Prioritätsreihenfolge geprüft.
/// </summary>
public sealed class ActionDecoder : IActionDecoder
{
    private const AccessMaskFlags DataWrite = AccessMaskFlags.WriteData | AccessMaskFlags.AppendData;
    private const AccessMaskFlags AnyWrite = DataWrite | AccessMaskFlags.WriteAttributes | AccessMaskFlags.WriteEa;
    private const AccessMaskFlags AnyRead = AccessMaskFlags.ReadData | AccessMaskFlags.ReadAttributes | AccessMaskFlags.ReadEa;
    private const AccessMaskFlags AclWrite = AccessMaskFlags.WriteDac | AccessMaskFlags.WriteOwner;

    /// <inheritdoc />
    public FileAction Map(uint accessMask, bool existedBefore, bool isDeleteEvent)
    {
        var flags = (AccessMaskFlags)accessMask;

        if (isDeleteEvent || flags.HasFlag(AccessMaskFlags.Delete))
            return FileAction.Delete;
        // Datenschreiben vor ACL-Bits, damit WRITE_DAC kein Create/Update verdeckt;
        // maßgeblich für Berechtigungsänderungen ist ohnehin Event 4670
        if ((flags & DataWrite) != 0 && !existedBefore)
            return FileAction.Create;
        if ((flags & DataWrite) != 0)
            return FileAction.Update;
        if ((flags & AclWrite) != 0)
            return FileAction.PermissionChange;
        if ((flags & AnyWrite) != 0)
            return FileAction.Update;
        if ((flags & AnyRead) != 0)
            return FileAction.Read;

        return FileAction.Other;
    }
}
