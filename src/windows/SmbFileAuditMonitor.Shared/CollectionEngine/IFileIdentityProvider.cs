namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Eindeutige Identität eines Dateisystemobjekts: Seriennummer des Volumes und File-ID (NTFS: Datensatznummer mit
/// Sequenzzähler, ReFS: 128 Bit). Bleibt beim Umbenennen und Verschieben innerhalb des Volumes erhalten.
/// </summary>
/// <param name="LinkCount">Anzahl der Hardlinks; nur bei genau 1 bezeichnet die File-ID einen einzigen Pfad.</param>
public readonly record struct FileIdentity(ulong VolumeSerialNumber, UInt128 FileId, uint LinkCount)
{
    /// <summary>Taugt als Beweis für ein Verschieben: genau ein Hardlink (sonst teilen sich mehrere Pfade die ID).</summary>
    public bool IsUnique => LinkCount == 1;
}

/// <summary>
/// Liest die <see cref="FileIdentity"/> eines Pfads (Beweis für ein Verschieben im Coalescer, #49). Unter Windows ein
/// Adapter über <c>GetFileInformationByHandleEx(FileIdInfo)</c>; in Tests ein Fake. Darf nie werfen.
/// </summary>
public interface IFileIdentityProvider
{
    /// <summary>Identität von Datei oder Ordner; <c>false</c>, wenn das Objekt nicht (mehr) existiert oder nicht lesbar ist.</summary>
    bool TryGetIdentity(string path, out FileIdentity identity);
}
