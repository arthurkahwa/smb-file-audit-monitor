namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Logische Dateiaktion eines Audit-Ereignisses.
/// </summary>
public enum FileAction
{
    /// <summary>Lesen (nur bei aktiviertem Read-Auditing).</summary>
    Read,
    /// <summary>Inhalt oder Metadaten geändert.</summary>
    Update,
    /// <summary>Umbenannt (mit altem Pfad).</summary>
    Rename,
    /// <summary>Neu angelegt.</summary>
    Create,
    /// <summary>Gelöscht.</summary>
    Delete,
    /// <summary>Verschiebung in einen anderen Ordner (mit altem Pfad): innerhalb einer Freigabe aus Deleted+Created
    /// zusammengeführt (#49), zwischen zwei überwachten Freigaben zusätzlich synthetisch (Spec 3b.10).</summary>
    Move,
    /// <summary>Berechtigungsänderung (Event 4670).</summary>
    PermissionChange,
    /// <summary>Nicht dekodierbarer Zugriff; wird trotzdem protokolliert (kein stiller Verlust).</summary>
    Other,
}
