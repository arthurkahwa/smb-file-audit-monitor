namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Dekodiert eine AccessMask in eine CRUD-Aktion (Spec 3b.2).
/// </summary>
public interface IActionDecoder
{
    /// <summary>
    /// Bildet AccessMask, Vorexistenz und Löschkennzeichen auf eine Aktion ab. Total: nicht auswertbare
    /// Masken ergeben <see cref="FileAction.Other"/>, damit kein Ereignis verloren geht.
    /// </summary>
    FileAction Map(uint accessMask, bool existedBefore, bool isDeleteEvent);
}
