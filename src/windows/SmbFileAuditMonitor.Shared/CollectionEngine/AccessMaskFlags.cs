namespace SmbFileAuditMonitor.Shared.CollectionEngine;

/// <summary>
/// Relevante Bits der NTFS-AccessMask aus den Security-Events 4656/4663 (Spec 3b.2).
/// </summary>
[Flags]
public enum AccessMaskFlags : uint
{
    /// <summary>Keine Bits gesetzt.</summary>
    None = 0,
    /// <summary>ReadData / ListDirectory.</summary>
    ReadData = 0x1,
    /// <summary>WriteData / AddFile.</summary>
    WriteData = 0x2,
    /// <summary>AppendData / AddSubdirectory.</summary>
    AppendData = 0x4,
    /// <summary>ReadEA (erweiterte Attribute lesen).</summary>
    ReadEa = 0x8,
    /// <summary>WriteEA (erweiterte Attribute schreiben).</summary>
    WriteEa = 0x10,
    /// <summary>ReadAttributes.</summary>
    ReadAttributes = 0x80,
    /// <summary>WriteAttributes.</summary>
    WriteAttributes = 0x100,
    /// <summary>DELETE.</summary>
    Delete = 0x10000,
    /// <summary>WRITE_DAC (DACL ändern).</summary>
    WriteDac = 0x40000,
    /// <summary>WRITE_OWNER (Besitzer ändern).</summary>
    WriteOwner = 0x80000,
}
