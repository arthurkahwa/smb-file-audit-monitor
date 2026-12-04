namespace SmbFileAuditMonitor.Shared.Models;

/// <summary>Metadaten eines trainierten ML-Modells (<c>dbo.MlModelMetadata</c>); je Name höchstens eines aktiv.</summary>
public sealed class MlModelMetadata
{
    public int Id { get; set; }

    /// <summary>AnomalyDetection|RiskClassification|…</summary>
    public string ModelName { get; set; } = string.Empty;

    public DateTime TrainedOn { get; set; }

    public int TrainingEventCount { get; set; }

    /// <summary>0.0–1.0.</summary>
    public double Accuracy { get; set; }

    /// <summary>Pfad zur .zip-Modelldatei.</summary>
    public string ModelFilePath { get; set; } = string.Empty;

    public bool IsActive { get; set; }

    /// <summary>SHA-256 (hex) von <c>model.zip</c>; vor dem Laden geprüft.</summary>
    public string? ModelSha256 { get; set; }

    /// <summary>SHA-256 (hex) von <c>meta.json</c>; vor dem Laden geprüft.</summary>
    public string? MetaSha256 { get; set; }
}
