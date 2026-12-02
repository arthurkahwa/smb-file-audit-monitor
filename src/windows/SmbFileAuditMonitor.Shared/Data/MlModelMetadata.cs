namespace SmbFileAuditMonitor.Shared.Data;

/// <summary>
/// ML-Modell-Metadaten.
/// </summary>
public sealed class MlModelMetadata
{
    public int Id { get; set; }
    public string ModelName { get; set; } = string.Empty;
    public DateTime TrainedOn { get; set; }
    public int TrainingEventCount { get; set; }
    public double Accuracy { get; set; }
    public string ModelFilePath { get; set; } = string.Empty;
    public bool IsActive { get; set; }
}
