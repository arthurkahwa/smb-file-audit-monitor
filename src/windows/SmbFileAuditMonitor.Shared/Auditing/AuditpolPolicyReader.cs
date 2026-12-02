namespace SmbFileAuditMonitor.Shared.Auditing;

/// <summary>Ergebnis eines <c>auditpol</c>-Aufrufs.</summary>
/// <param name="ExitCode">Exitcode des Prozesses.</param>
/// <param name="Output">Standardausgabe (höchstens bis zur Obergrenze des Runners).</param>
/// <param name="Truncated">Die Ausgabe war länger als die Obergrenze und wurde abgeschnitten.</param>
public sealed record AuditpolRunResult(int ExitCode, string Output, bool Truncated);

/// <summary>
/// Führt <c>auditpol</c> für eine Unterkategorie aus. Die Schnittstelle nimmt bewusst nur das Enum an: Argumente
/// kommen ausschließlich aus <see cref="AuditpolArguments"/>.
/// </summary>
public interface IAuditpolRunner
{
    /// <summary>Startet <c>auditpol</c> mit festen Argumenten (ohne Shell) und liefert Exitcode und Ausgabe.</summary>
    Task<AuditpolRunResult> RunAsync(AuditSubcategory subcategory, CancellationToken ct);
}

/// <summary>
/// <see cref="IAuditPolicyReader"/> über <see cref="IAuditpolRunner"/> und <see cref="AuditPolicyParser"/>.
/// Plattformneutral; nur der Runner ist Windows-spezifisch.
/// </summary>
public sealed class AuditpolPolicyReader(IAuditpolRunner runner) : IAuditPolicyReader
{
    /// <inheritdoc />
    public async Task<AuditPolicyReading> ReadAsync(AuditSubcategory subcategory, CancellationToken ct)
    {
        AuditpolRunResult run;
        try
        {
            run = await runner.RunAsync(subcategory, ct).ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex)
        {
            // Nur der Typname: Ausnahmetexte können Pfade oder Kontonamen enthalten
            return AuditPolicyReading.Failed($"auditpol konnte nicht ausgeführt werden ({ex.GetType().Name}).");
        }

        if (run.ExitCode != 0)
            return AuditPolicyReading.Failed($"auditpol endete mit Exitcode {run.ExitCode}.");
        if (run.Truncated)
            return AuditPolicyReading.Failed("auditpol-Ausgabe war länger als zulässig.");
        return AuditPolicyParser.Parse(run.Output, subcategory);
    }
}
