using Microsoft.Extensions.Diagnostics.HealthChecks;
using SmbFileAuditMonitor.Shared.Data;

namespace SmbFileAuditMonitor.WebApp.Health;

/// <summary>Prüft, ob die Ledger-DB erreichbar ist; unabhängig von Migrationen.</summary>
public interface ISqlReadinessProbe
{
    /// <summary>Wirft, wenn SQL nicht erreichbar ist.</summary>
    Task CheckAsync(CancellationToken cancellationToken);
}

/// <summary>Echte Prüfung über den Lesekontext (<c>CanConnect</c>, kein Schema-Zugriff).</summary>
public sealed class DbContextSqlReadinessProbe(FileAuditReadDbContext db) : ISqlReadinessProbe
{
    /// <inheritdoc />
    public async Task CheckAsync(CancellationToken cancellationToken)
    {
        if (!await db.Database.CanConnectAsync(cancellationToken).ConfigureAwait(false))
        {
            throw new InvalidOperationException("SQL nicht erreichbar.");
        }
    }
}

/// <summary>Readiness-Check; Fehlerdetails (Hostnamen, Meldungen) gelangen nicht in die Antwort.</summary>
public sealed class SqlReadinessHealthCheck(ISqlReadinessProbe probe) : IHealthCheck
{
    /// <inheritdoc />
    public async Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            using var timeout = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            timeout.CancelAfter(TimeSpan.FromSeconds(5));
            await probe.CheckAsync(timeout.Token).ConfigureAwait(false);
            return HealthCheckResult.Healthy("SQL erreichbar");
        }
#pragma warning disable CA1031 // Jede Ursache bedeutet "nicht bereit"; Details bleiben im Log des Health-Frameworks.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return HealthCheckResult.Unhealthy("SQL nicht erreichbar", ex);
        }
    }
}
