using Microsoft.Extensions.Diagnostics.HealthChecks;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Health;

/// <summary>Readiness: Der JWT-Signaturschlüssel muss im Secret-Store vorhanden und lang genug sein; ohne ihn schlägt jede Anmeldung fehl.</summary>
public sealed class SigningKeyHealthCheck(JwtKeyProvider keys) : IHealthCheck
{
    /// <inheritdoc />
    public Task<HealthCheckResult> CheckHealthAsync(HealthCheckContext context, CancellationToken cancellationToken = default)
    {
        try
        {
            _ = keys.SigningKey();
            return Task.FromResult(HealthCheckResult.Healthy("Signaturschlüssel vorhanden"));
        }
#pragma warning disable CA1031 // Jede Ursache bedeutet "nicht bereit"; Details gelangen nicht in die Antwort.
        catch (Exception ex)
#pragma warning restore CA1031
        {
            return Task.FromResult(HealthCheckResult.Unhealthy("Signaturschlüssel fehlt", ex));
        }
    }
}
