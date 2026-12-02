using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>Registrierung von ML-Dashboard-Endpunkten (Issue #33).</summary>
public static class MlServiceExtensions
{
    /// <summary>Registriert die ML-Dashboard-Abfrage und Endpunkte.</summary>
    public static IServiceCollection AddMlDashboard(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddScoped<IMlDashboardQuery, EfMlDashboardQuery>();
        return services;
    }
}
