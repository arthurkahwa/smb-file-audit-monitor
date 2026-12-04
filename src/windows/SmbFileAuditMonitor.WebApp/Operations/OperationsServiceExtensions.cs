using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Operations;

namespace SmbFileAuditMonitor.WebApp.Operations;

/// <summary>Registrierung der Betriebsseite (Issue #30): Abfragen über EF, Dead-Letter-Aktionen über Admin-Prozeduren.</summary>
public static class OperationsServiceExtensions
{
    private const string ConnectionName = "FileAudit";

    /// <summary>Abfrage und Dead-Letter-Aktionen.</summary>
    public static IServiceCollection AddOperations(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddScoped<IOperationsQuery, EfOperationsQuery>();
        services.AddHostedService<DeadLetterBacklogMonitor>();
        services.AddSingleton<IDeadLetterAdmin>(_ =>
            new SqlDeadLetterAdmin(configuration.GetConnectionString(ConnectionName) ?? string.Empty));
        return services;
    }
}
