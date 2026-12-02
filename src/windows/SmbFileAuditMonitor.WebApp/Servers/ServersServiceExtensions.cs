namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>Registrierung von Server-/Freigabenansicht und -verwaltung (Issue #27).</summary>
public static class ServersServiceExtensions
{
    /// <summary>Abfrage und Verwaltung über <c>FileAuditReadDbContext</c>.</summary>
    public static IServiceCollection AddServerOverview(this IServiceCollection services, IConfiguration configuration)
    {
        services.AddOptions<ServerOptions>().Bind(configuration.GetSection(ServerOptions.SectionName));
        services.AddScoped<IServerOverviewQuery, EfServerOverviewQuery>();
        services.AddScoped<IServerAdmin, EfServerAdmin>();
        return services;
    }
}
