using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Privacy;

namespace SmbFileAuditMonitor.WebApp.Privacy;

/// <summary>Konfiguration Abschnitt <c>Privacy:Retention</c>.</summary>
public sealed class RetentionOptions
{
    /// <summary>Abschnittsname.</summary>
    public const string SectionName = "Privacy:Retention";

    /// <summary>Schaltet den täglichen Retention-Lauf ein.</summary>
    public bool Enabled { get; set; } = true;

    /// <summary>Aufbewahrungsfrist in Tagen (Standard 3 Jahre).</summary>
    public int RetentionDays { get; set; } = RetentionJob.DefaultRetentionDays;

    /// <summary>Wartezeit nach dem Start bis zum ersten Lauf.</summary>
    public TimeSpan StartDelay { get; set; } = TimeSpan.FromMinutes(5);

    /// <summary>Abstand zwischen zwei Läufen.</summary>
    public TimeSpan Interval { get; set; } = TimeSpan.FromHours(24);
}

/// <summary>Registrierung der Datenschutz-Dienste (Issue #29).</summary>
public static class PrivacyServiceExtensions
{
    /// <summary>Speicher, Audit-Log, Resolver und Retention-Dienst.</summary>
    public static IServiceCollection AddPrivacy(this IServiceCollection services, IConfiguration configuration)
    {
        var connection = configuration.GetConnectionString("FileAudit") ?? "";
        services.AddOptions<RetentionOptions>().Bind(configuration.GetSection(RetentionOptions.SectionName));
        services.AddSingleton<IDataSubjectAdminStore>(new SqlDataSubjectAdminStore(connection));
        services.AddSingleton<IAppAuditLog>(new SqlAppAuditLog(connection));
        services.AddSingleton<SubjectIdentityResolver>();
        services.AddScoped<ISubjectNameLookup, SubjectNameLookup>();
        services.AddHostedService<RetentionHostedService>();
        return services;
    }
}
