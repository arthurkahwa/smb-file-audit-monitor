using Microsoft.Extensions.DependencyInjection;
using SmbFileAuditMonitor.ML.Models;

namespace SmbFileAuditMonitor.ML;

/// <summary>DI-Registrierung für ML-Dienste (Spec Component 2).</summary>
public static class DependencyInjection
{
    /// <summary>Registriert alle ML-Dienste (IAnomalyDetector, IRiskClassifier, IUserProfiler, IMlModelTrainer).</summary>
    public static IServiceCollection AddMlServices(this IServiceCollection services, MlSettings settings, string workingDir)
    {
        ArgumentNullException.ThrowIfNull(settings);

        services.AddSingleton(settings);
        services.AddScoped<IAnomalyDetector, AnomalyDetector>();
        services.AddScoped<IRiskClassifier, RiskClassifier>();
        services.AddScoped<IUserProfiler, UserProfiler>();
        services.AddScoped<IMlModelTrainer>(sp => new ModelTrainer(settings, workingDir));

        return services;
    }
}
