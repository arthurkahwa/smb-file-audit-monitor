using Microsoft.Extensions.Logging;
using SmbFileAuditMonitor.Shared.Logging;

namespace SmbFileAuditMonitor.WebApp.Hosting;

/// <summary>
/// Schwärzt Klaridentität (SIDs, UPNs, <c>DOMÄNE\benutzer</c>) in allen Host-Logs der WebApp (Spec 10.9, Issue #62):
/// Jeder registrierte <see cref="ILoggerProvider"/> wird so umhüllt, dass formatierte Nachricht und Ausnahmetext
/// vor der Ausgabe durch <see cref="IdentityRedaction.RedactText"/> laufen. Die Ausnahme bleibt als Typ und Stapel erhalten.
/// </summary>
public static class LogRedaction
{
    /// <summary>Umhüllt alle bis hierher registrierten Log-Provider; nach <c>AddLogging</c>/<c>CreateBuilder</c> aufrufen.</summary>
    public static IServiceCollection AddIdentityRedactingLogging(this IServiceCollection services)
    {
        ArgumentNullException.ThrowIfNull(services);
        var descriptors = services.Where(d => d.ServiceType == typeof(ILoggerProvider)).ToList();
        foreach (var d in descriptors)
        {
            services.Remove(d);
            services.Add(ServiceDescriptor.Describe(typeof(ILoggerProvider), sp => new RedactingLoggerProvider(Create(sp, d)), d.Lifetime));
        }

        return services;
    }

    private static ILoggerProvider Create(IServiceProvider sp, ServiceDescriptor d)
    {
        if (d.ImplementationInstance is ILoggerProvider instance)
        {
            return instance;
        }

        if (d.ImplementationFactory is { } factory)
        {
            return (ILoggerProvider)factory(sp);
        }

        return (ILoggerProvider)ActivatorUtilities.CreateInstance(sp, d.ImplementationType!);
    }

    private sealed class RedactingLoggerProvider(ILoggerProvider inner) : ILoggerProvider, ISupportExternalScope
    {
        public ILogger CreateLogger(string categoryName) => new RedactingLogger(inner.CreateLogger(categoryName));

        public void SetScopeProvider(IExternalScopeProvider scopeProvider) => (inner as ISupportExternalScope)?.SetScopeProvider(scopeProvider);

        public void Dispose() => inner.Dispose();
    }

    private sealed class RedactingLogger(ILogger inner) : ILogger
    {
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => inner.BeginScope(state);

        public bool IsEnabled(LogLevel logLevel) => inner.IsEnabled(logLevel);

        public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter)
        {
            ArgumentNullException.ThrowIfNull(formatter);
            if (!inner.IsEnabled(logLevel))
            {
                return;
            }

            var message = IdentityRedaction.RedactText(formatter(state, exception));
            var redacted = exception is null ? null : new RedactedException(exception);
            inner.Log(logLevel, eventId, message, redacted, static (m, _) => m);
        }
    }

    /// <summary>Ersatz einer Ausnahme mit geschwärztem Text; Typname und Stapel bleiben sichtbar.</summary>
    private sealed class RedactedException(Exception original) : Exception(IdentityRedaction.RedactText(original.Message))
    {
        public override string ToString() => IdentityRedaction.RedactText(original.ToString());
    }
}
