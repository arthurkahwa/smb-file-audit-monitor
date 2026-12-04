using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Security;

/// <summary>
/// CSRF-Schutz für alle zustandsändernden API-Aufrufe (POST, PUT, PATCH, DELETE unter <c>/api</c>, Issue #62):
/// Ein Browser sendet Negotiate-Zugangsdaten ambient mit, daher dürfen nur Anfragen vom eigenen oder einem konfigurierten
/// Origin (<c>Auth:Hub:AllowedOrigins</c>) durch; Nicht-Browser (ohne Origin) nur mit Bearer-Token oder ohne Anmeldung.
/// Greift vor Authentifizierung und Endpunkt, damit auch künftige Endpunkte geschützt sind.
/// </summary>
public static class ApiCsrfGuard
{
    private static readonly HashSet<string> UnsafeMethods =
        new(["POST", "PUT", "PATCH", "DELETE"], StringComparer.OrdinalIgnoreCase);

    /// <summary>Hängt den Schutz in die Pipeline.</summary>
    public static IApplicationBuilder UseApiCsrfGuard(this IApplicationBuilder app, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(app);
        ArgumentNullException.ThrowIfNull(configuration);
        var allowed = HubOriginGuard.LoadAllowed(configuration);
        return app.Use(async (ctx, next) =>
        {
            if (UnsafeMethods.Contains(ctx.Request.Method)
                && ctx.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase)
                && !HubOriginGuard.IsAllowed(ctx.Request, allowed))
            {
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status403Forbidden,
                    Title = "Anfrage nicht erlaubt.",
                    Extensions = { ["traceId"] = Activity.Current?.Id ?? ctx.TraceIdentifier },
                }, options: null, contentType: "application/problem+json", ctx.RequestAborted).ConfigureAwait(false);
                return;
            }

            await next().ConfigureAwait(false);
        });
    }
}
