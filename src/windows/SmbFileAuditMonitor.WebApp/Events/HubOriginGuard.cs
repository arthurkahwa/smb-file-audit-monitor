using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>
/// Schutz vor Cross-Site-WebSocket-Hijacking am Hub (negotiate und alle Transporte): Ein Browser authentifiziert sich am Hub
/// mit ambienten Negotiate-Zugangsdaten, daher darf nur die eigene Seite (gleicher Origin) oder ein konfigurierter Origin
/// verbinden. Anfragen ohne Origin (Nicht-Browser wie die iPad-App) sind nur mit Bearer-Token bzw. ohne jede Anmeldung zulässig.
/// Es gibt keinen Wildcard; „null“ und nicht lesbare Origins werden abgewiesen. Konfiguration: <c>Auth:Hub:AllowedOrigins</c>.
/// </summary>
public static class HubOriginGuard
{
    /// <summary>Konfigurationsschlüssel der zusätzlichen Origins.</summary>
    public const string AllowedOriginsKey = "Auth:Hub:AllowedOrigins";

    /// <summary>Normalisiert <c>schema://host[:port]</c> (klein, Standardport entfernt); <c>null</c> bei ungültigen Werten.</summary>
    public static string? Normalize(string? origin)
    {
        if (string.IsNullOrWhiteSpace(origin)
            || !Uri.TryCreate(origin.Trim(), UriKind.Absolute, out var uri)
            || uri.Scheme is not ("http" or "https")
            || !string.IsNullOrEmpty(uri.UserInfo)
            || uri.AbsolutePath != "/" || uri.Query.Length > 0 || uri.Fragment.Length > 0)
        {
            return null;
        }

        return uri.IsDefaultPort
            ? $"{uri.Scheme}://{uri.IdnHost.ToLowerInvariant()}"
            : $"{uri.Scheme}://{uri.IdnHost.ToLowerInvariant()}:{uri.Port}";
    }

    /// <summary>Origin der Anfrage selbst aus Schema und Host-Header.</summary>
    public static string? RequestOrigin(HttpRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        return request.Host.HasValue ? Normalize($"{request.Scheme}://{request.Host.Value}") : null;
    }

    /// <summary>Prüft die Anfrage; liefert <c>false</c> bei Ablehnung (403).</summary>
    public static bool IsAllowed(HttpRequest request, IReadOnlySet<string> allowedOrigins)
    {
        ArgumentNullException.ThrowIfNull(request);
        ArgumentNullException.ThrowIfNull(allowedOrigins);

        if (request.Headers.TryGetValue("Origin", out var origins))
        {
            if (origins.Count != 1)
            {
                return false;
            }

            var origin = Normalize(origins[0]);
            return origin is not null && (origin == RequestOrigin(request) || allowedOrigins.Contains(origin));
        }

        // Ohne Origin: kein Browser. Nur Bearer (JWT) oder gar keine Anmeldung; Negotiate/NTLM/Basic wären ambiente Zugangsdaten.
        if (request.Headers.TryGetValue("Authorization", out var auth) && auth.Count > 0)
        {
            return auth.Count == 1 && auth[0]!.StartsWith("Bearer ", StringComparison.OrdinalIgnoreCase);
        }

        return true;
    }

    /// <summary>Normalisierte Allow-Liste aus der Konfiguration; ungültige Einträge (auch „*“) werden ignoriert.</summary>
    public static HashSet<string> LoadAllowed(IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        var set = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in configuration.GetSection(AllowedOriginsKey).GetChildren())
        {
            if (Normalize(raw.Value) is { } origin)
            {
                set.Add(origin);
            }
        }

        return set;
    }

    /// <summary>Middleware für Anfragen unter <paramref name="hubPath"/>.</summary>
    public static IApplicationBuilder UseHubOriginGuard(this IApplicationBuilder app, string hubPath, IReadOnlySet<string> allowed)
    {
        ArgumentNullException.ThrowIfNull(app);
        return app.Use(async (ctx, next) =>
        {
            if (ctx.Request.Path.StartsWithSegments(hubPath, StringComparison.OrdinalIgnoreCase) && !IsAllowed(ctx.Request, allowed))
            {
                // Kein Hinweis auf den Grund nach außen
                ctx.Response.StatusCode = StatusCodes.Status403Forbidden;
                await ctx.Response.WriteAsJsonAsync(new ProblemDetails
                {
                    Status = StatusCodes.Status403Forbidden,
                    Title = "Verbindung nicht erlaubt",
                    Extensions = { ["traceId"] = Activity.Current?.Id ?? ctx.TraceIdentifier },
                }, options: null, contentType: "application/problem+json", ctx.RequestAborted).ConfigureAwait(false);
                return;
            }

            await next().ConfigureAwait(false);
        });
    }
}

/// <summary>Hängt den Origin-Schutz ganz vorn in die Pipeline (vor Authentifizierung), ohne <c>Program.cs</c> anzufassen.</summary>
internal sealed class HubOriginStartupFilter(IConfiguration configuration) : IStartupFilter
{
    public Action<IApplicationBuilder> Configure(Action<IApplicationBuilder> next)
    {
        ArgumentNullException.ThrowIfNull(next);
        return app =>
        {
            app.UseHubOriginGuard(EventLogServiceExtensions.HubPath, HubOriginGuard.LoadAllowed(configuration));
            next(app);
        };
    }
}
