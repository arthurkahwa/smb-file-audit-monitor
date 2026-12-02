using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Events;

/// <summary>REST-Endpunkte des Ereignisprotokolls (alle nur Auditor/Admin; Rate-Limit greift über den globalen Limiter).</summary>
public static class EventsEndpoints
{
    /// <summary>Registriert <c>GET /api/events</c>, <c>GET /api/events/lookups</c> und <c>GET /api/events/display</c>.</summary>
    public static IEndpointRouteBuilder MapEventsEndpoints(this IEndpointRouteBuilder app)
    {
        var events = app.MapGroup("/api/events").RequireAuthorization(AuthPolicies.Auditor);
        events.MapGet(string.Empty, GetPageAsync);
        events.MapGet("/lookups", GetLookupsAsync);
        events.MapGet("/display", GetDisplay);
        return app;
    }

    private static async Task<IResult> GetPageAsync(HttpContext http, IEventLogQuery query, CancellationToken cancellationToken)
    {
        if (!EventFilterParser.TryParse(http.Request.Query, out var filter, out var error))
        {
            return Problem(http, StatusCodes.Status400BadRequest, error ?? "Ungültige Anfrage.");
        }

        NoStore(http);
        return Results.Ok(await query.GetPageAsync(filter!, cancellationToken).ConfigureAwait(false));
    }

    private static async Task<IResult> GetLookupsAsync(HttpContext http, IEventLogQuery query, CancellationToken cancellationToken)
    {
        NoStore(http);
        return Results.Ok(await query.GetLookupsAsync(cancellationToken).ConfigureAwait(false));
    }

    /// <summary>Anzeigeparameter aus dem wirksamen Stand (Konfiguration, überlagert von der Einstellungsseite, #43).</summary>
    private static IResult GetDisplay(HttpContext http, IOptionsMonitor<MlOptions> ml)
    {
        NoStore(http);
        return Results.Ok(new EventDisplayDto(ml.CurrentValue.AnomalyScoreThreshold));
    }

    // Audit-Daten dürfen nicht in Browser- oder Proxy-Caches landen
    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";

    private static IResult Problem(HttpContext http, int status, string title) =>
        Results.Problem(new ProblemDetails
        {
            Status = status,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        });
}
