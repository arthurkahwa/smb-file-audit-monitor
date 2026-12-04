using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Servers;

/// <summary>REST-Endpunkte für Server und Freigaben: Lesen für Auditor/Admin, Ändern nur für Admin.</summary>
public static class ServersEndpoints
{
    private const int MaxNameLength = 256;

    /// <summary>Registriert <c>/api/servers</c> und <c>/api/shares</c>.</summary>
    public static IEndpointRouteBuilder MapServersEndpoints(this IEndpointRouteBuilder app)
    {
        var servers = app.MapGroup("/api/servers");
        servers.MapGet(string.Empty, GetServersAsync).RequireAuthorization(AuthPolicies.Auditor);
        servers.MapGet("/{id:int}", GetServerAsync).RequireAuthorization(AuthPolicies.Auditor);
        servers.MapPut("/{id:int}", UpdateServerAsync).RequireAuthorization(AuthPolicies.AdminOnly);

        var shares = app.MapGroup("/api/shares");
        shares.MapGet(string.Empty, GetSharesAsync).RequireAuthorization(AuthPolicies.Auditor);
        shares.MapGet("/{id:int}", GetShareAsync).RequireAuthorization(AuthPolicies.Auditor);
        shares.MapPut("/{id:int}", UpdateShareAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        return app;
    }

    private static async Task<IResult> GetServersAsync(HttpContext http, IServerOverviewQuery query, CancellationToken ct)
    {
        NoStore(http);
        return Results.Ok(await query.GetServersAsync(ct).ConfigureAwait(false));
    }

    private static async Task<IResult> GetServerAsync(int id, HttpContext http, IServerOverviewQuery query, CancellationToken ct)
    {
        NoStore(http);
        return await query.GetServerAsync(id, ct).ConfigureAwait(false) is { } server ? Results.Ok(server) : Results.NotFound();
    }

    private static async Task<IResult> GetSharesAsync(HttpContext http, IServerOverviewQuery query, CancellationToken ct)
    {
        int? serverId = null;
        if (http.Request.Query.TryGetValue("serverId", out var raw) && raw.Count > 0)
        {
            if (raw.Count != 1 || !int.TryParse(raw[0], System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var parsed) || parsed <= 0)
            {
                return Problem(http, StatusCodes.Status400BadRequest, "Ungültige serverId.");
            }

            serverId = parsed;
        }

        NoStore(http);
        return Results.Ok(await query.GetSharesAsync(serverId, ct).ConfigureAwait(false));
    }

    private static async Task<IResult> GetShareAsync(int id, HttpContext http, IServerOverviewQuery query, CancellationToken ct)
    {
        NoStore(http);
        return await query.GetShareAsync(id, ct).ConfigureAwait(false) is { } share ? Results.Ok(share) : Results.NotFound();
    }

    private static async Task<IResult> UpdateServerAsync(
        int id, UpdateServerDto? dto, HttpContext http, IServerOverviewQuery query, IServerAdmin admin, CancellationToken ct)
    {
        if (dto is null || (dto.DisplayName is null && dto.IsEnabled is null) || !ValidName(dto.DisplayName))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Ungültige Änderung.");
        }

        if (!await admin.UpdateServerAsync(id, dto, Actor(http), SourceIp(http), ct).ConfigureAwait(false))
        {
            return Results.NotFound();
        }

        NoStore(http);
        return Results.Ok(await query.GetServerAsync(id, ct).ConfigureAwait(false));
    }

    private static async Task<IResult> UpdateShareAsync(
        int id, UpdateShareDto? dto, HttpContext http, IServerOverviewQuery query, IServerAdmin admin, CancellationToken ct)
    {
        if (dto is null || (dto.DisplayName is null && dto.IsEnabled is null && dto.EnableReadAuditing is null) || !ValidName(dto.DisplayName))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Ungültige Änderung.");
        }

        if (!await admin.UpdateShareAsync(id, dto, Actor(http), SourceIp(http), ct).ConfigureAwait(false))
        {
            return Results.NotFound();
        }

        NoStore(http);
        return Results.Ok(await query.GetShareAsync(id, ct).ConfigureAwait(false));
    }

    private static bool ValidName(string? name) =>
        name is null || (!string.IsNullOrWhiteSpace(name) && name.Length <= MaxNameLength);

    private static string? SourceIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();

    private static string Actor(HttpContext http) => http.User.Identity?.Name is { Length: > 0 } name ? name : "unbekannt";

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";

    private static IResult Problem(HttpContext http, int status, string title) =>
        Results.Problem(new ProblemDetails
        {
            Status = status,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        });
}
