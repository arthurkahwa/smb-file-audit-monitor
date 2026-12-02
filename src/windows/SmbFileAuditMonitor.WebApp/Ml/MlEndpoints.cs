using Microsoft.AspNetCore.Mvc;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>REST-Endpunkte für ML-Dashboard-Insights (Issue #33).</summary>
public static class MlEndpoints
{
    /// <summary>Registriert <c>GET /api/ml/summary</c>, <c>/trends</c>, <c>/top-risky</c> und <c>/top-users</c>.</summary>
    public static IEndpointRouteBuilder MapMlDashboardEndpoints(this IEndpointRouteBuilder app)
    {
        var ml = app.MapGroup("/api/ml").RequireAuthorization(Auth.AuthPolicies.Auditor);
        ml.MapGet("/summary", GetSummary);
        ml.MapGet("/trends", GetTrends);
        ml.MapGet("/top-risky", GetTopRisky);
        ml.MapGet("/top-users", GetTopUsers);
        return app;
    }

    private static async Task<IResult> GetSummary(IMlDashboardQuery query, HttpContext http)
    {
        NoStore(http);

        var summary = await query.GetSummaryAsync(CancellationToken.None).ConfigureAwait(false);
        return Results.Ok(summary);
    }

    private static async Task<IResult> GetTrends(
        IMlDashboardQuery query,
        [FromQuery] int hours,
        HttpContext http)
    {
        NoStore(http);

        if (hours <= 0 || hours > 168) // max 7 Tage
        {
            return Results.BadRequest(new ProblemDetails
            {
                Title = "Ungültiger Parameter.",
                Detail = "hours muss zwischen 1 und 168 liegen.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var trends = await query.GetTrendsAsync(hours, CancellationToken.None).ConfigureAwait(false);
        return Results.Ok(trends);
    }

    private static async Task<IResult> GetTopRisky(
        IMlDashboardQuery query,
        [FromQuery] int limit,
        HttpContext http)
    {
        NoStore(http);

        if (limit <= 0 || limit > 100)
        {
            return Results.BadRequest(new ProblemDetails
            {
                Title = "Ungültiger Parameter.",
                Detail = "limit muss zwischen 1 und 100 liegen.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var risky = await query.GetTopRiskyAsync(limit, CancellationToken.None).ConfigureAwait(false);
        return Results.Ok(risky);
    }

    private static async Task<IResult> GetTopUsers(
        IMlDashboardQuery query,
        [FromQuery] int limit,
        HttpContext http)
    {
        NoStore(http);

        if (limit <= 0 || limit > 100)
        {
            return Results.BadRequest(new ProblemDetails
            {
                Title = "Ungültiger Parameter.",
                Detail = "limit muss zwischen 1 und 100 liegen.",
                Status = StatusCodes.Status400BadRequest
            });
        }

        var users = await query.GetTopUsersAsync(limit, CancellationToken.None).ConfigureAwait(false);
        return Results.Ok(users);
    }

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";
}
