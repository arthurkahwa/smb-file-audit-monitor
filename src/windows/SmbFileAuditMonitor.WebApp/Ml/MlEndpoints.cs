using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.ML;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Privacy;

namespace SmbFileAuditMonitor.WebApp.Ml;

/// <summary>REST-Endpunkte für ML-Insights (Issue #33/#70); Vertrag siehe docs/ml-guide.md.</summary>
public static class MlEndpoints
{
    /// <summary>
    /// Registriert <c>GET /api/ml/summary</c>, <c>/trends</c>, <c>/anomaly-timeline</c>, <c>/top-risky</c>, <c>/top-users</c>,
    /// <c>/model-health</c> (Rolle Auditor) und <c>POST /api/ml/retrain</c> (nur Admin).
    /// </summary>
    public static IEndpointRouteBuilder MapMlDashboardEndpoints(this IEndpointRouteBuilder app)
    {
        var ml = app.MapGroup("/api/ml").RequireAuthorization(Auth.AuthPolicies.Auditor);
        ml.MapGet("/summary", GetSummary);
        ml.MapGet("/trends", GetTrends);
        ml.MapGet("/anomaly-timeline", GetAnomalyTimeline);
        ml.MapGet("/top-risky", GetTopRisky);
        ml.MapGet("/top-users", GetTopUsers);
        ml.MapGet("/model-health", GetModelHealth);
        ml.MapPost("/retrain", PostRetrain).RequireAuthorization(Auth.AuthPolicies.AdminOnly);
        return app;
    }

    private static async Task<IResult> GetSummary(IMlDashboardQuery query, HttpContext http)
    {
        NoStore(http);
        return Results.Ok(await query.GetSummaryAsync(http.RequestAborted).ConfigureAwait(false));
    }

    private static async Task<IResult> GetTrends(IMlDashboardQuery query, [FromQuery] int hours, HttpContext http)
    {
        NoStore(http);
        if (hours is <= 0 or > 168) // max 7 Tage
            return Invalid("hours muss zwischen 1 und 168 liegen.");
        return Results.Ok(await query.GetTrendsAsync(hours, http.RequestAborted).ConfigureAwait(false));
    }

    private static async Task<IResult> GetAnomalyTimeline(IMlDashboardQuery query, [FromQuery] int hours, HttpContext http)
    {
        NoStore(http);
        if (hours is <= 0 or > 168)
            return Invalid("hours muss zwischen 1 und 168 liegen.");
        return Results.Ok(await query.GetAnomalyTimelineAsync(hours, http.RequestAborted).ConfigureAwait(false));
    }

    private static async Task<IResult> GetTopRisky(
        IMlDashboardQuery query, ISubjectNameLookup names, IAppAuditLog audit, [FromQuery] int limit, HttpContext http)
    {
        NoStore(http);
        if (limit is <= 0 or > 100)
            return Invalid("limit muss zwischen 1 und 100 liegen.");
        var risky = await query.GetTopRiskyAsync(limit, http.RequestAborted).ConfigureAwait(false);
        var resolved = await names.GetAsync(risky.Select(r => r.SubjectId), http.RequestAborted).ConfigureAwait(false);
        // Ein Sammeleintrag je Anfrage; erst protokollieren, dann herausgeben (Issue #85)
        await SubjectNameDisclosure.AuditAsync(
            audit, http.User, "ml-top-risky", resolved.Count, http.Connection.RemoteIpAddress?.ToString(), http.RequestAborted).ConfigureAwait(false);
        return Results.Ok(risky.Select(r => r with { SubjectName = resolved[r.SubjectId] }).ToList());
    }

    private static async Task<IResult> GetTopUsers(
        IMlDashboardQuery query, ISubjectNameLookup names, IAppAuditLog audit, [FromQuery] int limit, HttpContext http)
    {
        NoStore(http);
        if (limit is <= 0 or > 100)
            return Invalid("limit muss zwischen 1 und 100 liegen.");
        var users = await query.GetTopUsersAsync(limit, http.RequestAborted).ConfigureAwait(false);
        var resolved = await names.GetAsync(users.Select(u => u.SubjectId), http.RequestAborted).ConfigureAwait(false);
        await SubjectNameDisclosure.AuditAsync(
            audit, http.User, "ml-top-users", resolved.Count, http.Connection.RemoteIpAddress?.ToString(), http.RequestAborted).ConfigureAwait(false);
        return Results.Ok(users.Select(u => u with { SubjectName = resolved[u.SubjectId] }).ToList());
    }

    private static IResult GetModelHealth(MlRuntimeState state, IOptionsMonitor<MlSettings> settings, HttpContext http)
    {
        NoStore(http);
        var s = state.Snapshot();
        var o = settings.CurrentValue;
        return Results.Ok(new ModelHealth(
            o.EnableRealTimeScoring,
            o.EnableRealTimeScoring ? s.ScoringMode : "Disabled",
            s.ActiveModelVersion,
            s.ModelTrainedOn,
            s.ModelTrainingEventCount,
            s.ModelTrainingAlertRate,
            s.LastTrainingOn,
            s.LastTrainingOutcome,
            s.NextRetrainOn,
            s.RetrainPending,
            s.LastScoringRunOn,
            s.LastScoredCount,
            s.ScoredSinceStart,
            s.UnscoredBacklog,
            s.LastError,
            o.AnomalyScoreThreshold,
            o.MinTrainingEvents));
    }

    private static async Task<IResult> PostRetrain(
        MlRuntimeState state, IOptionsMonitor<MlSettings> settings, IAppAuditLog audit, HttpContext http)
    {
        NoStore(http);
        if (!settings.CurrentValue.EnableRealTimeScoring)
        {
            return Results.Problem(
                title: "ML-Bewertung deaktiviert.",
                detail: "MlSettings:EnableRealTimeScoring ist false; ein Neutraining ist nicht möglich.",
                statusCode: StatusCodes.Status409Conflict);
        }

        // Erst protokollieren, dann anfordern: kein manuelles Neutraining ohne Spur (Spec 8.5)
        await audit.WriteAsync(
            new AppAuditEntry(http.User.Identity?.Name is { Length: > 0 } name ? name : "unbekannt", "MlRetrainRequested", "MlModel",
                MlScoringCoordinator.AnomalyModelName, null, "Success", http.Connection.RemoteIpAddress?.ToString()),
            http.RequestAborted).ConfigureAwait(false);
        var accepted = state.RequestRetrain();
        return Results.Accepted("/api/ml/model-health", new RetrainResponse(true, !accepted));
    }

    private static IResult Invalid(string detail) => Results.BadRequest(new ProblemDetails
    {
        Title = "Ungültiger Parameter.",
        Detail = detail,
        Status = StatusCodes.Status400BadRequest,
    });

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";
}
