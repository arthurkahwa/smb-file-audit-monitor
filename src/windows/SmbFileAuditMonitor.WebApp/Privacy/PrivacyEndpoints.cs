using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Privacy;

/// <summary>REST-Endpunkte des Datenschutzes: Identitätsauflösung (SecurityAuditor) und Auskunftsexport (Admin).</summary>
public static class PrivacyEndpoints
{
    /// <summary>Registriert <c>POST …/resolve</c> und <c>GET …/dsar</c>.</summary>
    public static IEndpointRouteBuilder MapPrivacyEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/privacy/subjects");
        // Nur angemeldet: die Rollenprüfung erfolgt im Resolver, damit auch Abweisungen im AppAuditLog landen
        group.MapPost("/{subjectId:long}/resolve", ResolveAsync).RequireAuthorization();
        group.MapGet("/{subjectId:long}/dsar", ExportAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        return app;
    }

    private static async Task<IResult> ResolveAsync(
        long subjectId, HttpContext http, ClaimsPrincipal user, SubjectIdentityResolver resolver, CancellationToken ct)
    {
        var result = await resolver.ResolveAsync(
            Actor(user), user.IsInRole(AuthRoles.Auditor), subjectId, SourceIp(http), ct).ConfigureAwait(false);
        NoStore(http);
        return result.Status switch
        {
            ResolutionStatus.Resolved => Results.Ok(result.Identity),
            ResolutionStatus.Denied => Problem(http, StatusCodes.Status403Forbidden, "Keine Berechtigung."),
            ResolutionStatus.Erased => Problem(http, StatusCodes.Status410Gone, "Identität wurde gelöscht."),
            _ => Problem(http, StatusCodes.Status404NotFound, "Subjekt nicht gefunden."),
        };
    }

    private static async Task<IResult> ExportAsync(
        long subjectId,
        HttpContext http,
        ClaimsPrincipal user,
        IDataSubjectAdminStore store,
        IAppAuditLog audit,
        TimeProvider time,
        CancellationToken ct,
        [FromQuery] string? format = null)
    {
        var kind = (format ?? "json").ToLowerInvariant();
        if (kind is not ("json" or "pdf"))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Format muss json oder pdf sein.");
        }

        var subject = await store.GetAsync(subjectId, ct).ConfigureAwait(false);
        if (subject is null)
        {
            return Problem(http, StatusCodes.Status404NotFound, "Subjekt nicht gefunden.");
        }

        var events = await store.ReadEventsAsync(subjectId, ct).ConfigureAwait(false);
        // Erst protokollieren, dann herausgeben; ohne Protokolleintrag keine Auskunft
        await audit.WriteAsync(
            new AppAuditEntry(Actor(user), "DsarExported", "Subject",
                subjectId.ToString(System.Globalization.CultureInfo.InvariantCulture), $"Format {kind}", "Success", SourceIp(http)),
            ct).ConfigureAwait(false);

        NoStore(http);
        var now = time.GetUtcNow();
        return kind == "pdf"
            ? Results.File(DsarExport.ToPdf(subject, events, now), "application/pdf", $"auskunft-{subjectId}.pdf")
            : Results.File(System.Text.Encoding.UTF8.GetBytes(DsarExport.ToJson(subject, events, now)), "application/json", $"auskunft-{subjectId}.json");
    }

    private static string Actor(ClaimsPrincipal user) => user.FindFirstValue("sub") ?? user.Identity?.Name ?? "unbekannt";

    private static string? SourceIp(HttpContext http) => http.Connection.RemoteIpAddress?.ToString();

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";

    private static IResult Problem(HttpContext http, int status, string title) =>
        Results.Problem(new ProblemDetails
        {
            Status = status,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        });
}
