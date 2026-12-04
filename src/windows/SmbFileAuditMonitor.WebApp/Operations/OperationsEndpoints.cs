using System.Diagnostics;
using System.Globalization;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.Shared.Data;
using SmbFileAuditMonitor.Shared.Logging;
using SmbFileAuditMonitor.Shared.Operations;
using SmbFileAuditMonitor.Shared.Telemetry;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Operations;

/// <summary>REST-Endpunkte der Betriebsseite (Spec Component 4 „Operations“, 7.7): Lesen für Auditor, Aktionen nur für Admin.</summary>
public static class OperationsEndpoints
{
    private const int MaxPageSize = 200;
    private static readonly string[] Statuses = ["Pending", "Replayed", "Discarded"];

    /// <summary>Registriert <c>/api/ops/dead-letters</c> und <c>/api/ops/reconciliation</c>.</summary>
    public static IEndpointRouteBuilder MapOperationsEndpoints(this IEndpointRouteBuilder app)
    {
        var ops = app.MapGroup("/api/ops");
        ops.MapGet("/dead-letters", GetDeadLettersAsync).RequireAuthorization(AuthPolicies.Auditor);
        ops.MapPost("/dead-letters/{id:long}/replay", ReplayAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        ops.MapPost("/dead-letters/{id:long}/discard", DiscardAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        ops.MapGet("/reconciliation", GetReconciliationAsync).RequireAuthorization(AuthPolicies.Auditor);
        return app;
    }

    private static async Task<IResult> GetDeadLettersAsync(HttpContext http, IOperationsQuery query, CancellationToken ct)
    {
        var status = http.Request.Query["status"].ToString();
        if ((status.Length > 0 && !Statuses.Contains(status, StringComparer.Ordinal)) || !TryPage(http, out var page, out var pageSize))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Ungültige Abfrage.");
        }

        NoStore(http);
        return Results.Ok(await query.GetDeadLettersAsync(status.Length == 0 ? null : status, page, pageSize, ct).ConfigureAwait(false));
    }

    private static async Task<IResult> ReplayAsync(
        long id, HttpContext http, IDeadLetterAdmin admin, AuditMetrics metrics, IConfiguration configuration, CancellationToken ct)
    {
        if (!HubOriginGuard.IsAllowed(http.Request, HubOriginGuard.LoadAllowed(configuration)))
        {
            return Problem(http, StatusCodes.Status403Forbidden, "Anfrage nicht erlaubt.");
        }

        var outcome = await admin.ReplayAsync(id, Actor(http), SourceIp(http), ct).ConfigureAwait(false);
        if (outcome is DeadLetterOutcome.Replayed or DeadLetterOutcome.AlreadyInLedger)
        {
            metrics.DeadLetter("replayed");
        }

        return Result(http, id, outcome, DeadLetterOutcome.Replayed, DeadLetterOutcome.AlreadyReplayed, DeadLetterOutcome.AlreadyInLedger);
    }

    private static async Task<IResult> DiscardAsync(
        long id, DiscardRequest? request, HttpContext http, IDeadLetterAdmin admin, AuditMetrics metrics, IConfiguration configuration,
        CancellationToken ct)
    {
        if (!HubOriginGuard.IsAllowed(http.Request, HubOriginGuard.LoadAllowed(configuration)))
        {
            return Problem(http, StatusCodes.Status403Forbidden, "Anfrage nicht erlaubt.");
        }

        // Der freie Text landet im AppAuditLog: Klaridentität (DOMÄNE\benutzer, UPN, SID) wird vorher geschwärzt
        var reason = request?.Reason is { } raw ? IdentityRedaction.RedactText(raw.Trim()) : null;
        if (string.IsNullOrEmpty(reason) || reason.Length > SqlDeadLetterAdmin.MaxReasonLength)
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Eine Begründung (höchstens 500 Zeichen) ist erforderlich.");
        }

        var outcome = await admin.DiscardAsync(id, Actor(http), reason, SourceIp(http), ct).ConfigureAwait(false);
        if (outcome == DeadLetterOutcome.Discarded)
        {
            metrics.DeadLetter("discarded");
        }

        return Result(http, id, outcome, DeadLetterOutcome.Discarded, DeadLetterOutcome.AlreadyDiscarded);
    }

    private static async Task<IResult> GetReconciliationAsync(HttpContext http, IOperationsQuery query, CancellationToken ct)
    {
        int? shareId = null;
        var raw = http.Request.Query["shareId"].ToString();
        if (raw.Length > 0)
        {
            if (!int.TryParse(raw, NumberStyles.None, CultureInfo.InvariantCulture, out var parsed) || parsed <= 0)
            {
                return Problem(http, StatusCodes.Status400BadRequest, "Ungültige shareId.");
            }

            shareId = parsed;
        }

        if (!TryPage(http, out var page, out var pageSize))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Ungültige Seitenangabe.");
        }

        NoStore(http);
        return Results.Ok(await query.GetReconciliationAsync(shareId, page, pageSize, ct).ConfigureAwait(false));
    }

    // Erfolgreiche (auch idempotent wiederholte) Ergebnisse → 200, unbekannt → 404, sonst 409 mit Ergebnis
    private static IResult Result(HttpContext http, long id, DeadLetterOutcome outcome, params DeadLetterOutcome[] ok)
    {
        NoStore(http);
        if (ok.Contains(outcome))
        {
            return Results.Ok(new DeadLetterActionDto(id, outcome.ToString()));
        }

        if (outcome == DeadLetterOutcome.NotFound)
        {
            return Results.NotFound();
        }

        return Results.Problem(new ProblemDetails
        {
            Status = StatusCodes.Status409Conflict,
            Title = Describe(outcome),
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier, ["outcome"] = outcome.ToString(), ["id"] = id },
        });
    }

    private static string Describe(DeadLetterOutcome outcome) => outcome switch
    {
        DeadLetterOutcome.AlreadyDiscarded => "Der Eintrag wurde bereits verworfen.",
        DeadLetterOutcome.AlreadyReplayed => "Der Eintrag wurde bereits erneut eingespielt.",
        DeadLetterOutcome.Unresolved => "Die Identität des Ereignisses ist nicht in DataSubjects vorhanden; der Eintrag bleibt offen.",
        DeadLetterOutcome.Conflict => "Der EventKey gehört im Ledger einem anderen Server; der Eintrag bleibt offen.",
        DeadLetterOutcome.Invalid => "Die Nutzlast ist unbrauchbar; der Eintrag bleibt offen.",
        _ => "Aktion nicht möglich.",
    };

    // Leer = Standard; sonst nur reine Ziffern im Bereich
    private static bool TryPage(HttpContext http, out int page, out int pageSize)
    {
        pageSize = 50;
        return TryInt(http.Request.Query["page"].ToString(), 1, 1_000_000, out page)
               && TryInt(http.Request.Query["pageSize"].ToString(), 50, MaxPageSize, out pageSize);
    }

    private static bool TryInt(string text, int fallback, int max, out int value)
    {
        value = fallback;
        return string.IsNullOrEmpty(text)
               || (int.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out value) && value >= 1 && value <= max);
    }

    private static string Actor(HttpContext http) => http.User.Identity?.Name is { Length: > 0 } name ? name : "unbekannt";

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
