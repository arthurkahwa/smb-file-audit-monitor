using System.Diagnostics;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.Shared.Ledger;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Events;

namespace SmbFileAuditMonitor.WebApp.Ledger;

/// <summary>REST-Endpunkte der Ledger-Verifikation und der Dead-Letter-Übersicht (Spec Component 5).</summary>
public static class LedgerEndpoints
{
    private const int MaxPageSize = 100;

    /// <summary>Registriert <c>/api/ledger/*</c> und <c>/api/deadletters</c>.</summary>
    public static IEndpointRouteBuilder MapLedgerEndpoints(this IEndpointRouteBuilder app)
    {
        var ledger = app.MapGroup("/api/ledger");
        ledger.MapGet("/status", GetStatusAsync).RequireAuthorization(AuthPolicies.Auditor);
        ledger.MapGet("/history", GetHistoryAsync).RequireAuthorization(AuthPolicies.Auditor);
        ledger.MapPost("/verify", VerifyAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        app.MapGet("/api/deadletters", GetDeadLettersAsync).RequireAuthorization(AuthPolicies.Auditor);
        return app;
    }

    private static async Task<IResult> GetStatusAsync(
        HttpContext http, ILedgerVerificationStore store, LedgerState state, CancellationToken ct)
    {
        NoStore(http);
        var latest = await store.GetLatestAsync(ct).ConfigureAwait(false);
        return Results.Ok(new LedgerStatusDto(
            latest is null ? "Unknown" : latest.Succeeded ? "Passed" : "TamperDetected",
            latest?.VerifiedOn,
            latest?.DigestSource,
            latest is { Succeeded: false } ? latest.FailureDetail : null,
            state.NextVerificationOn,
            state.Enabled));
    }

    private static async Task<IResult> GetHistoryAsync(HttpContext http, ILedgerVerificationStore store, CancellationToken ct)
    {
        if (!TryInt(http.Request.Query["page"].ToString(), 1, 1, 1_000_000, out var page)
            || !TryInt(http.Request.Query["pageSize"].ToString(), 20, 1, MaxPageSize, out var pageSize))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Ungültige Seitenangabe.");
        }

        NoStore(http);
        var result = await store.GetHistoryAsync(page, pageSize, ct).ConfigureAwait(false);
        return Results.Ok(new LedgerHistoryDto(result.Items.Select(LedgerMapping.ToDto).ToList(), result.Page, result.PageSize, result.Total));
    }

    private static async Task<IResult> VerifyAsync(
        HttpContext http, ILedgerVerifyTrigger trigger, LedgerState state, IConfiguration configuration, IAppAuditLog audit, CancellationToken ct)
    {
        // Ein Browser sendet Negotiate-Zugangsdaten ambient mit: fremde Origins dürfen keine Prüfung anstoßen (CSRF)
        if (!HubOriginGuard.IsAllowed(http.Request, HubOriginGuard.LoadAllowed(configuration)))
        {
            return Problem(http, StatusCodes.Status403Forbidden, "Anfrage nicht erlaubt.");
        }

        if (!state.Enabled)
        {
            return Problem(http, StatusCodes.Status503ServiceUnavailable, "Die Ledger-Verifikation ist nicht konfiguriert.");
        }

        // Erst protokollieren, dann auslösen: eine manuelle Prüfung ohne Spur gibt es nicht
        await audit.WriteAsync(
            new AppAuditEntry(http.User.Identity?.Name is { Length: > 0 } name ? name : "unbekannt", "LedgerVerifyTriggered", "Ledger", "-",
                null, "Success", http.Connection.RemoteIpAddress?.ToString()),
            ct).ConfigureAwait(false);
        trigger.TryTrigger();
        return Results.Accepted();
    }

    private static async Task<IResult> GetDeadLettersAsync(HttpContext http, IDeadLetterOverviewQuery query, CancellationToken ct)
    {
        NoStore(http);
        return Results.Ok(await query.GetAsync(ct).ConfigureAwait(false));
    }

    // Leer = Standard; sonst nur reine Ziffern im Bereich
    private static bool TryInt(string text, int fallback, int min, int max, out int value)
    {
        value = fallback;
        if (string.IsNullOrEmpty(text))
        {
            return true;
        }

        return int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out value)
            && value >= min && value <= max;
    }

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";

    private static IResult Problem(HttpContext http, int status, string title) =>
        Results.Problem(new ProblemDetails
        {
            Status = status,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        });
}
