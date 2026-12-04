using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.RateLimiting;
using Microsoft.Extensions.Options;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.WebApp.Auth;

namespace SmbFileAuditMonitor.WebApp.Hosting;

/// <summary>Anmeldung für iPad/Mac (JWT nach LDAPS-Bind) und Gerüst-Endpunkte für die Rollenprüfung.</summary>
public static partial class AuthEndpoints
{
    /// <summary>Login-Anfrage.</summary>
    public sealed record LoginRequest(string? Username, string? Password);

    /// <summary>Antwort von Login und Refresh (Zeitstempel als <c>expiresOn</c>).</summary>
    public sealed record TokenResponse(string Token, DateTimeOffset ExpiresOn, string DisplayName);

    /// <summary>Registriert die Endpunkte.</summary>
    public static IEndpointRouteBuilder MapAuthEndpoints(this IEndpointRouteBuilder app)
    {
        var api = app.MapGroup("/api");
        api.MapPost("/auth/login", LoginAsync).AllowAnonymous().RequireRateLimiting(WebAppServiceExtensions.LoginPolicy);
        api.MapPost("/auth/refresh", RefreshAsync).RequireAuthorization();
        api.MapPost("/auth/logout", async (ClaimsPrincipal user, IJwtRevocationList revoked, CancellationToken ct) =>
        {
            if (user.FindFirstValue("jti") is { } jti && long.TryParse(user.FindFirstValue("exp"),
                    System.Globalization.NumberStyles.Integer, System.Globalization.CultureInfo.InvariantCulture, out var exp))
            {
                await revoked.RevokeAsync(jti, DateTimeOffset.FromUnixTimeSeconds(exp), ct).ConfigureAwait(false);
            }

            return Results.NoContent();
        }).RequireAuthorization();
        api.MapPost("/admin/auth/revoke/{userName}", async (string userName, IJwtRevocationList revoked, CancellationToken ct) =>
        {
            await revoked.RevokeUserAsync(userName, ct).ConfigureAwait(false);
            return Results.NoContent();
        }).RequireAuthorization(AuthPolicies.AdminOnly);
        api.MapGet("/me",(ClaimsPrincipal user) => Results.Ok(new
        {
            name = user.FindFirstValue("name") ?? user.FindFirstValue("sub") ?? user.Identity?.Name,
            roles = user.Claims.Where(c => c.Type is ClaimTypes.Role or "role").Select(c => c.Value).Distinct().Order().ToArray(),
        })).RequireAuthorization();
        api.MapGet("/admin/ping", () => Results.Ok(new { ok = true })).RequireAuthorization(AuthPolicies.AdminOnly);
        api.MapGet("/audit/ping", () => Results.Ok(new { ok = true })).RequireAuthorization(AuthPolicies.Auditor);
        return app;
    }

    private static async Task<IResult> LoginAsync(
        [FromBody] LoginRequest request,
        HttpContext http,
        ILdapAuthenticator ldap,
        ITokenService tokens,
        LoginThrottle throttle,
        IOptions<AuthOptions> options,
        IAppAuditLog audit,
        ILogger<LoginRequest> log,
        CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(request.Username) || string.IsNullOrEmpty(request.Password))
        {
            return Problem(http, StatusCodes.Status400BadRequest, "Benutzername und Passwort sind erforderlich.");
        }

        // Versuch atomar vor dem LDAP-Aufruf reservieren; nur Erfolg gibt ihn zurück.
        if (!throttle.TryReserve(request.Username))
        {
            return Problem(http, StatusCodes.Status429TooManyRequests, "Zu viele Fehlversuche. Bitte später erneut versuchen.");
        }

        var user = await ldap.AuthenticateAsync(request.Username, request.Password, ct).ConfigureAwait(false);
        if (user is null)
        {
            LogLoginFailed(log);
            await AuditLoginAsync(audit, http, "Failure", "Ungültige Zugangsdaten", log, ct).ConfigureAwait(false);
            return Problem(http, StatusCodes.Status401Unauthorized, "Anmeldung fehlgeschlagen.");
        }

        var roles = MapRoles(user.Roles);
        if (roles.Count == 0)
        {
            LogLoginDenied(log);
            await AuditLoginAsync(audit, http, "Denied", "Keine berechtigte Gruppe", log, ct).ConfigureAwait(false);
            return Problem(http, StatusCodes.Status403Forbidden, "Keine Berechtigung.");
        }

        throttle.Reset(request.Username);
        var issued = tokens.Issue(user.UserName, user.DisplayName, roles);
        return Results.Ok(new TokenResponse(issued.Token, issued.ExpiresOn, user.DisplayName));
    }

    private static async Task<IResult> RefreshAsync(
        ClaimsPrincipal principal,
        HttpContext http,
        ILdapAuthenticator ldap,
        ITokenService tokens,
        TimeProvider time,
        CancellationToken ct)
    {
        var userName = principal.FindFirstValue("sub");
        if (userName is null)
        {
            return Problem(http, StatusCodes.Status401Unauthorized, "Token nicht erneuerbar.");
        }

        if (!long.TryParse(principal.FindFirstValue(JwtTokenService.AuthTimeClaim), System.Globalization.NumberStyles.Integer,
                System.Globalization.CultureInfo.InvariantCulture, out var authSeconds))
        {
            return Problem(http, StatusCodes.Status401Unauthorized, "Token nicht erneuerbar.");
        }

        var authTime = DateTimeOffset.FromUnixTimeSeconds(authSeconds);
        if (time.GetUtcNow() >= tokens.SessionEnd(authTime))
        {
            return Problem(http, StatusCodes.Status401Unauthorized, "Sitzung abgelaufen. Bitte erneut anmelden.");
        }

        var user = await ldap.LookupAsync(userName, ct).ConfigureAwait(false);
        var roles = user is null ? [] : MapRoles(user.Roles);
        if (user is null || roles.Count == 0)
        {
            return Problem(http, StatusCodes.Status401Unauthorized, "Berechtigung entzogen.");
        }

        var issued = tokens.Issue(user.UserName, user.DisplayName, roles, authTime);
        return Results.Ok(new TokenResponse(issued.Token, issued.ExpiresOn, user.DisplayName));
    }

    // Best effort: ein ausgefallenes Audit-Log darf die Abweisung nicht in einen 500 verwandeln. Der Anmeldename ist
    // ungeprüfte Eingabe (kann ein Passwort sein) und bleibt samt jeder Ableitung (auch Hash) aus dem Eintrag (DSGVO);
    // korreliert wird nur über Quell-IP und Zeit.
    private static async Task AuditLoginAsync(
        IAppAuditLog audit, HttpContext http, string result, string detail, ILogger log, CancellationToken ct)
    {
        try
        {
            await audit.WriteAsync(
                new AppAuditEntry("anonym", "LoginFailed", "Login", "-", detail, result, http.Connection.RemoteIpAddress?.ToString()),
                ct).ConfigureAwait(false);
        }
#pragma warning disable CA1031 // Audit ist hier best effort
        catch (Exception)
#pragma warning restore CA1031
        {
            LogLoginAuditFailed(log);
        }
    }

    [LoggerMessage(Level = LogLevel.Error, Message = "AppAuditLog-Eintrag zum Anmeldeversuch konnte nicht geschrieben werden.")]
    private static partial void LogLoginAuditFailed(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Anmeldung fehlgeschlagen (ungültige Zugangsdaten).")]
    private static partial void LogLoginFailed(ILogger logger);

    [LoggerMessage(Level = LogLevel.Warning, Message = "Anmeldung abgelehnt (keine berechtigte Gruppe).")]
    private static partial void LogLoginDenied(ILogger logger);

    private static List<string> MapRoles(IReadOnlyList<string> roles) =>
        roles.Where(r => r is AuthRoles.Admin or AuthRoles.Auditor).Distinct().ToList();

    private static IResult Problem(HttpContext http, int status, string title) =>
        Results.Problem(new ProblemDetails
        {
            Status = status,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        });
}
