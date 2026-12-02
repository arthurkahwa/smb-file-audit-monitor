using System.Diagnostics;
using System.Security.Claims;
using Microsoft.AspNetCore.Mvc;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.Shared.Settings;

namespace SmbFileAuditMonitor.WebApp.Settings;

/// <summary>Einstellung mit Standard- und wirksamem Wert.</summary>
public sealed record SettingDto(
    string Key, string Group, string Label, string Kind, decimal Min, decimal Max,
    string DefaultValue, string Value, bool IsOverridden, string? ChangedBy, DateTimeOffset? ChangedOn);

/// <summary>Gesamtsicht der Einstellungsseite.</summary>
public sealed record SettingsViewDto(string EnvironmentName, IReadOnlyList<EnvironmentSettingDto> Environment, IReadOnlyList<SettingDto> Settings);

/// <summary>Änderungsauftrag: Schlüssel → neuer Wert, <c>null</c> = zurück auf Standard.</summary>
public sealed record UpdateSettingsDto(Dictionary<string, string?>? Values);

/// <summary>Antwort auf eine Änderung: geänderte Schlüssel und neue Sicht.</summary>
public sealed record UpdateSettingsResultDto(IReadOnlyList<string> Changed, SettingsViewDto View);

/// <summary>REST-Endpunkte der Einstellungsseite: Lesen für Auditor/Admin, Ändern nur für Admin (Issue #31).</summary>
public static class SettingsEndpoints
{
    /// <summary>Registriert <c>/api/settings</c>.</summary>
    public static IEndpointRouteBuilder MapSettingsEndpoints(this IEndpointRouteBuilder app)
    {
        var group = app.MapGroup("/api/settings");
        group.MapGet(string.Empty, GetAsync).RequireAuthorization(AuthPolicies.Auditor);
        group.MapPut(string.Empty, UpdateAsync).RequireAuthorization(AuthPolicies.AdminOnly);
        return app;
    }

    /// <summary>Baut die Sicht aus Katalog, Konfiguration und gespeicherten Werten.</summary>
    public static async Task<SettingsViewDto> BuildViewAsync(
        ISettingsStore store, IConfiguration configuration, IHostEnvironment environment, CancellationToken ct)
    {
        ArgumentNullException.ThrowIfNull(store);
        ArgumentNullException.ThrowIfNull(environment);
        var stored = await store.GetAllAsync(ct).ConfigureAwait(false);
        var settings = SettingsCatalog.All.Select(d =>
        {
            var fallback = d.DefaultFrom(configuration);
            stored.TryGetValue(d.Key, out var row);
            return new SettingDto(d.Key, d.Group, d.Label, d.Kind.ToString(), d.Min, d.Max, fallback, row?.Value ?? fallback,
                row is not null, row?.ChangedBy, row is null ? null : new DateTimeOffset(DateTime.SpecifyKind(row.ChangedOn, DateTimeKind.Utc)));
        }).ToList();
        return new SettingsViewDto(environment.EnvironmentName, EnvironmentSettings.Read(configuration), settings);
    }

    private static async Task<IResult> GetAsync(
        HttpContext http, ISettingsStore store, IConfiguration configuration, IHostEnvironment environment, CancellationToken ct)
    {
        NoStore(http);
        return Results.Ok(await BuildViewAsync(store, configuration, environment, ct).ConfigureAwait(false));
    }

    private static async Task<IResult> UpdateAsync(
        UpdateSettingsDto? dto, HttpContext http, ISettingsStore store, StoredSettingsRefresher refresher, IConfiguration configuration,
        IHostEnvironment environment, CancellationToken ct)
    {
        if (dto?.Values is not { Count: > 0 } values)
        {
            return Problem(http, "Keine Änderung angegeben.", null);
        }

        // Alles oder nichts: ein einziger unbekannter oder ungültiger Schlüssel verwirft den gesamten Auftrag
        var normalized = new Dictionary<string, string?>(StringComparer.Ordinal);
        var errors = new Dictionary<string, string[]>(StringComparer.Ordinal);
        foreach (var (key, raw) in values)
        {
            if (!SettingsCatalog.TryGet(key, out var definition))
            {
                errors[Shorten(key)] = ["Nicht über die Oberfläche änderbar."];
            }
            else if (raw is null)
            {
                normalized[key] = null;
            }
            else if (definition.TryNormalize(raw, out var value, out var error))
            {
                normalized[key] = value;
            }
            else
            {
                errors[key] = [error];
            }
        }

        if (errors.Count > 0)
        {
            return Problem(http, "Ungültige Einstellungen.", errors);
        }

        var changes = await store.ApplyAsync(normalized, Actor(http.User), http.Connection.RemoteIpAddress?.ToString(), ct).ConfigureAwait(false);
        if (changes.Count > 0)
        {
            // Sofort wirksam in dieser Instanz; andere Instanzen und die Watcher übernehmen beim nächsten Abfragetakt
            await refresher.RefreshAsync(ct).ConfigureAwait(false);
        }

        NoStore(http);
        return Results.Ok(new UpdateSettingsResultDto(
            changes.Select(c => c.Key).ToList(), await BuildViewAsync(store, configuration, environment, ct).ConfigureAwait(false)));
    }

    // Unbekannte Schlüssel stammen vom Client: gekürzt zurückgeben, damit die Antwort nicht beliebig wächst
    private static string Shorten(string key) => key.Length <= SettingsCatalog.MaxKeyLength ? key : key[..SettingsCatalog.MaxKeyLength];

    private static string Actor(ClaimsPrincipal user) => user.FindFirstValue("sub") ?? user.Identity?.Name ?? "unbekannt";

    private static void NoStore(HttpContext http) => http.Response.Headers.CacheControl = "no-store";

    private static IResult Problem(HttpContext http, string title, Dictionary<string, string[]>? errors)
    {
        var problem = new ProblemDetails
        {
            Status = StatusCodes.Status400BadRequest,
            Title = title,
            Extensions = { ["traceId"] = Activity.Current?.Id ?? http.TraceIdentifier },
        };
        if (errors is not null)
        {
            problem.Extensions["errors"] = errors;
        }

        return Results.Problem(problem);
    }
}
