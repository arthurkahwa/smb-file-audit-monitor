// WebApp-Gerüst (Issue #14 Shell, Issue #21 Auth): Negotiate (Browser), JWT nach LDAPS-Login (iPad/Mac),
// Rollen aus AD-Gruppen, Rate-Limiting, ProblemDetails (RFC 7807) und Health-Endpunkte.
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Events;
using SmbFileAuditMonitor.WebApp.Hosting;
using SmbFileAuditMonitor.WebApp.Ledger;
using SmbFileAuditMonitor.WebApp.Ml;
using SmbFileAuditMonitor.WebApp.Operations;
using SmbFileAuditMonitor.WebApp.Privacy;
using SmbFileAuditMonitor.WebApp.Security;
using SmbFileAuditMonitor.WebApp.Servers;
using SmbFileAuditMonitor.WebApp.Settings;

var builder = WebApplication.CreateBuilder(args);
var negotiateEnabled = builder.Configuration.GetValue("Auth:Negotiate:Enabled", true);

builder.Services.AddRazorPages(o =>
{
    // Ohne Negotiate gibt es keine Browser-Anmeldung; dann bleiben die Seiten offen (nur LocalDev).
    if (negotiateEnabled)
    {
        o.Conventions.AuthorizeFolder("/", AuthPolicies.Auditor);
        o.Conventions.AllowAnonymousToPage("/Error");
    }
});
builder.Services.AddWebAppSecurity(builder.Configuration, negotiateEnabled);
builder.Services.AddWebAppProblemDetailsAndRateLimiting(builder.Configuration);
builder.Services.AddWebAppHealth(builder.Configuration);
// Zuerst: der Leser der gespeicherten Einstellungen (#43) lädt beim Start, bevor die übrigen Hintergrunddienste anlaufen
builder.Services.AddSettings(builder.Configuration);
builder.Services.AddEventLog(builder.Configuration);
builder.Services.AddPrivacy(builder.Configuration);
builder.Services.AddLedgerVerification(builder.Configuration);
builder.Services.AddServerOverview(builder.Configuration);
builder.Services.AddOperations(builder.Configuration);
builder.Services.AddWebAppTelemetry(builder.Configuration);
builder.Services.AddMlDashboard(builder.Configuration);
builder.Services.AddDerivedHostFiltering(builder.Configuration);
// Zuletzt: umhüllt alle bis hierher registrierten Log-Provider mit der Identitäts-Schwärzung
builder.Services.AddIdentityRedactingLogging();

var app = builder.Build();

// API-Fehler als ProblemDetails, Seitenfehler auf die Fehlerseite; keine Ausnahmedetails nach außen.
app.UseWhen(c => c.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase), b => b.UseExceptionHandler());
app.UseWhen(c => !c.Request.Path.StartsWithSegments("/api", StringComparison.OrdinalIgnoreCase), b => b.UseExceptionHandler("/Error"));
if (!app.Environment.IsDevelopment())
{
    app.UseHsts();
}

app.UseSecurityHeaders();
app.UseApiCsrfGuard(app.Configuration);
app.UseHttpsRedirection();
app.UseStaticFiles();
app.UseStatusCodePages();
app.UseRouting();
app.UseRateLimiter();
app.UseAuthentication();
app.UseAuthorization();
app.MapWebAppHealth();
app.MapAuthEndpoints();
app.MapEventLog();
app.MapPrivacyEndpoints();
app.MapLedgerEndpoints();
app.MapServersEndpoints();
app.MapSettingsEndpoints();
app.MapMlDashboardEndpoints();
app.MapOperationsEndpoints();
app.MapWebAppTelemetry();
app.MapRazorPages();

await app.RunAsync().ConfigureAwait(false);

/// <summary>Einstiegspunkt; partiell, damit WebApplicationFactory in den Tests darauf zugreifen kann.</summary>
public partial class Program;
