using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Hosting.Server;
using Microsoft.AspNetCore.Hosting.Server.Features;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Playwright;
using SmbFileAuditMonitor.IntegrationTests;
using SmbFileAuditMonitor.WebApp.Auth;
using Testcontainers.MsSql;

namespace SmbFileAuditMonitor.E2ETests.Infrastructure;

/// <summary>Rolle eines Testbenutzers.</summary>
public enum TestRole
{
    /// <summary>Mitglied von FileAuditAdmins.</summary>
    Admin,

    /// <summary>Mitglied von SecurityAuditors.</summary>
    Auditor,
}

/// <summary>
/// Zielinstanz der E2E-Suite. Lokal (Standard, CI): SQL Server 2022 per Testcontainers (Docker auf util02), Schema aus
/// <c>init-database.sql</c>, <see cref="SeedData"/>, WebApp in-process auf Kestrel (echter HTTP-Port, Production-Umgebung)
/// mit Fake-LDAP; der Browser meldet sich per Bearer-Token an, weil Negotiate ohne Domäne nicht verfügbar ist.
/// Fern (<c>E2E_BASE_URL</c>): bereitgestellte Instanz, Anmeldung per Windows-Authentifizierung oder JWT.
/// </summary>
public sealed class ConsoleTarget : IAsyncLifetime
{
    internal const string LocalPassword = "e2e-passwort";
    private const string SigningKey = "e2e-signing-key-e2e-signing-key-0123456789abcdef";

    private MsSqlContainer? _sql;
    private WebApplicationFactory<Program>? _app;
    private readonly Dictionary<TestRole, string> _tokens = [];

    /// <summary>Basis-URL mit abschließendem Schrägstrich.</summary>
    public Uri BaseUrl { get; private set; } = new("http://127.0.0.1/");

    /// <summary>Fernmodus gegen eine bereitgestellte Instanz.</summary>
    public bool IsRemote { get; private set; }

    /// <summary>Testdaten (nur lokal).</summary>
    internal SeedData? Seed { get; private set; }

    /// <summary>Verbindung zur Ledger-Datenbank (nur lokal).</summary>
    public string? SqlConnectionString { get; private set; }

    /// <summary>Playwright-Instanz.</summary>
    public IPlaywright Playwright { get; private set; } = null!;

    /// <summary>Gemeinsamer Chromium-Browser.</summary>
    public IBrowser Browser { get; private set; } = null!;

    /// <inheritdoc />
    public async Task InitializeAsync()
    {
        InstallBrowser();
        var remote = E2ESettings.BaseUrl;
        if (remote is not null)
        {
            IsRemote = true;
            BaseUrl = remote;
        }
        else
        {
            await StartLocalAsync();
        }

        Playwright = await Microsoft.Playwright.Playwright.CreateAsync();
        Browser = await Playwright.Chromium.LaunchAsync(new BrowserTypeLaunchOptions
        {
            // NTLM/Negotiate gegen die Lab-Instanz ohne Rückfrage erlauben
            Args = IsRemote ? RemoteBrowserArgs() : [],
        });
    }

    /// <inheritdoc />
    public async Task DisposeAsync()
    {
        if (Browser is not null)
        {
            await Browser.DisposeAsync();
        }

        Playwright?.Dispose();
        if (_app is not null)
        {
            await _app.DisposeAsync();
        }

        if (_sql is not null)
        {
            await _sql.DisposeAsync();
        }
    }

    /// <summary>Neuer, angemeldeter Browser-Kontext (deutsches Gebietsschema, Berlin).</summary>
    public async Task<IBrowserContext> NewContextAsync(TestRole role = TestRole.Admin, bool authenticated = true)
    {
        var options = new BrowserNewContextOptions
        {
            BaseURL = BaseUrl.ToString(),
            Locale = "de-DE",
            TimezoneId = "Europe/Berlin",
            IgnoreHTTPSErrors = E2ESettings.IgnoreHttpsErrors,
            ViewportSize = new ViewportSize { Width = 1440, Height = 900 },
        };
        string? bearer = null;
        if (authenticated)
        {
            if (IsRemote && E2ESettings.RemoteAuth == "windows")
            {
                options.HttpCredentials = new HttpCredentials
                {
                    Username = Required(E2ESettings.User, "E2E_USER"),
                    Password = Required(E2ESettings.Password, "E2E_PASSWORD"),
                    Origin = BaseUrl.GetLeftPart(UriPartial.Authority), // nur an die Konsole, nie an CDNs
                };
            }
            else
            {
                bearer = "Bearer " + await TokenAsync(role);
            }
        }

        var context = await Browser.NewContextAsync(options);
        context.SetDefaultTimeout(15_000);
        if (bearer is not null)
        {
            // Token nur an die eigene Herkunft (wie ambiente Negotiate-Anmeldung); an CDNs würde der Header die
            // CORS-Vorabprüfung der Skripte scheitern lassen. WebSockets laufen nicht über Routen: SignalR fällt dann
            // auf Server-Sent Events bzw. Long Polling zurück, die die Route mit Token erreicht.
            var origin = BaseUrl.GetLeftPart(UriPartial.Authority);
            await context.RouteAsync(u => u.StartsWith(origin, StringComparison.OrdinalIgnoreCase), async route =>
            {
                var headers = new Dictionary<string, string>(route.Request.Headers) { ["authorization"] = bearer };
                await route.ContinueAsync(new RouteContinueOptions { Headers = headers });
            });
        }

        return context;
    }

    private string[] RemoteBrowserArgs()
    {
        var args = new List<string> { $"--auth-server-allowlist={BaseUrl.Host}" };
        var map = SmbFileAuditMonitor.LoadTests.Api.HostMap.Parse(E2ESettings.HostMap);
        if (map.Entries.Count > 0)
        {
            args.Add("--host-resolver-rules=" + string.Join(",", map.Entries.Select(e => $"MAP {e.Key} {e.Value}")));
        }

        return [.. args];
    }

    /// <summary>JWT über <c>/api/auth/login</c> (lokal: Fake-LDAP; fern: echte Zugangsdaten aus der Umgebung).</summary>
    public async Task<string> TokenAsync(TestRole role = TestRole.Admin)
    {
        if (_tokens.TryGetValue(role, out var cached))
        {
            return cached;
        }

        var (user, password) = IsRemote
            ? (Required(E2ESettings.User, "E2E_USER"), Required(E2ESettings.Password, "E2E_PASSWORD"))
            : (role == TestRole.Admin ? "e2e.admin" : "e2e.auditor", LocalPassword);
        using var http = CreateHttpClient();
        using var response = await http.PostAsJsonAsync(new Uri("api/auth/login", UriKind.Relative), new { username = user, password });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<LoginBody>();
        return _tokens[role] = body!.Token;
    }

    /// <summary>HTTP-Client auf die Zielinstanz (ohne Anmeldung).</summary>
    public HttpClient CreateHttpClient()
    {
        var handler = SmbFileAuditMonitor.LoadTests.Api.HostMap.Parse(E2ESettings.HostMap).CreateHandler(E2ESettings.IgnoreHttpsErrors);
        return new HttpClient(handler) { BaseAddress = BaseUrl, Timeout = TimeSpan.FromSeconds(30) };
    }

    private async Task StartLocalAsync()
    {
        _sql = SqlTestContainer.Create();
        await _sql.StartAsync();
        var master = SqlTestContainer.Master(_sql);
        await SqlScript.RunAsync(master.ConnectionString, "init-database.sql");
        master.InitialCatalog = "FileAuditDb";
        SqlConnectionString = master.ConnectionString;
        Seed = new SeedData(SqlConnectionString);
        await Seed.ApplyAsync();

        var ldap = new E2ELdap()
            .Add("e2e.admin", "E2E Admin", AuthRoles.Admin)
            .Add("e2e.auditor", "E2E Auditor", AuthRoles.Auditor)
            .Add("e2e.niemand", "E2E Niemand", "Domain Users");

        var factory = new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            builder.UseEnvironment("Production");
            builder.UseSetting("ConnectionStrings:FileAudit", SqlConnectionString);
            builder.UseSetting("Auth:Negotiate:Enabled", "false");
            builder.UseSetting("Secrets:JwtSigningKey", SigningKey);
            // Lokale Last misst die Anwendung, nicht das Rate-Limit je Client-IP (dieses prüft der Lab-Lauf, siehe testing-guide.md)
            builder.UseSetting("RateLimiting:Api:PermitLimit", "1000000");
            builder.UseSetting("RateLimiting:Login:PermitLimit", "1000");
            builder.UseSetting("Logging:LogLevel:Default", "Warning");
            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<ILdapAuthenticator>();
                services.AddSingleton<ILdapAuthenticator>(ldap);
                services.RemoveAll<IRoleGroupDirectory>();
                services.AddSingleton<IRoleGroupDirectory>(new E2EGroups());
            });
        });
        factory.UseKestrel(o => o.Listen(System.Net.IPAddress.Loopback, 0)); // freier Port, nur Loopback
        factory.StartServer();
        _app = factory;

        var address = factory.Services.GetRequiredService<IServer>().Features.Get<IServerAddressesFeature>()!.Addresses.First();
        BaseUrl = new Uri(address.Replace("[::]", "127.0.0.1", StringComparison.Ordinal).Replace("localhost", "127.0.0.1", StringComparison.Ordinal).TrimEnd('/') + "/");
    }

    private static void InstallBrowser()
    {
        string[] args = E2ESettings.InstallDeps ? ["install", "--with-deps", "chromium"] : ["install", "chromium"];
        var exit = Microsoft.Playwright.Program.Main(args);
        if (exit != 0)
        {
            throw new InvalidOperationException($"Playwright-Browserinstallation fehlgeschlagen (Exitcode {exit}).");
        }
    }

    private static string Required(string? value, string name) =>
        string.IsNullOrEmpty(value) ? throw new InvalidOperationException($"Umgebungsvariable {name} fehlt.") : value;

    private sealed record LoginBody(string Token);
}

/// <summary>Gemeinsame Zielinstanz für alle Browser- und Lasttests.</summary>
[CollectionDefinition(Name)]
public sealed class ConsoleCollection : ICollectionFixture<ConsoleTarget>
{
    public const string Name = "Konsole";
}

/// <summary>Fake-LDAP: feste Benutzer mit gemeinsamem Passwort, Gruppen = Rollen.</summary>
internal sealed class E2ELdap : ILdapAuthenticator
{
    private readonly Dictionary<string, LdapUser> _users = new(StringComparer.OrdinalIgnoreCase);

    public E2ELdap Add(string userName, string displayName, string group)
    {
        _users[userName] = new LdapUser(userName, displayName, [group]);
        return this;
    }

    public Task<LdapUser?> AuthenticateAsync(string userName, string password, CancellationToken cancellationToken) =>
        Task.FromResult(password == ConsoleTarget.LocalPassword && _users.TryGetValue(userName, out var u) ? u : null);

    public Task<LdapUser?> LookupAsync(string userName, CancellationToken cancellationToken) =>
        Task.FromResult(_users.GetValueOrDefault(userName));
}

/// <summary>Keine AD-Gruppenauflösung (Rollen kommen direkt aus dem Fake-LDAP).</summary>
internal sealed class E2EGroups : IRoleGroupDirectory
{
    public Task<ResolvedGroups> ResolveAsync(CancellationToken cancellationToken) => Task.FromResult(new ResolvedGroups(null, null));
}
