using System.Net;
using System.Net.Http.Json;
using System.Text.Json;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

/// <summary>Login per fake-LDAP, JWT-Validierung, Rollen und Policies (Issue #21).</summary>
public sealed class AuthEndpointTests
{
    private static FakeLdapAuthenticator Directory() => new FakeLdapAuthenticator()
        .AddUser("anna", "pw-anna", "Anna Admin", "FileAuditAdmins")
        .AddUser("olaf", "pw-olaf", "Olaf Auditor", "SecurityAuditors")
        .AddUser("nina", "pw-nina", "Nina Nobody", "Domain Users");

    private static Task<HttpResponseMessage> Post(HttpClient c, string path, object body) =>
        c.PostAsJsonAsync(new Uri(path, UriKind.Relative), body);

    [Fact]
    public async Task Login_Erfolg_liefert_Token_ExpiresOn_und_DisplayName()
    {
        await using var app = TestApp.Create(Directory());
        using var client = app.CreateClient();

        using var response = await Post(client, "/api/auth/login", new { username = "anna", password = "pw-anna" });

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<TestApp.LoginBody>();
        Assert.False(string.IsNullOrWhiteSpace(body!.Token));
        Assert.Equal("Anna Admin", body.DisplayName);
        Assert.True(body.ExpiresOn > DateTimeOffset.UtcNow.AddHours(7));
        Assert.True(body.ExpiresOn <= DateTimeOffset.UtcNow.AddHours(8).AddMinutes(1));
    }

    [Fact]
    public async Task Login_falsches_Passwort_401_ProblemDetails()
    {
        await using var app = TestApp.Create(Directory());
        using var client = app.CreateClient();

        using var response = await Post(client, "/api/auth/login", new { username = "anna", password = "falsch" });

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Theory]
    [InlineData("", "x")]
    [InlineData("anna", "")]
    public async Task Login_ohne_Felder_400(string user, string password)
    {
        await using var app = TestApp.Create(Directory());
        using var client = app.CreateClient();

        using var response = await Post(client, "/api/auth/login", new { username = user, password });

        Assert.Equal(HttpStatusCode.BadRequest, response.StatusCode);
        Assert.Equal("application/problem+json", response.Content.Headers.ContentType?.MediaType);
    }

    [Fact]
    public async Task Login_ohne_zugeordnete_Gruppe_403()
    {
        await using var app = TestApp.Create(Directory());
        using var client = app.CreateClient();

        using var response = await Post(client, "/api/auth/login", new { username = "nina", password = "pw-nina" });

        Assert.Equal(HttpStatusCode.Forbidden, response.StatusCode);
    }

    [Fact]
    public async Task Ohne_Token_401()
    {
        await using var app = TestApp.Create(Directory());
        using var client = app.CreateClient();

        using var response = await client.GetAsync(new Uri("/api/me", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Admin_darf_Admin_und_Auditor_Endpunkte()
    {
        await using var app = TestApp.Create(Directory());
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        using var client = app.WithBearer(token);

        using var admin = await client.GetAsync(new Uri("/api/admin/ping", UriKind.Relative));
        using var audit = await client.GetAsync(new Uri("/api/audit/ping", UriKind.Relative));
        using var me = await client.GetAsync(new Uri("/api/me", UriKind.Relative));

        Assert.Equal(HttpStatusCode.OK, admin.StatusCode);
        Assert.Equal(HttpStatusCode.OK, audit.StatusCode);
        using var json = JsonDocument.Parse(await me.Content.ReadAsStringAsync());
        Assert.Contains(json.RootElement.GetProperty("roles").EnumerateArray(), r => r.GetString() == "FileAuditAdmins");
    }

    [Fact]
    public async Task Auditor_darf_nicht_Admin_aber_Auditor_Endpunkt()
    {
        await using var app = TestApp.Create(Directory());
        var token = await TestApp.LoginAsync(app.CreateClient(), "olaf", "pw-olaf");
        using var client = app.WithBearer(token);

        using var admin = await client.GetAsync(new Uri("/api/admin/ping", UriKind.Relative));
        using var audit = await client.GetAsync(new Uri("/api/audit/ping", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Forbidden, admin.StatusCode);
        Assert.Equal("application/problem+json", admin.Content.Headers.ContentType?.MediaType);
        Assert.Equal(HttpStatusCode.OK, audit.StatusCode);
    }

    [Fact]
    public async Task Token_mit_falschem_Schluessel_401()
    {
        var other = new Microsoft.IdentityModel.Tokens.SymmetricSecurityKey(
            System.Text.Encoding.UTF8.GetBytes("ein-ganz-anderer-schluessel-0123456789abcdef"));
        var forged = new Microsoft.IdentityModel.JsonWebTokens.JsonWebTokenHandler().CreateToken(
            new Microsoft.IdentityModel.Tokens.SecurityTokenDescriptor
            {
                Subject = new System.Security.Claims.ClaimsIdentity([new System.Security.Claims.Claim("role", "FileAuditAdmins")]),
                SigningCredentials = new Microsoft.IdentityModel.Tokens.SigningCredentials(other, "HS256"),
            });
        await using var app = TestApp.Create(Directory());
        using var client = app.WithBearer(forged);

        using var response = await client.GetAsync(new Uri("/api/admin/ping", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Abgelaufenes_Token_401()
    {
        var time = new MutableTimeProvider(DateTimeOffset.UtcNow.AddHours(-9));
        await using var app = TestApp.Create(Directory(), time: time);
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        using var client = app.WithBearer(token);

        using var response = await client.GetAsync(new Uri("/api/me", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Refresh_liefert_neues_Token()
    {
        await using var app = TestApp.Create(Directory());
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        using var client = app.WithBearer(token);

        using var response = await client.PostAsync(new Uri("/api/auth/refresh", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.OK, response.StatusCode);
        var body = await response.Content.ReadFromJsonAsync<TestApp.LoginBody>();
        Assert.False(string.IsNullOrWhiteSpace(body!.Token));
    }

    [Fact]
    public async Task Refresh_scheitert_nach_Gruppenentzug()
    {
        var ldap = Directory();
        await using var app = TestApp.Create(ldap);
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        ldap.SetGroups("anna", "Domain Users");
        using var client = app.WithBearer(token);

        using var response = await client.PostAsync(new Uri("/api/auth/refresh", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.Unauthorized, response.StatusCode);
    }

    [Fact]
    public async Task Parallele_Fehlversuche_ueberschreiten_das_LDAP_Limit_nicht()
    {
        var ldap = Directory();
        ldap.Delay = TimeSpan.FromMilliseconds(50);
        await using var app = TestApp.Create(ldap, new()
        {
            ["Auth:Throttle:MaxFailures"] = "3",
            ["RateLimiting:Login:PermitLimit"] = "1000",
            ["RateLimiting:Api:PermitLimit"] = "1000",
        });
        using var client = app.CreateClient();

        var responses = await Task.WhenAll(Enumerable.Range(0, 20).Select(_ =>
            Post(client, "/api/auth/login", new { username = "anna", password = "falsch" })));

        Assert.True(ldap.AuthenticateCalls <= 3, $"LDAP-Aufrufe: {ldap.AuthenticateCalls}");
        Assert.Contains(responses, r => r.StatusCode == HttpStatusCode.TooManyRequests);
        foreach (var r in responses)
        {
            r.Dispose();
        }
    }

    [Fact]
    public async Task Login_Ablauf_ist_durch_maximale_Sitzungsdauer_begrenzt()
    {
        await using var app = TestApp.Create(Directory(), new()
        {
            ["Auth:Jwt:MaxSessionHours"] = "1",
            ["Auth:Jwt:LifetimeMinutes"] = "600",
        });
        using var client = app.CreateClient();

        using var response = await Post(client, "/api/auth/login", new { username = "anna", password = "pw-anna" });

        var body = await response.Content.ReadFromJsonAsync<TestApp.LoginBody>();
        Assert.True(body!.ExpiresOn <= DateTimeOffset.UtcNow.AddHours(1).AddMinutes(1));
    }

    [Fact]
    public async Task Refresh_verlaengert_nicht_ueber_die_maximale_Sitzungsdauer()
    {
        var time = new MutableTimeProvider(DateTimeOffset.UtcNow);
        await using var app = TestApp.Create(Directory(), new()
        {
            ["Auth:Jwt:MaxSessionHours"] = "1",
            ["Auth:Jwt:LifetimeMinutes"] = "600",
        }, time: time);
        var token = await TestApp.LoginAsync(app.CreateClient(), "anna", "pw-anna");
        using var client = app.WithBearer(token);

        time.Now = time.Now.AddMinutes(30);
        using var ok = await client.PostAsync(new Uri("/api/auth/refresh", UriKind.Relative), null);
        var refreshed = await ok.Content.ReadFromJsonAsync<TestApp.LoginBody>();
        time.Now = DateTimeOffset.UtcNow.AddHours(2);
        using var tooLate = await client.PostAsync(new Uri("/api/auth/refresh", UriKind.Relative), null);

        Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        Assert.True(refreshed!.ExpiresOn <= DateTimeOffset.UtcNow.AddHours(1).AddMinutes(1));
        Assert.Equal(HttpStatusCode.Unauthorized, tooLate.StatusCode);
    }

    [Fact]
    public async Task Konto_wird_nach_zu_vielen_Fehlversuchen_gedrosselt_ohne_LDAP_Aufruf()
    {
        var ldap = Directory();
        await using var app = TestApp.Create(ldap, new()
        {
            ["Auth:Throttle:MaxFailures"] = "3",
            ["RateLimiting:Login:PermitLimit"] = "100",
        });
        using var client = app.CreateClient();
        for (var i = 0; i < 3; i++)
        {
            using var bad = await Post(client, "/api/auth/login", new { username = "anna", password = "falsch" });
            Assert.Equal(HttpStatusCode.Unauthorized, bad.StatusCode);
        }

        var callsBefore = ldap.AuthenticateCalls;
        using var blocked = await Post(client, "/api/auth/login", new { username = "anna", password = "pw-anna" });

        Assert.Equal(HttpStatusCode.TooManyRequests, blocked.StatusCode);
        Assert.Equal(callsBefore, ldap.AuthenticateCalls);
    }
}
