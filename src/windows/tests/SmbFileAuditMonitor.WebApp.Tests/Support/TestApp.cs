using System.Net.Http.Headers;
using System.Net.Http.Json;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using SmbFileAuditMonitor.Shared.Privacy;
using SmbFileAuditMonitor.Shared.Secrets;
using SmbFileAuditMonitor.WebApp.Tests.Privacy;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Health;

namespace SmbFileAuditMonitor.WebApp.Tests.Support;

/// <summary>Baut eine Testinstanz der WebApp mit Fakes für LDAP, Secrets und SQL.</summary>
internal static class TestApp
{
    public const string SigningKey = "test-signing-key-test-signing-key-0123456789";

    public static WebApplicationFactory<Program> Create(
        FakeLdapAuthenticator? ldap = null,
        Dictionary<string, string?>? settings = null,
        FakeSqlProbe? probe = null,
        ISecretStore? secrets = null,
        TimeProvider? time = null)
    {
        var store = secrets ?? new InMemorySecretStore();
        if (secrets is null)
        {
            store.Set("JwtSigningKey", System.Text.Encoding.UTF8.GetBytes(SigningKey));
        }

        return new WebApplicationFactory<Program>().WithWebHostBuilder(builder =>
        {
            foreach (var (key, value) in settings ?? [])
            {
                builder.UseSetting(key, value);
            }

            builder.ConfigureTestServices(services =>
            {
                services.RemoveAll<ILdapAuthenticator>();
                services.AddSingleton<ILdapAuthenticator>(ldap ?? new FakeLdapAuthenticator());
                services.RemoveAll<IRoleGroupDirectory>();
                services.AddSingleton<IRoleGroupDirectory>(new FixedGroupDirectory(new ResolvedGroups(null, null)));
                services.RemoveAll<ISecretStore>();
                services.AddSingleton(store);
                // Kein SQL im Test: das AppAuditLog landet im Speicher (lesbar über RecordingAuditLog)
                services.RemoveAll<IAppAuditLog>();
                services.AddSingleton<IAppAuditLog>(new RecordingAuditLog());
                // Klarnamen-Auflösung (Issue #85) ohne SQL
                services.RemoveAll<IDataSubjectAdminStore>();
                services.AddSingleton<IDataSubjectAdminStore>(new StubSubjectStore());
                // Sperrliste ohne SQL (Issue #71); einzelne Tests ersetzen die Ablage gezielt
                services.RemoveAll<IJwtRevocationStore>();
                services.AddSingleton<IJwtRevocationStore>(new InMemoryJwtRevocationStore());
                services.RemoveAll<ISqlReadinessProbe>();
                services.AddSingleton<ISqlReadinessProbe>(probe ?? new FakeSqlProbe());
                if (time is not null)
                {
                    services.RemoveAll<TimeProvider>();
                    services.AddSingleton(time);
                }
            });
        });
    }

    public static async Task<string> LoginAsync(HttpClient client, string user, string password)
    {
        using var response = await client.PostAsJsonAsync(new Uri("/api/auth/login", UriKind.Relative), new { username = user, password });
        response.EnsureSuccessStatusCode();
        var body = await response.Content.ReadFromJsonAsync<LoginBody>();
        return body!.Token;
    }

    public static HttpClient WithBearer(this WebApplicationFactory<Program> factory, string token)
    {
        var client = factory.CreateClient();
        client.DefaultRequestHeaders.Authorization = new AuthenticationHeaderValue("Bearer", token);
        return client;
    }

    internal sealed record LoginBody(string Token, DateTimeOffset ExpiresOn, string DisplayName);
}
