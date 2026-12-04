using System.Net;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Logging.Abstractions;
using SmbFileAuditMonitor.WebApp.Auth;
using SmbFileAuditMonitor.WebApp.Tests.Support;

namespace SmbFileAuditMonitor.WebApp.Tests.Auth;

/// <summary>Issue #71: Die JWT-Sperrliste übersteht einen Neustart der Web-App und fällt bei Ladefehlern sicher zu.</summary>
public sealed class JwtRevocationPersistenceTests
{
    private static readonly DateTimeOffset Start = new(2026, 12, 1, 8, 0, 0, TimeSpan.Zero);

    private static JwtRevocationList List(IJwtRevocationStore store, TimeProvider time) =>
        new(store, time, NullLogger<JwtRevocationList>.Instance);

    [Fact]
    public async Task Sperren_ueberstehen_Neustart()
    {
        var store = new InMemoryJwtRevocationStore();
        var time = new MutableTimeProvider(Start);
        var before = List(store, time);
        await before.RevokeAsync("jti-1", Start.AddHours(1), CancellationToken.None);
        await before.RevokeUserAsync("Anna", CancellationToken.None);

        var after = List(store, time); // neue Instanz = Neustart

        Assert.True(await after.IsRevokedAsync("jti-1", "olaf", Start, CancellationToken.None));
        Assert.True(await after.IsRevokedAsync("x", "anna", Start.AddMinutes(-1), CancellationToken.None));
        Assert.False(await after.IsRevokedAsync("x", "anna", Start.AddMinutes(1), CancellationToken.None));
    }

    [Fact]
    public async Task Abgelaufene_Sperren_werden_nicht_geladen_und_entfernt()
    {
        var store = new InMemoryJwtRevocationStore();
        var time = new MutableTimeProvider(Start);
        await List(store, time).RevokeAsync("jti-alt", Start.AddMinutes(10), CancellationToken.None);
        await List(store, time).RevokeUserAsync("anna", CancellationToken.None);

        time.Now = time.Now.AddHours(25);
        var after = List(store, time);

        Assert.False(await after.IsRevokedAsync("jti-alt", "olaf", Start, CancellationToken.None));
        Assert.False(await after.IsRevokedAsync("x", "anna", Start.AddMinutes(-1), CancellationToken.None));
        Assert.Empty(await store.LoadActiveAsync(time.GetUtcNow(), CancellationToken.None));
    }

    [Fact]
    public async Task Ladefehler_sperrt_sicher_und_wird_spaeter_nachgeholt()
    {
        var store = new FlakyStore();
        await store.AddAsync(new JwtRevocation(JwtRevocationKind.Token, "jti-1", Start, Start.AddHours(1)), CancellationToken.None);
        var sut = List(store, new MutableTimeProvider(Start));

        store.Fail = true;
        Assert.True(await sut.IsRevokedAsync("unbekannt", "olaf", Start, CancellationToken.None)); // fail closed

        store.Fail = false;
        Assert.False(await sut.IsRevokedAsync("unbekannt", "olaf", Start, CancellationToken.None));
        Assert.True(await sut.IsRevokedAsync("jti-1", "olaf", Start, CancellationToken.None));
    }

    [Fact]
    public async Task Speicherfehler_beim_Sperren_wirkt_trotzdem_sofort_im_Speicher()
    {
        var store = new FlakyStore();
        var sut = List(store, new MutableTimeProvider(Start));
        Assert.False(await sut.IsRevokedAsync("jti-1", "olaf", Start, CancellationToken.None));

        store.Fail = true;
        await Assert.ThrowsAsync<IOException>(() => sut.RevokeAsync("jti-1", Start.AddHours(1), CancellationToken.None));

        Assert.True(await sut.IsRevokedAsync("jti-1", "olaf", Start, CancellationToken.None));
    }

    [Fact]
    public async Task Logout_bleibt_nach_Neustart_der_WebApp_wirksam()
    {
        var store = new InMemoryJwtRevocationStore();
        var ldap = new FakeLdapAuthenticator().AddUser("anna", "pw-anna", "Anna Admin", "FileAuditAdmins");

        string token;
        await using (var first = WithStore(TestApp.Create(ldap), store))
        {
            token = await TestApp.LoginAsync(first.CreateClient(), "anna", "pw-anna");
            using var client = first.WithBearer(token);
            using var logout = await client.PostAsync(new Uri("/api/auth/logout", UriKind.Relative), null);
            Assert.Equal(HttpStatusCode.NoContent, logout.StatusCode);
        }

        await using var second = WithStore(TestApp.Create(ldap), store);
        using var again = second.WithBearer(token);
        using var me = await again.GetAsync(new Uri("/api/me", UriKind.Relative));

        Assert.Equal(HttpStatusCode.Unauthorized, me.StatusCode);
    }

    private static Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> WithStore(
        Microsoft.AspNetCore.Mvc.Testing.WebApplicationFactory<Program> app, IJwtRevocationStore store) =>
        app.WithWebHostBuilder(b => b.ConfigureTestServices(s =>
        {
            s.RemoveAll<IJwtRevocationStore>();
            s.AddSingleton(store);
        }));

    private sealed class FlakyStore : IJwtRevocationStore
    {
        private readonly InMemoryJwtRevocationStore _inner = new();

        public bool Fail { get; set; }

        public Task AddAsync(JwtRevocation revocation, CancellationToken cancellationToken) =>
            Fail ? throw new IOException("SQL nicht erreichbar") : _inner.AddAsync(revocation, cancellationToken);

        public Task<IReadOnlyList<JwtRevocation>> LoadActiveAsync(DateTimeOffset now, CancellationToken cancellationToken) =>
            Fail ? throw new IOException("SQL nicht erreichbar") : _inner.LoadActiveAsync(now, cancellationToken);
    }
}
